/*
 * servio - smallest web server you could actually run in prod
 *          (behind a TLS-terminating reverse proxy — see README)
 *
 * Usage: servio <port> [root_dir]
 *
 * What changed vs serviam, and why:
 *   - I/O timeouts            -> Slowloris / half-open connections get killed
 *   - Bounded concurrency     -> fork-bomb-by-load is now a 503, not a dead box
 *   - Real access logging     -> method, path, status, bytes, ms, IP
 *   - Security headers        -> HSTS, CSP, X-Frame-Options, nosniff
 *   - Dotfile blocking        -> .env, .git/, .DS_Store etc. 403 by default
 *   - HEAD support            -> required for a server to be "real"
 *   - Per-IP rate limiting    -> crude token bucket, in-memory, no deps
 *
 * What's still NOT here, on purpose (keeps this readable & minimal):
 *   - TLS. Terminate it with Caddy/nginx/relayd in front of servio and
 *     reverse-proxy to 127.0.0.1:<port>. That's what "minimal but real"
 *     servers (e.g. static Go binaries) assume too. Doing TLS well in
 *     raw C is not a 300-line job.
 *   - IP banning / fail2ban integration. Pipe the access log to fail2ban
 *     if you want that; the log format is fail2ban-friendly on purpose.
 *
 * Compile: cc -O2 -o servio servio.c
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>

#define BUF_SIZE       4096
#define MAX_PATH       1024
#define MAX_HEADERS    8192
#define BACKLOG        64
#define MAX_CHILDREN   256   /* bound on concurrent connections           */
#define IO_TIMEOUT_SEC 10    /* kills Slowloris-style slow clients        */
#define RL_WINDOW_SEC  10    /* rate-limit window                         */
#define RL_MAX_REQS    40    /* max requests per IP per window            */
#define RL_TABLE_SIZE  1024

static volatile int children = 0;

/* ── MIME types ─────────────────────────────────────────────────────────── */

static const struct { const char *ext, *type; } MIME[] = {
    { ".html", "text/html; charset=utf-8" },
    { ".css",  "text/css" },
    { ".js",   "application/javascript" },
    { ".json", "application/json" },
    { ".png",  "image/png" },
    { ".jpg",  "image/jpeg" },
    { ".jpeg", "image/jpeg" },
    { ".gif",  "image/gif" },
    { ".svg",  "image/svg+xml" },
    { ".ico",  "image/x-icon" },
    { ".txt",  "text/plain" },
    { NULL, NULL }
};

static const char *mime_for(const char *path) {
    const char *dot = strrchr(path, '.');
    if (!dot) return "application/octet-stream";
    for (int i = 0; MIME[i].ext; i++)
        if (strcmp(dot, MIME[i].ext) == 0)
            return MIME[i].type;
    return "application/octet-stream";
}

/* ── Crude per-IP rate limiting (parent process, shared via simple file-
 *    free in-memory table — works because the parent never forks away
 *    from this table; children just inherit a read-only decision). ─────── */

typedef struct { uint32_t ip; time_t window_start; int count; } rl_entry;
static rl_entry rl_table[RL_TABLE_SIZE];

static int rate_limited(uint32_t ip) {
    rl_entry *e = &rl_table[ip % RL_TABLE_SIZE];
    time_t now = time(NULL);
    if (e->ip != ip || now - e->window_start >= RL_WINDOW_SEC) {
        e->ip = ip;
        e->window_start = now;
        e->count = 1;
        return 0;
    }
    e->count++;
    return e->count > RL_MAX_REQS;
}

/* ── Security headers, sent on every response ──────────────────────────── */

#define SECURITY_HEADERS \
    "Strict-Transport-Security: max-age=63072000; includeSubDomains\r\n" \
    "Content-Security-Policy: default-src 'self'\r\n" \
    "X-Frame-Options: DENY\r\n" \
    "X-Content-Type-Options: nosniff\r\n" \
    "Referrer-Policy: no-referrer\r\n"

/* ── Logging: method, path, status, bytes, ms, ip — fail2ban-friendly ──── */

static void log_access(const char *ip, const char *method, const char *path,
                        int status, long long bytes, double ms) {
    fprintf(stdout, "%s \"%s %s\" %d %lld %.1fms\n",
            ip, method, path, status, bytes, ms);
    fflush(stdout);
}

/* ── Response helpers ───────────────────────────────────────────────────── */

static long long send_status(int fd, int code, const char *msg, const char *body, int head_only) {
    char buf[768];
    int n = snprintf(buf, sizeof(buf),
        "HTTP/1.1 %d %s\r\n"
        SECURITY_HEADERS
        "Content-Type: text/plain\r\n"
        "Content-Length: %zu\r\n"
        "Connection: close\r\n"
        "\r\n"
        "%s",
        code, msg, strlen(body), head_only ? "" : body);
    write(fd, buf, n);
    return (long long)strlen(body);
}

/* Reject dotfiles/dotdirs anywhere in the path: .env, .git/, .DS_Store... */
static int has_dotfile_component(const char *path) {
    const char *p = path;
    while (*p) {
        if (*p == '/' && p[1] == '.') return 1;
        p++;
    }
    return path[0] == '.';
}

static long long serve_file(int fd, const char *path, int head_only) {
    struct stat st;
    if (stat(path, &st) < 0)  return send_status(fd, 404, "Not Found", "404 Not Found\n", head_only);
    if (!S_ISREG(st.st_mode)) return send_status(fd, 403, "Forbidden", "403 Forbidden\n", head_only);

    int file = open(path, O_RDONLY);
    if (file < 0) return send_status(fd, 403, "Forbidden", "403 Forbidden\n", head_only);

    char headers[MAX_HEADERS];
    int hlen = snprintf(headers, sizeof(headers),
        "HTTP/1.1 200 OK\r\n"
        SECURITY_HEADERS
        "Content-Type: %s\r\n"
        "Content-Length: %lld\r\n"
        "Connection: close\r\n"
        "\r\n",
        mime_for(path), (long long)st.st_size);
    write(fd, headers, hlen);

    if (!head_only) {
        char buf[BUF_SIZE];
        ssize_t n;
        while ((n = read(file, buf, sizeof(buf))) > 0)
            write(fd, buf, n);
    }
    close(file);
    return (long long)st.st_size;
}

/* ── Request handling (runs in child) ──────────────────────────────────── */

static void handle(int fd, const char *root, const char *ip) {
    struct timeval tv = { .tv_sec = IO_TIMEOUT_SEC, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    char buf[BUF_SIZE];
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n <= 0) return;   /* timeout or client gone — no log, nothing to log */
    buf[n] = '\0';

    char method[8] = "?", raw_path[MAX_PATH] = "?", proto[16];
    int status = 200;
    long long bytes = 0;

    if (sscanf(buf, "%7s %1023s %15s", method, raw_path, proto) != 3) {
        status = 400;
        bytes = send_status(fd, status, "Bad Request", "400 Bad Request\n", 0);
        goto done;
    }

    int head_only = (strcmp(method, "HEAD") == 0);
    if (!head_only && strcmp(method, "GET") != 0) {
        status = 405;
        bytes = send_status(fd, status, "Method Not Allowed", "405 Method Not Allowed\n", 0);
        goto done;
    }

    if (strstr(raw_path, "..") || has_dotfile_component(raw_path)) {
        status = 403;
        bytes = send_status(fd, status, "Forbidden", "403 Forbidden\n", head_only);
        goto done;
    }

    char *q = strchr(raw_path, '?');
    if (q) *q = '\0';

    char full_path[MAX_PATH * 2];
    snprintf(full_path, sizeof(full_path), "%s%s", root, raw_path);

    struct stat st;
    if (stat(full_path, &st) == 0 && S_ISDIR(st.st_mode)) {
        size_t l = strlen(full_path);
        if (l && full_path[l - 1] == '/') full_path[l - 1] = '\0';
        char index[MAX_PATH * 2 + 12];
        snprintf(index, sizeof(index), "%s/index.html", full_path);
        bytes = serve_file(fd, index, head_only);
        if (stat(index, &st) < 0) status = 404; /* serve_file already replied */
        goto done;
    }

    bytes = serve_file(fd, full_path, head_only);
    if (stat(full_path, &st) < 0) status = 404;
    else if (!S_ISREG(st.st_mode)) status = 403;

done: {
    struct timespec t1;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = (t1.tv_sec - t0.tv_sec) * 1000.0 + (t1.tv_nsec - t0.tv_nsec) / 1e6;
    log_access(ip, method, raw_path, status, bytes, ms);
  }
}

/* ── SIGCHLD: reap zombies & track concurrency ─────────────────────────── */

static void reap(int sig) {
    (void)sig;
    int saved_errno = errno;
    pid_t pid;
    while ((pid = waitpid(-1, NULL, WNOHANG)) > 0)
        if (children > 0) children--;
    errno = saved_errno;
}

/* ── main ───────────────────────────────────────────────────────────────── */

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <port> [root_dir]\n", argv[0]);
        fprintf(stderr, "(put a TLS-terminating reverse proxy in front for prod)\n");
        return 1;
    }

    int port = atoi(argv[1]);
    const char *root = argc >= 3 ? argv[2] : ".";

    struct stat rst;
    if (stat(root, &rst) < 0 || !S_ISDIR(rst.st_mode)) {
        fprintf(stderr, "servio: '%s' is not a directory\n", root);
        return 1;
    }

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) { perror("socket"); return 1; }

    int yes = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr = {
        .sin_family      = AF_INET,
        .sin_port        = htons(port),
        .sin_addr.s_addr = INADDR_ANY,
    };

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(server_fd, BACKLOG) < 0)                               { perror("listen"); return 1; }

    signal(SIGCHLD, reap);
    signal(SIGPIPE, SIG_IGN);   /* writing to a client that hung up shouldn't kill us */

    printf("servio listening on :%d, serving '%s' (put TLS in front of this)\n", port, root);

    while (1) {
        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int conn = accept(server_fd, (struct sockaddr *)&client_addr, &client_len);
        if (conn < 0) continue;

        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &client_addr.sin_addr, ip, sizeof(ip));

        /* Bounded concurrency: load can't exhaust the process table */
        if (children >= MAX_CHILDREN) {
            send_status(conn, 503, "Service Unavailable", "503 Service Unavailable\n", 0);
            log_access(ip, "-", "-", 503, 0, 0);
            close(conn);
            continue;
        }

        /* Crude per-IP rate limit, checked in the parent before forking */
        if (rate_limited(client_addr.sin_addr.s_addr)) {
            send_status(conn, 429, "Too Many Requests", "429 Too Many Requests\n", 0);
            log_access(ip, "-", "-", 429, 0, 0);
            close(conn);
            continue;
        }

        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            close(conn);
            continue;
        }

        if (pid == 0) {
            close(server_fd);
            handle(conn, root, ip);
            close(conn);
            exit(0);
        }

        children++;
        close(conn);
    }

    return 0;
}
