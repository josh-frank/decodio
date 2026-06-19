/*
 * decodio - the smallest TLS terminator you could actually run in prod
 *           in front of `servio` (or anything speaking plain HTTP).
 *
 * Usage: decodio <listen_port> <backend_host> <backend_port> <cert.pem> <key.pem>
 *   decodio 443 127.0.0.1 8080 /etc/decodio/fullchain.pem /etc/decodio/privkey.pem
 *
 * What it does:
 *   - Accepts TLS connections, does the handshake (OpenSSL)
 *   - Opens a plain TCP connection to the backend
 *   - Shuffles bytes between the two, decrypted <-> plaintext, until either
 *     side closes
 *   - Fork per connection, same concurrency model as servio, same bound
 *     on it, same I/O timeouts, same access log shape
 *
 * What it deliberately does NOT do (same philosophy as servio):
 *   - No HTTP parsing, no header rewriting (X-Forwarded-For etc.) — it's a
 *     byte pipe, not an application gateway. Add that to servio if you
 *     need it; keep decodio dumb.
 *   - No cert provisioning / ACME. Get certs from Let's Encrypt via
 *     certbot (or similar) and point decodio at the resulting files.
 *     Reload (SIGHUP) re-reads them, so certbot's renewal hook can just
 *     be `kill -HUP $(cat decodio.pid)`.
 *   - No virtual hosting / SNI routing to multiple backends. One listener,
 *     one backend. Run two decodios on two ports if you need two sites.
 *
 * Compile: cc -O2 -o decodio decodio.c -lssl -lcrypto
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#include <netdb.h>

#include <openssl/ssl.h>
#include <openssl/err.h>

#define BUF_SIZE       8192
#define BACKLOG        64
#define MAX_CHILDREN   256
#define IO_TIMEOUT_SEC 30     /* generous: real requests can be slow uploads */
#define PIDFILE        "decodio.pid"

static volatile int children = 0;
static volatile sig_atomic_t reload_requested = 0;

static char g_cert[512], g_key[512];
static SSL_CTX *g_ctx = NULL;

/* ── TLS context setup / reload ─────────────────────────────────────────── */

static SSL_CTX *make_ctx(const char *cert, const char *key) {
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx) return NULL;

    /* Modern-only: TLS 1.2 minimum. No cipher-list bikeshedding — the
     * OpenSSL defaults on a recent build are sane. */
    SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);

    if (SSL_CTX_use_certificate_chain_file(ctx, cert) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) != 1) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (!SSL_CTX_check_private_key(ctx)) {
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

/* SIGHUP -> reload cert/key without dropping the listener. Lets certbot's
 * renewal hook just signal us instead of restarting the process. */
static void on_hup(int sig) { (void)sig; reload_requested = 1; }

/* ── Logging ─────────────────────────────────────────────────────────────
 * Same shape as servio's: ip, what happened, bytes each way, ms.
 * decodio doesn't parse HTTP, so it logs at the connection level. ──────── */

static void log_conn(const char *ip, const char *outcome,
                      long long up, long long down, double ms) {
    fprintf(stdout, "%s %s up=%lld down=%lld %.1fms\n", ip, outcome, up, down, ms);
    fflush(stdout);
}

/* ── The relay: pump bytes both directions until either side closes ────── */

static void relay(SSL *ssl, int backend_fd, const char *ip) {
    struct timespec t0;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    int client_fd = SSL_get_fd(ssl);
    long long up = 0, down = 0;   /* up = client->backend, down = backend->client */
    char buf[BUF_SIZE];
    const char *outcome = "ok";

    for (;;) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(client_fd, &rfds);
        FD_SET(backend_fd, &rfds);
        int maxfd = client_fd > backend_fd ? client_fd : backend_fd;

        struct timeval tv = { .tv_sec = IO_TIMEOUT_SEC, .tv_usec = 0 };
        int r = select(maxfd + 1, &rfds, NULL, NULL, &tv);
        if (r < 0) { if (errno == EINTR) continue; outcome = "select-error"; break; }
        if (r == 0) { outcome = "timeout"; break; }

        if (FD_ISSET(client_fd, &rfds)) {
            int n = SSL_read(ssl, buf, sizeof(buf));
            if (n <= 0) { outcome = "client-closed"; break; }
            if (write(backend_fd, buf, n) != n) { outcome = "backend-write-error"; break; }
            up += n;
        }
        if (FD_ISSET(backend_fd, &rfds)) {
            ssize_t n = read(backend_fd, buf, sizeof(buf));
            if (n <= 0) { outcome = "backend-closed"; break; }
            if (SSL_write(ssl, buf, n) != n) { outcome = "client-write-error"; break; }
            down += n;
        }
    }

    struct timespec t1;
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double ms = (t1.tv_sec - t0.tv_sec) * 1000.0 + (t1.tv_nsec - t0.tv_nsec) / 1e6;
    log_conn(ip, outcome, up, down, ms);
}

/* ── Per-connection handling (runs in child) ───────────────────────────── */

static void handle(int client_fd, const char *ip,
                    const char *backend_host, int backend_port) {
    struct timeval tv = { .tv_sec = IO_TIMEOUT_SEC, .tv_usec = 0 };
    setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    SSL *ssl = SSL_new(g_ctx);
    SSL_set_fd(ssl, client_fd);

    if (SSL_accept(ssl) <= 0) {
        log_conn(ip, "tls-handshake-failed", 0, 0, 0);
        SSL_free(ssl);
        return;
    }

    /* Connect to backend (plain HTTP, expected to be on loopback) */
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res;
    char portstr[8];
    snprintf(portstr, sizeof(portstr), "%d", backend_port);

    if (getaddrinfo(backend_host, portstr, &hints, &res) != 0) {
        log_conn(ip, "backend-dns-failed", 0, 0, 0);
        SSL_shutdown(ssl);
        SSL_free(ssl);
        return;
    }

    int backend_fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (backend_fd < 0 || connect(backend_fd, res->ai_addr, res->ai_addrlen) < 0) {
        log_conn(ip, "backend-connect-failed", 0, 0, 0);
        if (backend_fd >= 0) close(backend_fd);
        freeaddrinfo(res);
        SSL_shutdown(ssl);
        SSL_free(ssl);
        return;
    }
    freeaddrinfo(res);
    setsockopt(backend_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(backend_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    relay(ssl, backend_fd, ip);

    close(backend_fd);
    SSL_shutdown(ssl);
    SSL_free(ssl);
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
    if (argc != 6) {
        fprintf(stderr,
            "Usage: %s <listen_port> <backend_host> <backend_port> <cert.pem> <key.pem>\n"
            "  e.g. %s 443 127.0.0.1 8080 fullchain.pem privkey.pem\n",
            argv[0], argv[0]);
        return 1;
    }

    int listen_port  = atoi(argv[1]);
    const char *backend_host = argv[2];
    int backend_port = atoi(argv[3]);
    snprintf(g_cert, sizeof(g_cert), "%s", argv[4]);
    snprintf(g_key,  sizeof(g_key),  "%s", argv[5]);

    SSL_library_init();
    SSL_load_error_strings();

    g_ctx = make_ctx(g_cert, g_key);
    if (!g_ctx) {
        fprintf(stderr, "decodio: failed to load cert/key:\n");
        ERR_print_errors_fp(stderr);
        return 1;
    }

    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) { perror("socket"); return 1; }

    int yes = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));

    struct sockaddr_in addr = {
        .sin_family      = AF_INET,
        .sin_port        = htons(listen_port),
        .sin_addr.s_addr = INADDR_ANY,
    };

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) { perror("bind"); return 1; }
    if (listen(server_fd, BACKLOG) < 0)                               { perror("listen"); return 1; }

    signal(SIGCHLD, reap);
    signal(SIGPIPE, SIG_IGN);
    signal(SIGHUP, on_hup);

    FILE *pf = fopen(PIDFILE, "w");
    if (pf) { fprintf(pf, "%d\n", getpid()); fclose(pf); }

    printf("decodio listening on :%d -> %s:%d (TLS terminated here)\n",
           listen_port, backend_host, backend_port);

    while (1) {
        if (reload_requested) {
            SSL_CTX *new_ctx = make_ctx(g_cert, g_key);
            if (new_ctx) {
                SSL_CTX_free(g_ctx);
                g_ctx = new_ctx;
                printf("decodio: reloaded cert/key\n");
            } else {
                fprintf(stderr, "decodio: reload failed, keeping old cert/key\n");
            }
            reload_requested = 0;
        }

        struct sockaddr_in client_addr;
        socklen_t client_len = sizeof(client_addr);
        int conn = accept(server_fd, (struct sockaddr *)&client_addr, &client_len);
        if (conn < 0) continue;  /* interrupted by SIGCHLD/SIGHUP, loop again */

        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &client_addr.sin_addr, ip, sizeof(ip));

        if (children >= MAX_CHILDREN) {
            log_conn(ip, "rejected-max-children", 0, 0, 0);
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
            handle(conn, ip, backend_host, backend_port);
            close(conn);
            exit(0);
        }

        children++;
        close(conn);
    }

    return 0;
}
