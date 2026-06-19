# decodio

Build both, then run `servio` on loopback and `decodio` on the public port

```
cc -O2 -o servio servio.c
cc -O2 -o decodio decodio.c -lssl -lcrypto

./servio 8080 /var/www/mysite &
  ./decodio 443 127.0.0.1 8080 /etc/decodio/fullchain.pem /etc/decodio/privkey.pem &
```
