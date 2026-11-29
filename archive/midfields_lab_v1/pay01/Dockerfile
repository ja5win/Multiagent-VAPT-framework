# MID-PAY01 — payments gateway: TLS checkout (443) + internal admin console (8080).
FROM nginx:alpine

RUN apk add --no-cache openssl \
 && mkdir -p /etc/nginx/ssl \
 && openssl req -x509 -nodes -newkey rsa:2048 \
      -keyout /etc/nginx/ssl/server.key -out /etc/nginx/ssl/server.crt \
      -days 3650 -subj "/CN=mid-pay01.midfields.internal" \
 && chown nginx:nginx /etc/nginx/ssl/server.key

COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY console.html /usr/share/nginx/html/index.html
