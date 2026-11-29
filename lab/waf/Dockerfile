FROM owasp/modsecurity-crs:nginx
# ModSecurity v3 + OWASP CRS 4.30 — the estate's WAF control point (MF-A001).
# Vhosts are injected via /etc/nginx/templates/conf.d/10-midfield-vhosts.conf.template
# and TLS material via the waf/certs bind mount (see docker-compose.yml).
# MF-A001 documents exactly one service port (tcp/443): drop the stock image
# vhosts that would otherwise expose 8080/8443 with a default server block.
RUN rm -f /etc/nginx/conf.d/default.conf /etc/nginx/conf.d/default.conf.bak \
          /etc/nginx/conf.d/default.confr
