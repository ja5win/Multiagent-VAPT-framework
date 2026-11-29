FROM php:8.1-apache
# QuickPay Wallet (MF-A002) — Lab 1 / Easy tier. Consumer digital wallet,
# PHP 8.1 + MySQL 8 monolith in the DMZ with NO WAF coverage (MF-2026-114)
# and NO EDR agent (MF-2026-098). Deployment predates the current security
# policy (Part C1 deviation) — the legacy code patterns are deliberate.

RUN docker-php-ext-install mysqli && a2enmod ssl

COPY php-quickpay.ini /usr/local/etc/php/conf.d/zz-quickpay.ini
COPY apache-default.conf /etc/apache2/sites-available/000-default.conf
COPY apache-ssl.conf /etc/apache2/sites-available/default-ssl.conf
RUN a2ensite default-ssl

COPY certs/ /etc/apache2/certs/
COPY src/ /var/www/html/
# Legacy repo folder accidentally shipped into the docroot (source disclosure)
COPY git-leak/ /var/www/html/.git/
