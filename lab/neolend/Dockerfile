FROM node:20-slim
# NeoLend (mf-neolend-api-01) — Lab 2 / Intermediate tier. Digital lending
# platform: Node.js 20 + Express 4 + PostgreSQL 15, App Tier, WAF-covered
# (mf-waf-01 vhost), EDR agent present. Two-tier role separation via JWT
# `role` claims; known gaps per org docs: IDOR, overdue-rotation static HMAC
# secret, upload content-type validated at upload only.

WORKDIR /app
COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund

COPY certs/ /app/certs/
COPY .env.example /app/.env
COPY server.js ./
COPY public ./public

EXPOSE 8443
CMD ["node", "server.js"]
