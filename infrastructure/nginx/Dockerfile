# Build context: repository root
#   docker build -f infrastructure/nginx/Dockerfile .
FROM node:24-alpine AS frontend
WORKDIR /app
COPY frontend/angular-dashboard/package.json frontend/angular-dashboard/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/angular-dashboard/ ./
RUN npx ng build --configuration production

# 1.30.7: fixes CVE-2026-123633 and CVE-2026-123007 (HTTP/2 RCE); do not go below it (ADR-087)
FROM nginx:1.30.7-alpine
# openssl: only used for the local CA and its server certificate (SHSC_TLS_SELF_SIGNED=true, ADR-088)
RUN apk add --no-cache openssl
COPY infrastructure/nginx/conf.d/ /etc/nginx/conf.d/
COPY infrastructure/nginx/snippets/ /etc/nginx/snippets/
COPY infrastructure/nginx/shsc-tls.sh /usr/local/bin/shsc-tls
COPY infrastructure/nginx/docker-entrypoint.d/ /docker-entrypoint.d/
RUN chmod +x /usr/local/bin/shsc-tls /docker-entrypoint.d/*.sh
COPY --from=frontend /app/dist/angular-dashboard/browser/ /usr/share/nginx/html/
# unhealthy also when the served certificate expires within 6 hours (ADR-088): a stopped
# renewal loop or a forgotten production renewal becomes visible before clients fail
HEALTHCHECK --interval=15s --timeout=3s --retries=5 \
  CMD wget -q --no-check-certificate -O /dev/null https://127.0.0.1/nginx-health \
    && openssl x509 -checkend 21600 -noout -in /etc/nginx/tls/fullchain.pem >/dev/null || exit 1
