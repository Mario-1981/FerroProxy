# syntax=docker/dockerfile:1
# =============================================================================
# FerroProxy — All-in-One Docker Container (Alpine Linux 3.24)
# Enthält: React Admin Web-UI + Express Admin-API + Live /.well-known/* Responder
#          + Rust Cargo-Projekt- & TOML/Compose-Generator in einem gehärteten Image
# =============================================================================

# --- Stage 1: Frontend (Vite) & Server-Bundle (esbuild) nativ auf Host-Architektur (Alpine 3.24) ---
FROM --platform=$BUILDPLATFORM alpine:3.24 AS builder

RUN apk add --no-cache nodejs npm

WORKDIR /build

COPY package.json ./
RUN npm install --legacy-peer-deps --no-audit --no-fund

COPY index.html tsconfig.json vite.config.ts server.ts ./
COPY public ./public
COPY server ./server
COPY src ./src

# React SPA bauen & server.ts in einzelnes ESM-Bundle ohne Dev-Abhängigkeiten kompilieren
RUN npm run build \
 && npx esbuild server.ts \
      --bundle \
      --platform=node \
      --format=esm \
      --packages=external \
      --outfile=/build/server.mjs

# --- Stage 2: Minimale Produktions-Abhängigkeiten (reines JS) auf Host-Architektur ---
FROM --platform=$BUILDPLATFORM alpine:3.24 AS prod-deps

RUN apk add --no-cache nodejs npm

WORKDIR /prod
RUN printf '{"name":"ferroproxy-runtime","private":true,"type":"module"}\n' > package.json \
 && npm install --omit=dev --no-audit --no-fund express@^4.21.2 qrcode@^1.5.4 dotenv@^17.2.3 acme-client@^5.4.0 maxmind@^5.1.1 @noble/post-quantum@^0.8.0

# --- Stage 3: Gehärtetes All-in-One Alpine 3.24 Laufzeit-Image ---
FROM alpine:3.24 AS runtime

LABEL org.opencontainers.image.title="FerroProxy All-in-One" \
      org.opencontainers.image.description="Leichtgewichtiger All-in-One Reverse Proxy (HTTP/HTTPS, TLS-SNI, WebSockets, TCP/UDP-Streams, Web-UI, 2FA, .well-known & Default-Seite) auf Alpine 3.24" \
      org.opencontainers.image.base.name="alpine:3.24" \
      org.opencontainers.image.licenses="MIT"

RUN apk add --no-cache \
      nodejs \
      openssl \
      su-exec \
      ca-certificates \
      tzdata \
      tini \
      libcap-setcap \
 && addgroup -g 10001 -S ferroproxy \
 && adduser -u 10001 -S -G ferroproxy -H -s /sbin/nologin ferroproxy \
 && setcap 'cap_net_bind_service=+ep' /usr/bin/node \
 && mkdir -p /app /data/config /data/certs /data/geoip /data/well-known \
 && chown -R 10001:10001 /app /data

WORKDIR /app

COPY --from=prod-deps --chown=10001:10001 /prod/package.json ./package.json
COPY --from=prod-deps --chown=10001:10001 /prod/node_modules ./node_modules
COPY --from=builder --chown=10001:10001 /build/dist ./dist
COPY --from=builder --chown=10001:10001 /build/server.mjs ./server.mjs
COPY --chmod=0755 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

ENV NODE_ENV=production \
    NODE_OPTIONS="--max-old-space-size=384 --max-http-header-size=65536" \
    PORT=3000 \
    TZ=Europe/Berlin \
    PUID=10001 \
    PGID=10001 \
    FERROPROXY_DATA_DIR=/data \
    FERROPROXY_PROXY_ENABLED=true \
    FERROPROXY_HTTP_PORT=80 \
    FERROPROXY_HTTPS_PORT=443

EXPOSE 80 443 3000
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
  CMD wget -q -T 2 -O /dev/null "http://127.0.0.1:${PORT:-3000}/api/v1/auth/status" || exit 1

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
CMD ["node", "/app/server.mjs"]
