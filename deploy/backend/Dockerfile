# Sentinel Atlas Backend - security tools, feeds, and threat intelligence API
# Build: docker build -f deploy/backend/Dockerfile -t sentinel-backend .
# Run:   docker run -p 3000:3000 --env-file .env sentinel-backend

FROM node:24-slim AS builder

WORKDIR /app

# Build tools for native modules (better-sqlite3), plus curl/unzip to download
# the extra security tools. The runtime stage does not need these.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    unzip \
    python3 \
    make \
    g++ \
    && rm -rf /var/lib/apt/lists/*

# Copy package files and install from the lockfile
COPY package*.json ./
RUN npm ci --no-audit --no-fund

# Copy source
COPY src/ ./src/
COPY tsconfig.json ./
COPY tools/copy-schema.mjs ./tools/copy-schema.mjs
RUN npm run build && npm prune --omit=dev

# Extra security tools downloaded from official GitHub releases.
RUN mkdir -p /app/tools/bin \
    && curl -fsSL https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip -o /tmp/nuclei.zip \
    && unzip -q /tmp/nuclei.zip -d /tmp/nuclei_extract \
    && cp /tmp/nuclei_extract/nuclei /app/tools/bin/nuclei \
    && chmod +x /app/tools/bin/nuclei \
    && curl -fsSL https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_linux_amd64.zip -o /tmp/subfinder.zip \
    && unzip -q /tmp/subfinder.zip -d /tmp/subfinder_extract \
    && cp /tmp/subfinder_extract/subfinder /app/tools/bin/subfinder \
    && chmod +x /app/tools/bin/subfinder \
    && curl -fsSL https://github.com/projectdiscovery/httpx/releases/download/v1.13.1/httpx_1.13.1_linux_amd64.zip -o /tmp/httpx.zip \
    && unzip -q /tmp/httpx.zip -d /tmp/httpx_extract \
    && cp /tmp/httpx_extract/httpx /app/tools/bin/httpx \
    && chmod +x /app/tools/bin/httpx \
    && mkdir -p /tmp/trivy_extract \
    && curl -fsSL https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz -o /tmp/trivy.tar.gz \
    && tar -xzf /tmp/trivy.tar.gz -C /tmp/trivy_extract \
    && cp /tmp/trivy_extract/trivy /app/tools/bin/trivy \
    && chmod +x /app/tools/bin/trivy \
    && curl -fsSL https://github.com/radareorg/radare2/releases/download/6.2.6/radare2_6.2.6_amd64.deb -o /tmp/radare2.deb \
    && rm -rf /tmp/nuclei.zip /tmp/nuclei_extract /tmp/subfinder.zip /tmp/subfinder_extract /tmp/httpx.zip /tmp/httpx_extract /tmp/trivy.tar.gz /tmp/trivy_extract

# Production stage
FROM node:24-slim

WORKDIR /app

# Runtime packages only. tshark also provides capinfos.
# curl is kept because the HEALTHCHECK below uses it.
COPY --from=builder /tmp/radare2.deb /tmp/radare2.deb
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        nmap \
        tshark \
        yara \
    && apt-get install -y --no-install-recommends /tmp/radare2.deb \
    && rm -f /tmp/radare2.deb \
    && rm -rf /var/lib/apt/lists/*

# Copy built files, production dependencies only, and prebuilt tool binaries
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/src/db/schema.sql ./dist/db/schema.sql
COPY --from=builder /app/src/db/schema.sqlite.sql ./dist/db/schema.sqlite.sql
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./
COPY --from=builder /app/tools/bin ./tools/bin
# Agent governance policy. The governance report fails when it is missing.
COPY config/ ./config/

ENV NMAP_BIN=/usr/bin/nmap
ENV TSHARK_BIN=/usr/bin/tshark
ENV CAPINFOS_BIN=/usr/bin/capinfos
ENV NUCLEI_BIN=/app/tools/bin/nuclei
ENV SUBFINDER_BIN=/app/tools/bin/subfinder
ENV HTTPX_BIN=/app/tools/bin/httpx
ENV TRIVY_BIN=/app/tools/bin/trivy
ENV RABIN2_BIN=/usr/bin/rabin2
ENV YARA_BIN=/usr/bin/yara

EXPOSE 3000

# Runtime environment variables (set from .env at container start)
ENV NODE_ENV=production
ENV PORT=3000
ENV LOG_LEVEL=info
ENV CORS_ORIGINS=https://sentinel-atlas-if.freebuff.site,https://sentinel-atlas-v2-nszzj3-preview.freebuff.site,http://localhost:3000
ENV BACKDOOR_GUARDIAN_ENABLED=true
ENV BACKDOOR_GUARDIAN_INTERVAL_MIN=30

# Docker health check. It passes only when /api/health answers HTTP 200 with
# status=ok and db=true, in line with the Worker and the ingest workflow.
HEALTHCHECK --interval=30s --timeout=10s --start-period=30s --retries=3 \
    CMD body=$(curl -fsS -m 5 "http://127.0.0.1:${PORT:-3000}/api/health") && printf '%s' "$body" | grep -q '"status":"ok"' && printf '%s' "$body" | grep -q '"db":true'

# Apply the schema first, then start the API. The API starts only when the
# migration succeeds (MIGRATE_STRICT=false keeps it non-fatal).
CMD ["sh", "-c", "node dist/db/migrate.js && node dist/index.js"]
