# Sentinel Atlas Backend - security tools, feeds, and threat intelligence API
# Build: docker build -f deploy/backend/Dockerfile -t sentinel-backend .
# Run:   docker run -p 3000:3000 --env-file .env sentinel-backend

FROM node:24-slim AS builder

WORKDIR /app

# Build tools for native modules (better-sqlite3)
RUN apt-get update && apt-get install -y --no-install-recommends python3 make g++ \
    && rm -rf /var/lib/apt/lists/*

# Copy package files
COPY package*.json ./
RUN npm install --production=false

# Copy source
COPY src/ ./src/
COPY tsconfig.json ./
COPY tools/copy-schema.mjs ./tools/copy-schema.mjs
RUN npm run build

# Production stage
FROM node:24-slim

WORKDIR /app

# Install rx packages (needed by tshark package).
# tshark package also provides capinfos.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    unzip \
    nmap \
    tshark \
    yara \
    && rm -rf /var/lib/apt/lists/*

# Copy built files and dependencies
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/src/db/schema.sql ./dist/db/schema.sql
COPY --from=builder /app/src/db/schema.sqlite.sql ./dist/db/schema.sqlite.sql
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./
# Agent governance policy. The governance report fails when it is missing.
COPY config/ ./config/

# Extra security tools downloaded from official GitHub releases.
RUN mkdir -p /app/tools/bin

# nuclei
RUN curl -fsSL https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip -o /tmp/nuclei.zip \
    && unzip -q /tmp/nuclei.zip -d /tmp/nuclei_extract \
    && cp /tmp/nuclei_extract/nuclei /app/tools/bin/nuclei \
    && chmod +x /app/tools/bin/nuclei \
    && rm -rf /tmp/nuclei.zip /tmp/nuclei_extract

# subfinder
RUN curl -fsSL https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_linux_amd64.zip -o /tmp/subfinder.zip \
    && unzip -q /tmp/subfinder.zip -d /tmp/subfinder_extract \
    && cp /tmp/subfinder_extract/subfinder /app/tools/bin/subfinder \
    && chmod +x /app/tools/bin/subfinder \
    && rm -rf /tmp/subfinder.zip /tmp/subfinder_extract

# httpx
RUN curl -fsSL https://github.com/projectdiscovery/httpx/releases/download/v1.13.1/httpx_1.13.1_linux_amd64.zip -o /tmp/httpx.zip \
    && unzip -q /tmp/httpx.zip -d /tmp/httpx_extract \
    && cp /tmp/httpx_extract/httpx /app/tools/bin/httpx \
    && chmod +x /app/tools/bin/httpx \
    && rm -rf /tmp/httpx.zip /tmp/httpx_extract

# trivy
RUN mkdir -p /tmp/trivy_extract \
    && curl -fsSL https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz -o /tmp/trivy.tar.gz \
    && tar -xzf /tmp/trivy.tar.gz -C /tmp/trivy_extract \
    && cp /tmp/trivy_extract/trivy /app/tools/bin/trivy \
    && chmod +x /app/tools/bin/trivy \
    && rm -rf /tmp/trivy.tar.gz /tmp/trivy_extract

ENV NMAP_BIN=/usr/bin/nmap
ENV TSHARK_BIN=/usr/bin/tshark
ENV CAPINFOS_BIN=/usr/bin/capinfos
ENV NUCLEI_BIN=/app/tools/bin/nuclei
ENV SUBFINDER_BIN=/app/tools/bin/subfinder
ENV HTTPX_BIN=/app/tools/bin/httpx
ENV TRIVY_BIN=/app/tools/bin/trivy

# radare2 6.2.6 from official GitHub release deb (apt resolves deps)
RUN curl -fsSL https://github.com/radareorg/radare2/releases/download/6.2.6/radare2_6.2.6_amd64.deb -o /tmp/radare2.deb \
    && apt-get update \
    && apt-get install -y --no-install-recommends /tmp/radare2.deb \
    && rm -f /tmp/radare2.deb \
    && rm -rf /var/lib/apt/lists/*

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

# Apply the schema first, then start the API. The API starts only when the
# migration succeeds (MIGRATE_STRICT=false keeps it non-fatal).
CMD ["sh", "-c", "node dist/db/migrate.js && node dist/index.js"]
