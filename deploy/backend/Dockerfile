# Sentinel Atlas Backend - security tools, feeds, and threat intelligence API
# Build: docker build -f deploy/backend/Dockerfile -t sentinel-backend .
# Run:   docker run -p 3000:3000 --env-file .env sentinel-backend

FROM node:20-slim AS builder

WORKDIR /app

# Install system dependencies for security tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    wget \
    unzip \
    tar \
    && rm -rf /var/lib/apt/lists/*

# Copy package files
COPY package*.json ./
RUN npm install --production=false

# Copy source
COPY src/ ./src/
COPY tsconfig.json ./
RUN npm run build

# Production stage
FROM node:20-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Copy built files and dependencies
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./

# Install security tools (downloaded from GitHub releases)
# These are installed at build time to avoid runtime downloads
RUN mkdir -p /app/tools/bin

# nmap (static binary)
RUN curl -fsSL https://github.com/andrew-d/static-binaries/raw/master/binaries/linux/x86_64/nmap -o /app/tools/bin/nmap 2>/dev/null || true
RUN chmod +x /app/tools/bin/nmap 2>/dev/null || true

# tshark and capinfos (from mosajjal/binary-tools)
RUN curl -fsSL https://github.com/mosajjal/binary-tools/raw/master/tshark -o /app/tools/bin/tshark 2>/dev/null || true
RUN curl -fsSL https://github.com/mosajjal/binary-tools/raw/master/capinfos -o /app/tools/bin/capinfos 2>/dev/null || true
RUN chmod +x /app/tools/bin/tshark /app/tools/bin/capinfos 2>/dev/null || true

# nuclei
RUN curl -fsSL https://github.com/projectdiscovery/nuclei/releases/download/v3.3.0/nuclei_3.3.0_linux_amd64.zip -o /tmp/nuclei.zip 2>/dev/null && \
    unzip -q /tmp/nuclei.zip -d /tmp/nuclei_extract && \
    cp /tmp/nuclei_extract/nuclei /app/tools/bin/nuclei && \
    chmod +x /app/tools/bin/nuclei && \
    rm -rf /tmp/nuclei.zip /tmp/nuclei_extract || true

# subfinder
RUN curl -fsSL https://github.com/projectdiscovery/subfinder/releases/download/v2.6.7/subfinder_2.6.7_linux_amd64.zip -o /tmp/subfinder.zip 2>/dev/null && \
    unzip -q /tmp/subfinder.zip -d /tmp/subfinder_extract && \
    cp /tmp/subfinder_extract/subfinder /app/tools/bin/subfinder && \
    chmod +x /app/tools/bin/subfinder && \
    rm -rf /tmp/subfinder.zip /tmp/subfinder_extract || true

# httpx
RUN curl -fsSL https://github.com/projectdiscovery/httpx/releases/download/v1.6.0/httpx_1.6.0_linux_amd64.zip -o /tmp/httpx.zip 2>/dev/null && \
    unzip -q /tmp/httpx.zip -d /tmp/httpx_extract && \
    cp /tmp/httpx_extract/httpx /app/tools/bin/httpx && \
    chmod +x /app/tools/bin/httpx && \
    rm -rf /tmp/httpx.zip /tmp/httpx_extract || true

# trivy
RUN curl -fsSL https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz -o /tmp/trivy.tar.gz 2>/dev/null && \
    tar -xzf /tmp/trivy.tar.gz -C /tmp/trivy_extract 2>/dev/null; mkdir -p /tmp/trivy_extract && \
    tar -xzf /tmp/trivy.tar.gz -C /tmp/trivy_extract && \
    cp /tmp/trivy_extract/trivy /app/tools/bin/trivy && \
    chmod +x /app/tools/bin/trivy && \
    rm -rf /tmp/trivy.tar.gz /tmp/trivy_extract || true

# Java and Ghidra (optional, large - comment out to reduce image size)
# RUN curl -fsSL https://github.com/adoptium/temurin17-binaries/releases/download/jdk-17.0.13%2B11/OpenJDK17U-jdk_x64_linux_hotspot_17.0.13_11.tar.gz -o /tmp/jdk.tar.gz && \
#     mkdir -p /app/tools/jdk && tar -xzf /tmp/jdk.tar.gz -C /app/tools/jdk --strip-components=1 && \
#     rm -f /tmp/jdk.tar.gz

ENV NMAP_BIN=/app/tools/bin/nmap
ENV TSHARK_BIN=/app/tools/bin/tshark
ENV CAPINFOS_BIN=/app/tools/bin/capinfos
ENV NUCLEI_BIN=/app/tools/bin/nuclei
ENV SUBFINDER_BIN=/app/tools/bin/subfinder
ENV HTTPX_BIN=/app/tools/bin/httpx
ENV TRIVY_BIN=/app/tools/bin/trivy

EXPOSE 3000

CMD ["node", "dist/index.js"]