FROM node:20-slim AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    wget \
    unzip \
    tar \
    && rm -rf /var/lib/apt/lists/*

COPY package*.json ./
RUN npm ci --production=false

COPY src/ ./src/
COPY tsconfig.json ./
RUN npm run build

FROM node:20-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app/dist ./dist
COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/package.json ./

RUN mkdir -p /app/tools/bin

RUN curl -fsSL https://github.com/andrew-d/static-binaries/raw/master/binaries/linux/x86_64/nmap -o /app/tools/bin/nmap 2>/dev/null || true
RUN chmod +x /app/tools/bin/nmap 2>/dev/null || true

RUN curl -fsSL https://github.com/mosajjal/binary-tools/raw/master/tshark -o /app/tools/bin/tshark 2>/dev/null || true
RUN curl -fsSL https://github.com/mosajjal/binary-tools/raw/master/capinfos -o /app/tools/bin/capinfos 2>/dev/null || true
RUN chmod +x /app/tools/bin/tshark /app/tools/bin/capinfos 2>/dev/null || true

RUN curl -fsSL https://github.com/projectdiscovery/nuclei/releases/download/v3.3.0/nuclei_3.3.0_linux_amd64.zip -o /tmp/nuclei.zip 2>/dev/null && \
    unzip -q /tmp/nuclei.zip -d /tmp/nuclei_extract && \
    cp /tmp/nuclei_extract/nuclei /app/tools/bin/nuclei && \
    chmod +x /app/tools/bin/nuclei && \
    rm -rf /tmp/nuclei.zip /tmp/nuclei_extract || true

RUN curl -fsSL https://github.com/projectdiscovery/subfinder/releases/download/v2.6.7/subfinder_2.6.7_linux_amd64.zip -o /tmp/subfinder.zip 2>/dev/null && \
    unzip -q /tmp/subfinder.zip -d /tmp/subfinder_extract && \
    cp /tmp/subfinder_extract/subfinder /app/tools/bin/subfinder && \
    chmod +x /app/tools/bin/subfinder && \
    rm -rf /tmp/subfinder.zip /tmp/subfinder_extract || true

RUN curl -fsSL https://github.com/projectdiscovery/httpx/releases/download/v1.6.0/httpx_1.6.0_linux_amd64.zip -o /tmp/httpx.zip 2>/dev/null && \
    unzip -q /tmp/httpx.zip -d /tmp/httpx_extract && \
    cp /tmp/httpx_extract/httpx /app/tools/bin/httpx && \
    chmod +x /app/tools/bin/httpx && \
    rm -rf /tmp/httpx.zip /tmp/httpx_extract || true

RUN curl -fsSL https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz -o /tmp/trivy.tar.gz 2>/dev/null && \
    mkdir -p /tmp/trivy_extract && \
    tar -xzf /tmp/trivy.tar.gz -C /tmp/trivy_extract && \
    cp /tmp/trivy_extract/trivy /app/tools/bin/trivy && \
    chmod +x /app/tools/bin/trivy && \
    rm -rf /tmp/trivy.tar.gz /tmp/trivy_extract || true

ENV NMAP_BIN=/app/tools/bin/nmap
ENV TSHARK_BIN=/app/tools/bin/tshark
ENV CAPINFOS_BIN=/app/tools/bin/capinfos
ENV NUCLEI_BIN=/app/tools/bin/nuclei
ENV SUBFINDER_BIN=/app/tools/bin/subfinder
ENV HTTPX_BIN=/app/tools/bin/httpx
ENV TRIVY_BIN=/app/tools/bin/trivy

EXPOSE 3000

CMD ["node", "dist/index.js"]