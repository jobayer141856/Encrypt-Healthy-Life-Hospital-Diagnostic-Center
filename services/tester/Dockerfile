FROM python:3.12-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssl \
    curl \
    iproute2 \
    git \
    bsdmainutils \
    dnsutils \
    procps \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Install testssl.sh at image build time so scans work 100% offline inside healthylife_net
RUN git clone --depth 1 https://github.com/drwetter/testssl.sh.git /opt/testssl.sh && \
    ln -sf /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh

RUN pip install --no-cache-dir \
    pytest==8.3.4 \
    httpx==0.28.1 \
    cryptography==44.0.0

WORKDIR /app
COPY tests /app/tests
COPY run_tls_scan.sh /app/run_tls_scan.sh
COPY run_demo.py /app/run_demo.py

RUN chmod +x /app/run_tls_scan.sh /app/run_demo.py
