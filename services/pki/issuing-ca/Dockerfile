FROM python:3.12-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssl \
    softhsm2 \
    opensc \
    libengine-pkcs11-openssl \
    curl \
    procps \
    && rm -rf /var/lib/apt/lists/*

# Symlink pkcs11 OpenSSL engine to a stable architecture-independent path
RUN PKCS11_SO=$(find /usr/lib -name "pkcs11.so" | head -n 1) && \
    echo "Found OpenSSL PKCS#11 engine at: ${PKCS11_SO}" && \
    ln -sf "${PKCS11_SO}" /usr/lib/pkcs11-engine.so

RUN pip install --no-cache-dir \
    fastapi==0.115.6 \
    uvicorn==0.34.0 \
    httpx==0.28.1 \
    cryptography==44.0.0

ENV CERT_SAN="DNS:placeholder.healthylife.test"
ENV SOFTHSM2_CONF="/etc/softhsm/softhsm2.conf"
ENV PKCS11_MODULE_PATH="/usr/lib/softhsm/libsofthsm2.so"

WORKDIR /app
COPY init-hsm.sh /usr/local/bin/init-hsm.sh
COPY bootstrap-certs.sh /usr/local/bin/bootstrap-certs.sh
COPY entrypoint.sh /usr/local/bin/entrypoint.sh
COPY ca_gateway.py /app/ca_gateway.py
COPY ca_cli.py /app/ca_cli.py

RUN chmod +x /usr/local/bin/init-hsm.sh /usr/local/bin/bootstrap-certs.sh /usr/local/bin/entrypoint.sh

EXPOSE 8080 8888
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
