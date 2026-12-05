#!/usr/bin/env bash
set -euo pipefail

/usr/local/bin/bootstrap-certs.sh

echo "[ISSUING-CA] Starting OpenSSL OCSP Responder on :8888..."
openssl ocsp \
    -port 8888 \
    -index /issuing-ca/index.txt \
    -CA /certs/public/ca-chain.pem \
    -rkey /issuing-ca/private/ocsp.key \
    -rsigner /issuing-ca/certs/ocsp.crt \
    -ndays 1 \
    -text -out /var/log/healthylife/ocsp.log &

echo "[ISSUING-CA] Starting Dual-Approval CA Gateway + CRL + TSA API on :8080..."
exec uvicorn ca_gateway:app --host 0.0.0.0 --port 8080
