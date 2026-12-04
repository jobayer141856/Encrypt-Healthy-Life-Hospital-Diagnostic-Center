#!/usr/bin/env bash
set -euo pipefail

echo "[TLS-GATEWAY] Waiting for certificates and CRL chain..."
for i in $(seq 1 60); do
    if [ -f /secrets/gateway/portal.fullchain.pem ] && [ -f /secrets/gateway/upload.fullchain.pem ] && [ -f /certs/public/crl-chain.pem ]; then
        break
    fi
    sleep 1
done

nginx -t

# Hot-reload Nginx whenever CRL or renewed server certs change (< 2s revocation propagation)
watch_files() {
    local last_hash=""
    while true; do
        local current_hash
        current_hash=$(sha256sum /certs/public/crl-chain.pem /secrets/gateway/portal.fullchain.pem /secrets/gateway/upload.fullchain.pem 2>/dev/null | sha256sum | awk '{print $1}')
        if [ -n "${last_hash}" ] && [ "${current_hash}" != "${last_hash}" ]; then
            echo "[TLS-GATEWAY] Detected CRL or certificate update — reloading Nginx seamlessly..."
            nginx -t && nginx -s reload || true
        fi
        last_hash="${current_hash}"
        sleep 2
    done
}

watch_files &
echo "[TLS-GATEWAY] Starting hardened Nginx TLS/mTLS Gateway..."
exec nginx -g "daemon off;"
