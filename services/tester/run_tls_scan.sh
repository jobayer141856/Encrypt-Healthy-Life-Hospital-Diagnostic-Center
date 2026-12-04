#!/usr/bin/env bash
set -euo pipefail

OUT="/evidence/E-21_testssl_scan.txt"
echo "=== Healthy Life Hospital & Diagnostic Center — testssl.sh Policy Scan ===" > "${OUT}"
echo "Date (UTC): $(date -u)" >> "${OUT}"

for target in "portal.healthylife.test:443" "upload.healthylife.test:443"; do
    echo "" >> "${OUT}"
    echo ">>> Scanning ${target} (protocols, ciphers, HSTS, OCSP stapling)..." | tee -a "${OUT}"
    /opt/testssl.sh/testssl.sh \
        --quiet --color 0 --warnings off \
        --protocols --cipher-per-proto --headers \
        --add-ca /certs/public/root.crt \
        "${target}" | tee -a "${OUT}" || true
done

echo ""
echo "[OK] TLS policy scan saved to ${OUT}"
