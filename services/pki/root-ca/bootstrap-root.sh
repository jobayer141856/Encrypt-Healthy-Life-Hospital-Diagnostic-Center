#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="/root-ca"
PUBLIC_DIR="/certs/public"
CONF="/etc/pki/openssl-root.cnf"

mkdir -p "${ROOT_DIR}/private" "${ROOT_DIR}/certs" "${ROOT_DIR}/crl" "${ROOT_DIR}/newcerts" "${PUBLIC_DIR}"
chmod 700 "${ROOT_DIR}/private"

if [ ! -f "${ROOT_DIR}/index.txt" ]; then
    touch "${ROOT_DIR}/index.txt"
    echo "1000" > "${ROOT_DIR}/serial"
    echo "1000" > "${ROOT_DIR}/crlnumber"
fi

# 1. Generate encrypted Offline Root CA key & self-signed cert (ECDSA P-384)
if [ ! -f "${ROOT_DIR}/private/root.key" ]; then
    echo "[ROOT-CA] Generating high-entropy passphrase inside isolated root_ca_vault..."
    openssl rand -hex 32 > "${ROOT_DIR}/private/.root.pass"
    chmod 400 "${ROOT_DIR}/private/.root.pass"

    echo "[ROOT-CA] Generating ECDSA P-384 encrypted Offline Root CA key..."
    openssl ecparam -name secp384r1 -genkey -noout | \
        openssl pkcs8 -topk8 -aes-256-cbc -passout "file:${ROOT_DIR}/private/.root.pass" \
        -out "${ROOT_DIR}/private/root.key"
    chmod 400 "${ROOT_DIR}/private/root.key"

    echo "[ROOT-CA] Self-signing Healthy Life Hospital & Diagnostic Center Root CA (10 years)..."
    openssl req -config "${CONF}" \
        -key "${ROOT_DIR}/private/root.key" \
        -passin "file:${ROOT_DIR}/private/.root.pass" \
        -new -x509 -days 3650 -sha384 -extensions v3_root_ca \
        -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Root Security Authority/CN=Healthy Life Hospital and Diagnostic Center Root CA" \
        -out "${ROOT_DIR}/certs/root.crt"
    chmod 444 "${ROOT_DIR}/certs/root.crt"
fi

# 2. Sign Issuing CA CSR (generated inside SoftHSM2)
if [ -f "${PUBLIC_DIR}/csr/issuing.csr" ] && [ ! -f "${PUBLIC_DIR}/issuing.crt" ]; then
    echo "[ROOT-CA] Signing Online Issuing CA CSR (pathlen:0, 3 years)..."
    openssl ca -batch -config "${CONF}" \
        -passin "file:${ROOT_DIR}/private/.root.pass" \
        -extensions v3_issuing_ca \
        -days 1095 -notext -md sha384 \
        -in "${PUBLIC_DIR}/csr/issuing.csr" \
        -out "${PUBLIC_DIR}/issuing.crt"
    chmod 444 "${PUBLIC_DIR}/issuing.crt"
fi

# 3. Publish Root Certificate, CA Chain, and initial Root CRL (public materials ONLY)
cp "${ROOT_DIR}/certs/root.crt" "${PUBLIC_DIR}/root.crt"
if [ -f "${PUBLIC_DIR}/issuing.crt" ]; then
    cat "${PUBLIC_DIR}/issuing.crt" "${PUBLIC_DIR}/root.crt" > "${PUBLIC_DIR}/ca-chain.pem"
    chmod 444 "${PUBLIC_DIR}/ca-chain.pem"
fi

echo "[ROOT-CA] Generating Root CRL..."
openssl ca -config "${CONF}" -gencrl \
    -passin "file:${ROOT_DIR}/private/.root.pass" \
    -out "${ROOT_DIR}/crl/root.crl"
cp "${ROOT_DIR}/crl/root.crl" "${PUBLIC_DIR}/root.crl"
chmod 444 "${PUBLIC_DIR}/root.crl"

echo "[ROOT-CA] Fingerprint (SHA-256):"
openssl x509 -in "${PUBLIC_DIR}/root.crt" -noout -fingerprint -sha256
echo "[ROOT-CA] Ceremony complete. Shutting down Offline Root CA container."
