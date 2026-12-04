#!/usr/bin/env bash
set -euo pipefail

CA_DIR="/issuing-ca"
PUBLIC_DIR="/certs/public"
CONF="/etc/pki/openssl-issuing.cnf"
MODULE="/usr/lib/softhsm/libsofthsm2.so"

mkdir -p "${CA_DIR}/private" "${CA_DIR}/certs" "${CA_DIR}/crl" "${CA_DIR}/newcerts" "${CA_DIR}/tsa" \
         "${PUBLIC_DIR}/csr" "${PUBLIC_DIR}/monitored" /var/lib/softhsm/tokens
chmod 700 "${CA_DIR}/private"

if [ ! -f "${CA_DIR}/index.txt" ]; then
    touch "${CA_DIR}/index.txt"
    echo "2000" > "${CA_DIR}/serial"
    echo "2000" > "${CA_DIR}/crlnumber"
    echo "01"   > "${CA_DIR}/tsa/tsaserial"
fi

if [ ! -f "${CA_DIR}/private/.hsm.pin" ]; then
    echo "[ISSUING-CA / X2] Generating random SoftHSM2 User PIN & SO PIN..."
    openssl rand -hex 12 > "${CA_DIR}/private/.hsm.pin"
    openssl rand -hex 12 > "${CA_DIR}/private/.hsm.sopin"
    chmod 400 "${CA_DIR}/private/.hsm.pin" "${CA_DIR}/private/.hsm.sopin"
fi

HSM_PIN=$(cat "${CA_DIR}/private/.hsm.pin")
HSM_SOPIN=$(cat "${CA_DIR}/private/.hsm.sopin")

# Initialize SoftHSM2 token if not yet present
if ! softhsm2-util --show-slots | grep -q "HealthyLifeCA"; then
    echo "[ISSUING-CA / X2] Initializing SoftHSM2 PKCS#11 token 'HealthyLifeCA'..."
    softhsm2-util --init-token --free --label "HealthyLifeCA" --so-pin "${HSM_SOPIN}" --pin "${HSM_PIN}"
fi

# Generate non-exportable RSA-3072 Issuing-CA keypair directly INSIDE SoftHSM2
if ! pkcs11-tool --module "${MODULE}" --token-label "HealthyLifeCA" --login --pin "${HSM_PIN}" --list-objects 2>/dev/null | grep -q "healthylife-issuing-ca"; then
    echo "[ISSUING-CA / X2] Generating non-exportable RSA-3072 Issuing CA keypair inside SoftHSM2..."
    pkcs11-tool --module "${MODULE}" \
        --token-label "HealthyLifeCA" \
        --login --pin "${HSM_PIN}" \
        --keypairgen --key-type rsa:3072 \
        --id 01 --label "healthylife-issuing-ca"
fi

echo "[ISSUING-CA / X2] Verifying PKCS#11 token object flags (must be sensitive & non-extractable):"
pkcs11-tool --module "${MODULE}" --token-label "HealthyLifeCA" --login --pin "${HSM_PIN}" --list-objects

# Create Issuing CA CSR using PKCS#11 engine (private key NEVER leaves SoftHSM2)
if [ ! -f "${PUBLIC_DIR}/csr/issuing.csr" ]; then
    echo "[ISSUING-CA / X2] Generating Issuing CA CSR through SoftHSM2 PKCS#11..."
    export CERT_SAN="DNS:ca.healthylife.test"
    openssl req -new -config "${CONF}" \
        -engine pkcs11 -keyform engine \
        -key "pkcs11:token=HealthyLifeCA;object=healthylife-issuing-ca;type=private;pin-value=${HSM_PIN}" \
        -sha256 \
        -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Online Issuing CA/CN=Healthy Life Hospital and Diagnostic Center Issuing CA" \
        -out "${PUBLIC_DIR}/csr/issuing.csr"
    echo "[ISSUING-CA / X2] Issuing CA CSR ready at ${PUBLIC_DIR}/csr/issuing.csr for Offline Root CA signing."
fi
