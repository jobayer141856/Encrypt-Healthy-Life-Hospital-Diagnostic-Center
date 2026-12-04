#!/usr/bin/env bash
set -euo pipefail

CA_DIR="/issuing-ca"
PUBLIC_DIR="/certs/public"
CONF="/etc/pki/openssl-issuing.cnf"
HSM_PIN=$(cat "${CA_DIR}/private/.hsm.pin")
HSM_URI="pkcs11:token=HealthyLifeCA;object=healthylife-issuing-ca;type=private;pin-value=${HSM_PIN}"

if [ ! -f "${PUBLIC_DIR}/issuing.crt" ]; then
    echo "[ERROR] ${PUBLIC_DIR}/issuing.crt not found! Run Offline Root CA ceremony first."
    exit 1
fi

mkdir -p /secrets/gateway /secrets/portal /secrets/branch /secrets/tester/rogue "${PUBLIC_DIR}/monitored"

sign_csr() {
    local csr="$1"
    local out="$2"
    local ext="$3"
    local days="$4"
    local san="${5:-DNS:placeholder.healthylife.test}"
    CERT_SAN="${san}" openssl ca -batch -config "${CONF}" \
        -engine pkcs11 -keyform engine -keyfile "${HSM_URI}" \
        -extensions "${ext}" -days "${days}" -notext -md sha256 \
        -in "${csr}" -out "${out}"
}

refresh_crl() {
    CERT_SAN="DNS:ca.healthylife.test" openssl ca -config "${CONF}" -gencrl \
        -engine pkcs11 -keyform engine -keyfile "${HSM_URI}" \
        -out "${PUBLIC_DIR}/issuing.crl"
    cat "${PUBLIC_DIR}/issuing.crl" "${PUBLIC_DIR}/root.crl" > "${PUBLIC_DIR}/crl-chain.pem"
    chmod 444 "${PUBLIC_DIR}/issuing.crl" "${PUBLIC_DIR}/crl-chain.pem"
}

if [ -f "${CA_DIR}/.bootstrapped" ]; then
    echo "[ISSUING-CA] Certificates already bootstrapped; refreshing CRL..."
    refresh_crl
    exit 0
fi

echo "[ISSUING-CA] Issuing operational certificates via SoftHSM2 PKCS#11..."

# 1. OCSP Responder Certificate
openssl ecparam -name prime256v1 -genkey -noout -out "${CA_DIR}/private/ocsp.key"
chmod 400 "${CA_DIR}/private/ocsp.key"
openssl req -new -key "${CA_DIR}/private/ocsp.key" \
    -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=PKI OCSP/CN=ocsp.healthylife.test" \
    -out /tmp/ocsp.csr
sign_csr /tmp/ocsp.csr "${CA_DIR}/certs/ocsp.crt" ocsp_ext 365
cp "${CA_DIR}/certs/ocsp.crt" "${PUBLIC_DIR}/monitored/ocsp.crt"

# 2. Local RFC 3161 Timestamp Authority (TSA) Certificate (RSA-2048 for broad TSA compatibility)
openssl genrsa -out "${CA_DIR}/private/tsa.key" 2048
chmod 400 "${CA_DIR}/private/tsa.key"
openssl req -new -key "${CA_DIR}/private/tsa.key" \
    -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Timestamp Authority/CN=tsa.healthylife.test" \
    -out /tmp/tsa.csr
sign_csr /tmp/tsa.csr "${CA_DIR}/certs/tsa.crt" tsa_ext 365
cp "${CA_DIR}/certs/tsa.crt" "${PUBLIC_DIR}/tsa.crt"
cp "${CA_DIR}/certs/tsa.crt" "${PUBLIC_DIR}/monitored/tsa.crt"

# 3. Portal Server Certificate (portal.healthylife.test — 90 days)
openssl ecparam -name prime256v1 -genkey -noout -out /secrets/gateway/portal.key
chmod 400 /secrets/gateway/portal.key
openssl req -new -key /secrets/gateway/portal.key \
    -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Patient and Doctor Portal/CN=portal.healthylife.test" \
    -out /tmp/portal.csr
sign_csr /tmp/portal.csr /secrets/gateway/portal.crt server_portal_ext 90 "DNS:portal.healthylife.test"
cat /secrets/gateway/portal.crt "${PUBLIC_DIR}/issuing.crt" > /secrets/gateway/portal.fullchain.pem
cp /secrets/gateway/portal.crt "${PUBLIC_DIR}/monitored/portal.crt"

# 4. Upload Server Certificate (upload.healthylife.test — 90 days)
openssl ecparam -name prime256v1 -genkey -noout -out /secrets/gateway/upload.key
chmod 400 /secrets/gateway/upload.key
openssl req -new -key /secrets/gateway/upload.key \
    -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Branch Upload Service/CN=upload.healthylife.test" \
    -out /tmp/upload.csr
sign_csr /tmp/upload.csr /secrets/gateway/upload.crt server_upload_ext 90 "DNS:upload.healthylife.test"
cat /secrets/gateway/upload.crt "${PUBLIC_DIR}/issuing.crt" > /secrets/gateway/upload.fullchain.pem
cp /secrets/gateway/upload.crt "${PUBLIC_DIR}/monitored/upload.crt"

# 5. Authorized Branch Client Certificate (branch-01 — 14 days short-lived)
openssl ecparam -name prime256v1 -genkey -noout -out /secrets/branch/branch-01.key
chmod 400 /secrets/branch/branch-01.key
openssl req -new -key /secrets/branch/branch-01.key \
    -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Dhanmondi Branch/CN=branch-01.healthylife.test" \
    -out /tmp/branch-01.csr
sign_csr /tmp/branch-01.csr /secrets/branch/branch-01.crt branch_client_ext 14 "DNS:branch-01.healthylife.test"
cp /secrets/branch/branch-01.crt "${PUBLIC_DIR}/monitored/branch-01.crt"

# 6. Legacy Branch Proxy Client Certificate (branch-03 — 14 days short-lived)
openssl ecparam -name prime256v1 -genkey -noout -out /secrets/branch/branch-03-legacy.key
chmod 400 /secrets/branch/branch-03-legacy.key
openssl req -new -key /secrets/branch/branch-03-legacy.key \
    -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Uttara Legacy Proxy/CN=legacy-proxy.branch-03.healthylife.test" \
    -out /tmp/branch-03.csr
sign_csr /tmp/branch-03.csr /secrets/branch/branch-03-legacy.crt branch_client_ext 14 "DNS:legacy-proxy.branch-03.healthylife.test"
cp /secrets/branch/branch-03-legacy.crt "${PUBLIC_DIR}/monitored/branch-03-legacy.crt"

# 7. Per-Pathologist Document Signing Certificates (R8 — RSA 3072 for pyHanko/PAdES)
for doc in "dr-rahman:Dr. A. Rahman (Senior Pathologist)" "dr-karim:Dr. S. Karim (Consultant Pathologist)"; do
    slug="${doc%%:*}"
    cn="${doc#*:}"
    openssl genrsa -out "/secrets/portal/${slug}.key" 3072
    chmod 400 "/secrets/portal/${slug}.key"
    openssl req -new -key "/secrets/portal/${slug}.key" \
        -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Pathology Department/CN=${cn}" \
        -out "/tmp/${slug}.csr"
    sign_csr "/tmp/${slug}.csr" "/secrets/portal/${slug}.crt" doc_sign_ext 365
    cp "/secrets/portal/${slug}.crt" "${PUBLIC_DIR}/monitored/${slug}.crt"
done

# 8. Isolated Test Fixtures (for TC-02, TC-04, TC-05, TC-08, TC-09, TC-10)
# 8a. Revocable branch cert (TC-09)
openssl ecparam -name prime256v1 -genkey -noout -out /secrets/tester/branch-02-revoke.key
openssl req -new -key /secrets/tester/branch-02-revoke.key \
    -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Mirpur Branch/CN=branch-02.healthylife.test" \
    -out /tmp/branch-02.csr
sign_csr /tmp/branch-02.csr /secrets/tester/branch-02-revoke.crt branch_client_ext 14 "DNS:branch-02.healthylife.test"
cp /secrets/tester/branch-02-revoke.crt "${PUBLIC_DIR}/monitored/branch-02-revoke.crt"

# 8b. Already-expired branch cert (TC-08)
openssl ecparam -name prime256v1 -genkey -noout -out /secrets/tester/branch-expired.key
openssl req -new -key /secrets/tester/branch-expired.key \
    -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Expired Test Device/CN=expired-branch.healthylife.test" \
    -out /tmp/branch-expired.csr
CERT_SAN="DNS:expired-branch.healthylife.test" openssl ca -batch -config "${CONF}" \
    -engine pkcs11 -keyform engine -keyfile "${HSM_URI}" \
    -extensions branch_client_ext \
    -startdate 20240101000000Z -enddate 20240102000000Z -notext -md sha256 \
    -in /tmp/branch-expired.csr -out /secrets/tester/branch-expired.crt

# 8c. Near-expiry branch cert (3 days left — triggers EXPIRY_CRITICAL in TC-10)
openssl ecparam -name prime256v1 -genkey -noout -out /secrets/tester/branch-near-expiry.key
openssl req -new -key /secrets/tester/branch-near-expiry.key \
    -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Banani Branch/CN=near-expiry-branch.healthylife.test" \
    -out /tmp/branch-near-expiry.csr
sign_csr /tmp/branch-near-expiry.csr /secrets/tester/branch-near-expiry.crt branch_client_ext 3 "DNS:near-expiry-branch.healthylife.test"
cp /secrets/tester/branch-near-expiry.crt "${PUBLIC_DIR}/monitored/branch-near-expiry.crt"

# 8d. Wrong-type cert (doc_sign cert presented for branch mTLS in TC-05)
openssl genrsa -out /secrets/tester/wrong-type-docsign.key 2048
openssl req -new -key /secrets/tester/wrong-type-docsign.key \
    -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Wrong Type Test/CN=docsign-misuse.healthylife.test" \
    -out /tmp/wrong-type-docsign.csr
sign_csr /tmp/wrong-type-docsign.csr /secrets/tester/wrong-type-docsign.crt doc_sign_ext 30

# 8e. Client cert intended to be misused as a TLS server cert (TC-04)
openssl ecparam -name prime256v1 -genkey -noout -out /secrets/tester/client-as-server.key
openssl req -new -key /secrets/tester/client-as-server.key \
    -subj "/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Branch Misuse Test/CN=portal.healthylife.test" \
    -out /tmp/client-as-server.csr
sign_csr /tmp/client-as-server.csr /secrets/tester/client-as-server.crt branch_client_ext 14 "DNS:portal.healthylife.test"

# 8f. Separate Untrusted Rogue CA + Rogue Branch Cert (TC-02)
openssl ecparam -name prime256v1 -genkey -noout -out /secrets/tester/rogue/rogue-ca.key
openssl req -x509 -new -key /secrets/tester/rogue/rogue-ca.key -days 30 -sha256 \
    -subj "/C=BD/O=Untrusted Rogue Test CA/CN=Rogue Test CA" \
    -out /secrets/tester/rogue/rogue-ca.crt
openssl ecparam -name prime256v1 -genkey -noout -out /secrets/tester/rogue/rogue-branch.key
openssl req -new -key /secrets/tester/rogue/rogue-branch.key \
    -subj "/C=BD/O=Untrusted Rogue Test CA/CN=rogue-branch.healthylife.test" \
    -out /tmp/rogue-branch.csr
openssl x509 -req -in /tmp/rogue-branch.csr \
    -CA /secrets/tester/rogue/rogue-ca.crt -CAkey /secrets/tester/rogue/rogue-ca.key -CAcreateserial \
    -days 14 -sha256 -out /secrets/tester/rogue/rogue-branch.crt

# Clean temporary CSRs
rm -f /tmp/*.csr

# Generate initial CRL and concatenated CRL chain (Issuing + Root CRL)
refresh_crl

touch "${CA_DIR}/.bootstrapped"
echo "[ISSUING-CA] All certificates & CRLs issued via SoftHSM2 PKCS#11 successfully."
