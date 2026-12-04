# Implementation Plan — Encrypt-Healthy-Life-Hospital-Diagnostic-Center (Docker PKI & Secure Communication Lab)

## Goal Description

Build the complete, self-contained, **Dockerized technical lab** for **Encrypt-Healthy-Life-Hospital-Diagnostic-Center** (*Healthy Life Hospital & Diagnostic Center*), fulfilling the CSE487 Track 2 PKI and Secure Communication specification at the **"Excellent" band for a 5-member group** (all core technical controls **R4–R9, R12, R13** + **3 extensions: X2, X4, X6**).

This plan covers **strictly the working Docker project/system** (no academic report, slides, or essays), while automatically generating sanitized configs, structured audit logs, benchmark metrics, and labeled test evidence (`E-01`..`E-25`) ready for your demonstration and viva.

---

## Locked-In Design Decisions (5-Member Group — Excellent Band)

| Decision Area | Locked Choice | Why It Fits the Spec |
| :--- | :--- | :--- |
| **Organization & Domain** | **Healthy Life Hospital & Diagnostic Center** (`*.healthylife.test`, Docker network `healthylife_net`) | Strictly uses RFC 2606 reserved `.test` TLD and synthetic data only (Spec §14). |
| **Extension 1 — X2** | **SoftHSM2 (PKCS#11)** non-exportable Issuing-CA key (`CKA_EXTRACTABLE=FALSE`) | Solves the "no hardware HSM" budget constraint & proves the CA key cannot be exported even under AI social-engineering pressure. |
| **Extension 2 — X4** | **Append-Only Hash-Chained Issuance Log + Policy Watchdog** | Tamper-evident SHA-256 chain of every issued cert; raises an immediate `POLICY_VIOLATION` alert on any out-of-policy issuance. |
| **Extension 3 — X6** | **OCSP Stapling + Simulated Link-Loss Benchmark** | Measures TLS handshake latency and verifies revocation fallback under normal, degraded, and link-down conditions. |
| **PDF Signing (R8)** | **Per-Pathologist Signing Certs** (`dr-rahman`, `dr-karim`) + **Local RFC 3161 TSA** | Individual non-repudiation for visa/job medical reports; revoking one compromised pathologist does not stop the remaining pathologists. |
| **Revocation Unreachable (R7)** | **Fail-Open (4-hour bounded grace) + OCSP Stapling + Short-Lived Branch Certs + Alert** | Guarantees 24/7 emergency reports within 1 hour during broadband drops while capping exposure window and alerting IT immediately. |
| **Old Branch PC (R5)** | **Isolated Local Legacy-Proxy Wrapper** (keeps head-office strictly TLS 1.3 / strong TLS 1.2) | Protects the central upload server from TLS 1.0/weak-cipher downgrade while keeping the legacy branch PC operational until upgrade. |

---

## User Review Required

> [!WARNING]
> **Private Key & Lab Isolation Hygiene (Spec §6 & §14):**
> - **Zero private keys or passphrases are ever committed to Git.** All keys, SoftHSM2 tokens, passphrases, and certs are created inside Docker named volumes at bootstrap time.
> - **Offline Root CA:** `root-ca` runs only under Docker Compose profile `--profile root-ca` during bootstrap/signing ceremonies and stays **stopped/offline** during normal operation and testing.
> - **Host OS Untouched:** The lab Root CA certificate is **never** installed on your Windows host or everyday browser. All HTTPS, mTLS, TLS scan, and PDF tests execute inside the isolated Docker network (`internal: true`).

---

## System Architecture (Docker Topology)

All online containers communicate exclusively over `healthylife_net` (`internal: true`). Hostnames (`*.healthylife.test`) resolve internally via Docker network aliases.

```mermaid
flowchart TB
    subgraph Offline["Offline Tier (Profile: root-ca — Stopped After Ceremony)"]
        RootCA["root-ca\nHealthy Life Offline Root CA\n(ECDSA P-384 / RSA 4096)"]
    end

    subgraph InternalNet["Isolated Docker Network: healthylife_net (internal: true)"]
        subgraph PKITier["PKI, HSM & Governance Tier"]
            IssuingCA["issuing-ca\nSoftHSM2 PKCS#11 Token (X2)\n+ Dual-Approval CA Gateway (R13)\n+ HTTP CRL & OCSP Responder (R7)\n+ RFC 3161 TSA (R8)"]
            Monitor["cert-monitor\nExpiry Warning Daemon (R7)\n+ Append-Only Hash-Chained CT Log\n& Policy Watchdog (X4)"]
        end

        subgraph HeadOffice["Head-Office Services Tier"]
            Gateway["tls-gateway (Nginx)\nportal.healthylife.test (:443/:80)\nupload.healthylife.test (:443 mTLS)\nTLS 1.3 / Strong 1.2 + HSTS + OCSP Stapling (R5, R6, X6)"]
            PortalApp["portal-app (FastAPI)\nPatient & Doctor Portal\n+ Per-Pathologist PDF Signer (pyHanko + TSA)\n+ Non-Technical Web PDF Verifier (R8)"]
            UploadApp["upload-app (FastAPI)\nBranch Upload API\n+ Secondary EKU & OCSP Grace Check (R6, R7)\n+ Structured JSON Audit Logs"]
        end

        subgraph BranchTier["Branch, Legacy & Verification Tier"]
            BranchClient["branch-client\nbranch-01.healthylife.test\n(mTLS Client Cert + Upload CLI)"]
            LegacyWrapper["legacy-branch-proxy\nLocal TLS-1.3/mTLS Wrapper\nfor Old Branch PC (R5)"]
            Tester["security-tester\nAutomated pytest Suite (TC-01..TC-20)\n+ testssl.sh + Link-Loss Simulator (X6)\n+ Evidence Collector"]
        end
    end

    RootCA -. "Signs Issuing CA CSR\n(Offline ceremony only)" .-> IssuingCA
    IssuingCA -- "Issues Certs via PKCS#11 (X2)\nCRL / OCSP Stapling" --> Gateway
    IssuingCA -- "CRL / OCSP / TSA" --> PortalApp
    IssuingCA -- "Issuance Events" --> Monitor
    Gateway -- "HTTPS Proxy" --> PortalApp
    Gateway -- "mTLS Verified Headers" --> UploadApp
    BranchClient -- "mTLS Upload" --> Gateway
    LegacyWrapper -- "Upgrades Old PC to TLS 1.3 mTLS" --> Gateway
    Tester -- "TC-01..TC-20 & Link-Loss Tests" --> Gateway
    Tester -- "Dual-Approval & SoftHSM2 Tests" --> IssuingCA
```

### 5-Member Technical Ownership Map (Viva & Demo Ready)

| Member | Primary Containers / Modules | Requirements Owned |
| :--- | :--- | :--- |
| **Member 1** | `root-ca`, `issuing-ca` (OpenSSL configs + **SoftHSM2 PKCS#11**) | **R4, X2** (Two-tier PKI, Certificate Policy profiles, non-exportable CA key) |
| **Member 2** | `tls-gateway` (Nginx TLS 1.3/1.2, HSTS, mTLS, EKU enforcement), `legacy-branch-proxy` | **R5, R6** (TLS hardening, downgrade defense, branch mTLS, legacy PC wrapper) |
| **Member 3** | `issuing-ca` (CRL + OCSP responder), `tls-gateway` (OCSP stapling + hot CRL reload), link-loss tests | **R7, X6** (Revocation, renewal, 4h bounded fail-open, OCSP stapling latency/link-loss) |
| **Member 4** | `portal-app` (Patient/Doctor UI, `pyHanko` per-pathologist signer, RFC 3161 TSA, Web PDF verifier) | **R8** (Signed PDF reports, tamper detection, revoked-signer detection, doctor UX) |
| **Member 5** | `ca_gateway.py` (Dual-Approval AI-threat workflow), `cert-monitor` (Expiry + **Append-Only Log**), `security-tester` | **R9, R12, R13, X4** (Key lifecycle, AI impersonation defense, CT policy watchdog, 20-test suite) |

---

## Proposed Changes

All files will be created inside `F:\Encrypt-Healthy-Life-Hospital-Diagnostic-Center\`.

### 1. Core Orchestration & Security Hygiene

#### [NEW] `.gitignore`
Blocks all generated private keys, passphrases, SoftHSM2 token databases, runtime certs, SQLite files, and `.env` files (`*.key`, `*.pem`, `*.p12`, `*.pfx`, `*.pass`, `pki-runtime/`, `softhsm/`, `evidence/raw/`, `.env`).

#### [NEW] `docker-compose.yml`
- Internal isolated bridge network `healthylife_net` (`internal: true`).
- Named volumes: `root_ca_vault`, `issuing_ca_vault`, `softhsm_tokens`, `certs_public`, `app_data`, `audit_logs`, `evidence_out`.
- `root-ca` assigned to `profiles: ["root-ca"]` so `docker compose up -d` never leaves Root CA running.
- `security-tester` & `issuing-ca` configured with `cap_add: [NET_ADMIN]` (only where needed for X6 `tc netem` / `iptables` simulated link-loss testing inside the isolated lab network).

#### [NEW] `scripts/lab.ps1`
One-command PowerShell orchestrator for Windows:
- `.\scripts\lab.ps1 bootstrap` — Builds images, runs offline Root CA ceremony, initializes SoftHSM2 token (X2), signs Issuing CA, **stops Root CA**, issues server/branch/pathologist/TSA/OCSP/test certs, starts all online services.
- `.\scripts\lab.ps1 status` — Shows running containers + verifies `root-ca` is **OFFLINE** and `healthylife_net` is `internal: true`.
- `.\scripts\lab.ps1 test` — Runs `pytest` (`TC-01`..`TC-20`) + `testssl.sh` scan + saves labeled evidence (`E-01`..`E-25`) to `./evidence/`.
- `.\scripts\lab.ps1 revoke <name>` — Executes dual-approval revocation, rebuilds CRL, reloads Nginx, checks OCSP.
- `.\scripts\lab.ps1 renew <name>` — Renews a certificate with zero downtime.
- `.\scripts\lab.ps1 demo` — Walks through all 10 steps of Spec §11.2 + X2/X4/X6 highlights in exact demo order.
- `.\scripts\lab.ps1 export-sanitized` — Copies sanitized configs & certificate fingerprints (guaranteed zero private keys) to `./sanitized-export/`.
- `.\scripts\lab.ps1 destroy-keys` — Wipes all Docker CA/HSM volumes for end-of-semester cleanup (Spec §14).

---

### 2. Two-Tier PKI, SoftHSM2 (X2), Revocation (R7) & Dual-Approval Gateway (R13) (`services/pki/`)

#### [NEW] `services/pki/openssl-root.cnf` & `services/pki/openssl-issuing.cnf`
Strict RFC 5280 profiles for **Healthy Life Hospital & Diagnostic Center**:
- **Root CA:** `CN=Healthy Life Hospital & Diagnostic Center Root CA`, ECDSA P-384, 10 years, `CA:TRUE, pathlen:1`, `keyCertSign, cRLSign`.
- **Issuing CA (in SoftHSM2 — X2):** `CN=Healthy Life Hospital & Diagnostic Center Issuing CA`, RSA 3072 or ECDSA P-256 generated **inside SoftHSM2** with `CKA_SENSITIVE=TRUE`, `CKA_EXTRACTABLE=FALSE`, 3 years, `CA:TRUE, pathlen:0`, `keyCertSign, cRLSign`.
- **Server (`server_ext`):** 90-day validity, `keyUsage = critical, digitalSignature`, `extendedKeyUsage = serverAuth`, SANs `DNS:portal.healthylife.test` / `DNS:upload.healthylife.test`, CDP `http://ca.healthylife.test:8080/crl/issuing.crl`, AIA `OCSP;URI:http://ocsp.healthylife.test:8888`.
- **Branch Client (`branch_client_ext`):** **14-day short-lived** validity (supports R7 fail-open risk bound), `keyUsage = critical, digitalSignature`, `extendedKeyUsage = clientAuth`.
- **Pathologist Document Signing (`doc_sign_ext`):** 1-year validity, `keyUsage = critical, digitalSignature, nonRepudiation`, `extendedKeyUsage = emailProtection, 1.3.6.1.5.5.7.3.36` (Document Signing).
- **OCSP Responder (`ocsp_ext`):** `extendedKeyUsage = OCSPSigning`, `noCheck`.
- **Timestamp Authority (`tsa_ext`):** `extendedKeyUsage = critical, timeStamping`.
- **Isolated Test Fixtures:** Separate untrusted `rogue-ca`, already-expired branch cert, near-expiry cert (expires in 3 days), and revocable test certs.

#### [NEW] `services/pki/root-ca/` (`Dockerfile`, `bootstrap-root.sh`)
Creates encrypted Root CA key inside `root_ca_vault`, signs the Issuing CA CSR generated by SoftHSM2, exports only public `root.crt` & `root.crl` to `certs_public`, and exits cleanly so the Root CA remains **offline**.

#### [NEW] `services/pki/issuing-ca/` (`Dockerfile`, `init-hsm.sh`, `entrypoint.sh`, `ca_gateway.py`)
- **SoftHSM2 PKCS#11 Setup (X2):**
  - Initializes token `HealthyLifeCA`, generates Issuing-CA keypair directly inside SoftHSM2 with `--sensitive` and **non-exportable** flags, configures OpenSSL PKCS#11 provider/engine so every `openssl ca` / `openssl x509` signing operation executes inside the token without the private key ever touching disk as PEM.
- **HTTP CRL Distribution Point + Public Cert Bundle** on `:8080`.
- **OpenSSL OCSP Responder** on `:8888` serving live status from `index.txt` (plus a lab-only toggle endpoint/script to simulate OCSP link failure for X6 & R7 testing).
- **RFC 3161 TSA Responder** (`POST /tsa`) using `openssl ts -reply` with the `tsa_ext` certificate for signing PDF report timestamps (R8).
- **Dual-Approval CA Gateway (`ca_gateway.py`, FastAPI on `:8080`):**
  - Enforces **CSR-only workflow** (private keys never leave servers; any key-export request returns `403` and fires `CRITICAL_KEY_EXFIL_ATTEMPT` alert).
  - Enforces **2-person separation of duties** (`it_officer_1` requests → `PENDING_APPROVAL` + out-of-band verification code → `it_officer_2` or `chief_pathologist` approves → SoftHSM2 signs or revokes).
  - Blocks self-approval, missing second approval, or simulated "urgent Managing Director voice override" (`403` + `SECURITY_ALERT`).
  - Automatically posts every issued certificate to `cert-monitor` (X4 append-only log).

---

### 3. Hardened TLS, Mutual TLS & OCSP Stapling Gateway (`services/gateway/`)

#### [NEW] `services/gateway/` (`Dockerfile`, `nginx.conf`, `entrypoint.sh`)
- **HTTP `:80`:** `301` redirect to `https://$host$request_uri`.
- **`portal.healthylife.test:443`:**
  - Full chain (`leaf + Issuing CA`), `TLSv1.3` preferred + strong AEAD/ECDHE `TLSv1.2` only, `SSLv3`/`TLSv1.0`/`TLSv1.1` and weak ciphers disabled.
  - HSTS (`max-age=31536000; includeSubDomains`).
  - **OCSP Stapling (X6):** `ssl_stapling on; ssl_stapling_verify on; ssl_trusted_certificate /certs/ca-chain.pem;`.
- **`upload.healthylife.test:443` (Mutual TLS):**
  - Same hardened TLS + HSTS + OCSP Stapling.
  - `ssl_client_certificate /certs/ca-chain.pem;`, `ssl_crl /certs/issuing.crl;`, `ssl_verify_client on;`, `ssl_verify_depth 2;`.
  - Forwards `$ssl_client_escaped_cert`, `$ssl_client_s_dn`, `$ssl_client_serial`, `$ssl_client_verify` to `upload-app` for secondary EKU (`clientAuth`) and live OCSP grace-period checks.
  - Structured JSON TLS access/rejection log (`audit_logs/gateway_tls.jsonl`).
- **Hot CRL Reload Watcher:** Watches `issuing.crl` hash every 2 seconds and executes `nginx -s reload` seamlessly upon revocation.

---

### 4. Patient/Doctor Portal, PDF Signer/Verifier & Branch Upload App (`services/apps/`)

#### [NEW] `services/apps/portal-app/` (`Dockerfile`, `main.py`, `pdf_signer.py`, `templates/`)
- **Portal UI (`/`):** Clean, branded web interface for **Healthy Life Hospital & Diagnostic Center** displaying synthetic patient lab reports (e.g., `HL-2026-001` CBC, `HL-2026-002` Lipid Profile — 100% synthetic) with one-click signed PDF downloads.
- **Per-Pathologist Signing + TSA (`pdf_signer.py`):**
  - Generates PDF with `reportlab` including visible pathologist metadata + embeds cryptographic **PAdES digital signature** via `pyHanko` using either `dr-rahman` or `dr-karim` signing cert + attaches **RFC 3161 timestamp** from `http://ca.healthylife.test:8080/tsa`.
- **Non-Technical Doctor/Employer Verifier (`/verify` + `POST /api/reports/verify`):**
  - Drag-and-drop PDF upload page returning clear Green/Red cards:
    1. Cryptographic signature integrity (**VALID** vs **TAMPERED — Modified after signing**)
    2. Signer CN & trust chain to Healthy Life Root CA
    3. Document-Signing EKU verification
    4. Live CRL/OCSP signer revocation check (**ACTIVE** vs **REVOKED SIGNING KEY**)
    5. Verified RFC 3161 timestamp

#### [NEW] `services/apps/upload-app/` (`Dockerfile`, `main.py`)
- `POST /api/uploads`: Inspects forwarded client cert (`cryptography` library):
  - Rejects (`403`) if `ExtendedKeyUsage` lacks `CLIENT_AUTH` (blocks server/document-signing certs).
  - Performs live OCSP check against `http://ocsp.healthylife.test:8888`:
    - `GOOD` → accepts & stores synthetic sample registration in SQLite.
    - `REVOKED` → rejects (`403`), logs reason, stores **nothing**.
    - `UNREACHABLE` (link failure) → applies **R7 4-hour bounded fail-open**: checks last-known-good timestamp/cache; if `< 4h`, accepts with `X-Revocation-Status: FAIL-OPEN-GRACE` header and writes a `CRITICAL_OCSP_UNREACHABLE_FAILOPEN` alert; if `>= 4h`, fails closed (`503`).
- `GET /api/uploads/count`: Returns exact stored record count so tests prove **zero records stored** on every rejected upload.

---

### 5. Expiry Monitor & Append-Only Issuance Log Watchdog — X4 (`services/monitor/`)

#### [NEW] `services/monitor/` (`Dockerfile`, `monitor.py`)
- **Expiry Warning Engine (R7):** Scans all active certs every 30s (plus on-demand endpoint `POST /scan`); logs `EXPIRY_WARNING` (< 30 days) and `EXPIRY_CRITICAL` (< 7 days) to `audit_logs/expiry_alerts.jsonl`.
- **Append-Only Hash-Chained Issuance Log & Policy Watchdog (X4):**
  - Exposes `POST /log/issuance`, `GET /log/verify`, `GET /alerts`.
  - Appends every certificate to `audit_logs/ct_issuance_log.jsonl` with `prev_hash` → `entry_hash` SHA-256 chain.
  - Checks policy rules: domain must match `*.healthylife.test`, key size >= 256-bit EC / 2048-bit RSA, validity <= profile max, EKU matches profile, valid dual-approval ID present.
  - Immediately raises a `POLICY_VIOLATION` alert whenever an out-of-policy certificate is logged or detected.

---

### 6. Branch Client & Legacy PC Wrapper (`services/branch/`)

#### [NEW] `services/branch/` (`Dockerfile`, `upload_cli.py`, `legacy_proxy.py`)
- `branch-client`: Runs valid mTLS uploads as `branch-01.healthylife.test` with plain-language error messages for front-desk staff.
- `legacy-branch-proxy`: Demonstrates the isolated local TLS-1.3/mTLS upgrade proxy for the single non-upgradable old branch PC without weakening central server TLS settings.

---

### 7. Automated Security Test Suite & Demo Runner (`services/tester/`)

#### [NEW] `services/tester/` (`Dockerfile`, `tests/test_security_controls.py`, `run_demo.py`)

#### Complete 20-Test Verification Matrix (`TC-01`–`TC-20`)

| Test ID | Req | Category | Verification |
| :--- | :--- | :--- | :--- |
| `TC-01` | R4, R5 | Chain & Trust | `https://portal.healthylife.test` validates full chain to offline Root CA over TLS 1.3; HTTP `:80` redirects `301` → HTTPS; HSTS header present |
| `TC-02` | R4, R6 | Chain & Trust | Branch upload with untrusted **Rogue CA** cert refused, logged, DB record count unchanged |
| `TC-03` | R5 | Chain & Trust | Hostname mismatch (`evil.healthylife.test` against portal cert) rejected by TLS client verification |
| `TC-04` | R4 | Wrong Issuance | Branch `clientAuth` cert presented as a TLS server cert rejected due to missing `serverAuth` EKU |
| `TC-05` | R6 | Wrong Issuance | Branch upload using **wrong-type** cert (`doc_sign` or `serverAuth`) refused (`403`), logged, DB count unchanged |
| `TC-06` | R4, R13 | Wrong Issuance | Single-actor certificate issuance without second approver refused (`403`) & alerted |
| `TC-07` | R6 | Branch mTLS | Branch upload with **missing** client cert refused at TLS handshake, logged, DB count unchanged |
| `TC-08` | R6, R7 | Expiry & Revocation | Branch upload with **expired** client cert refused, logged, DB count unchanged |
| `TC-09` | R6, R7 | Expiry & Revocation | Valid branch cert succeeds → revoked via dual approval → OCSP returns `revoked` & retry upload refused, logged, DB count unchanged |
| `TC-10` | R7 | Expiry & Revocation | Near-expiry cert (3 days left) triggers `EXPIRY_CRITICAL` alert from `cert-monitor` |
| `TC-11` | R7 | Expiry & Revocation | Simulated OCSP unreachable triggers bounded 4-hour fail-open + `CRITICAL` alert; expired grace (>4h) fails closed |
| `TC-12` | R5 | Downgrade | Offering only **TLS 1.0** or **TLS 1.1** to portal & upload endpoints is refused |
| `TC-13` | R5 | Downgrade | Offering weak ciphers (`RC4`, `3DES`, `AES128-SHA`) refused + `testssl.sh` confirms clean policy compliance |
| `TC-14` | R8 | Report Signing | Genuine per-pathologist signed & TSA-timestamped PDF report verifies **PASS** via `/verify` and CLI |
| `TC-15` | R8 | Report Signing | Tampered PDF (result value altered to "Normal") fails verification immediately (`TAMPERED`) |
| `TC-16` | R8 | Report Signing | Revoke `dr-karim` signing cert → report signed by revoked key is flagged (`REVOKED_SIGNER`) while `dr-rahman` reports still verify |
| `TC-17` | R13 | AI-Driven Threat | Simulated AI-cloned-voice urgent call: (a) private-key export request refused & alerted, (b) urgent unverified single-actor issuance/revocation refused & alerted |
| `TC-18` | **X2** | Extension: SoftHSM2 | Issuing-CA signs a live cert via PKCS#11 token; attempting to extract/export the private key from SoftHSM2 fails (`CKR_ATTRIBUTE_SENSITIVE`) |
| `TC-19` | **X4** | Extension: CT Log | Append-only hash chain verifies intact; logging an out-of-policy cert (`*.evil.test` / missing approval) triggers immediate `POLICY_VIOLATION` alert |
| `TC-20` | **X6** | Extension: OCSP Stapling | Confirms stapled OCSP response on TLS handshake; measures handshake latency & failover behavior across normal, degraded (`tc netem`), and link-down conditions |

---

## Verification Plan

### Automated Verification
1. `.\scripts\lab.ps1 bootstrap` — Full clean build, offline Root CA ceremony, SoftHSM2 token init, cert issuance, and Root CA shutdown.
2. `.\scripts\lab.ps1 status` — Confirm `root-ca` is stopped/offline, `healthylife_net` is `internal: true`, and all online containers are healthy.
3. `.\scripts\lab.ps1 test` — Run all 20 tests (`TC-01`..`TC-20`) + `testssl.sh` scan and verify 100% pass rate with evidence saved in `./evidence/`.
4. Git hygiene check — Verify `git status` contains zero private keys, passphrases, or token files.

### Manual Verification (Matches Spec §11.2 Demo Video Order)
Run `.\scripts\lab.ps1 demo` to step through:
1. Lab isolation (`healthylife_net`, `root-ca` offline) & SoftHSM2 non-exportable key check (X2).
2. Certificate chain & `portal.healthylife.test` over TLS 1.3 + OCSP stapling (X6) + HTTP→HTTPS + HSTS.
3. TLS 1.0 & weak cipher refusal + `testssl.sh` summary.
4. Branch upload with valid cert, then missing, untrusted, expired, revoked, and wrong-type certs + JSON logs & unchanged DB count.
5. Live revocation via dual-approval workflow & immediate rejection.
6. Expiry warning alert + Append-only log out-of-policy alert (X4).
7. Genuine signed PDF verifying, tampered PDF failing, and revoked pathologist key flagged.
8. AI-driven threat refusal & security alert.
9. Simulated link-loss latency & 4-hour fail-open vs. fail-closed demonstration (X6/R7).
