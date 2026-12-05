# Encrypt-Healthy-Life-Hospital-Diagnostic-Center

Dockerized **PKI & Secure Communication Lab** for **Healthy Life Hospital & Diagnostic Center** (CSE487 Track 2 — 5-Member Group, Excellent Band).

---

## Architecture & Controls Included

* **Two-Tier PKI (R4):** Offline Root CA (`root-ca`, stopped immediately after signing ceremony) + Online Issuing CA (`issuing-ca`) using isolated `*.healthylife.test` domains on a strictly internal Docker bridge network (`healthylife_net`, `internal: true`).
* **Extension X2 (SoftHSM2 PKCS#11):** Issuing-CA RSA-3072 private key is generated inside SoftHSM2 (`CKA_SENSITIVE=TRUE`, `CKA_EXTRACTABLE=FALSE`) — cannot be exported, yet signs all certificates and CRLs through PKCS#11.
* **Hardened TLS & Legacy PC Protection (R5):** Nginx gateway (`tls-gateway`) enforces TLS 1.3 (and strong AEAD/ECDHE TLS 1.2 only), disables TLS 1.0/1.1 & weak ciphers, serves full certificate chains, enables HSTS, redirects HTTP→HTTPS, and isolates the old branch PC behind `legacy-branch-proxy`.
* **Mutual TLS Branch Uploads (R6):** `upload.healthylife.test` enforces mTLS + live CRL + secondary `clientAuth` EKU checks. Missing, untrusted, expired, revoked, and wrong-type certs are refused, logged in JSON, and store **0 records**.
* **Revocation, Expiry & OCSP Stapling (R7, X6):** Live CRL + OCSP responder + Nginx hot CRL reload (<2s) + OCSP stapling + 4-hour bounded fail-open emergency policy with `CRITICAL` alerts + automated expiry warnings.
* **Per-Pathologist Signed PDF Reports & Web Verifier (R8):** `portal-app` signs synthetic PDF reports with individual pathologist signing certs (`dr-rahman`, `dr-karim`) + local RFC 3161 TSA timestamping (`pyHanko`) and provides a non-technical verification UI at `/verify`.
* **AI-Driven Threat Mitigation (R13) & Append-Only CT Log (X4):** Dual-approval separation-of-duties CA gateway blocks urgent single-actor overrides and key-export requests; `cert-monitor` maintains a SHA-256 hash-chained issuance log that alerts immediately on out-of-policy issuance.
* **20 Automated Tests (`TC-01`–`TC-20`):** Full verification suite + `testssl.sh` scan + guided 10-step demo runner saving sanitized evidence to `./evidence/`.

---

## Step-by-Step Run Plan (Windows PowerShell)

### Prerequisites
* **Docker Desktop** installed (with WSL2 Linux engine enabled)
* **PowerShell** (Windows PowerShell 5.1+ or PowerShell 7+)

### Step 1: Start Docker Desktop
1. Press the **Windows key**, search for **Docker Desktop**, and launch it.
2. Wait until the bottom-left status indicator turns green and says **"Engine running"**.
3. Verify the Docker engine is responding:
   ```powershell
   docker info --format "{{.ServerVersion}}"
   ```
   *(Expected: prints the Docker Engine version, e.g. `29.6.2`.)*

### Step 2: Open PowerShell in the Project Folder
```powershell
cd F:\Encrypt-Healthy-Life-Hospital-Diagnostic-Center
```

### Step 3: Bootstrap the Isolated Lab (First-Time Setup)
```powershell
# In Windows PowerShell:
.\scripts\lab.ps1 bootstrap

# Or in Command Prompt (cmd.exe):
.\scripts\lab.cmd bootstrap
```
This automatically executes 5 stages:
1. Builds all Docker images (`root-ca`, `issuing-ca`, `cert-monitor`, `portal-app`, `upload-app`, `tls-gateway`, `branch-client`, `security-tester`).
2. Initializes the SoftHSM2 PKCS#11 token (`HealthyLifeCA`) and generates the non-exportable Issuing-CA keypair + CSR (**X2**).
3. Runs the **Offline Root CA ceremony** (`--profile root-ca`), signs the Issuing CA CSR, generates the Root CRL, and **immediately removes/stops `hl-root-ca`**.
4. Starts all online containers on the isolated `healthylife_net` (`internal: true`) network and issues operational + test certificates.
5. Runs a status check confirming Root CA is offline and `healthylife_net` is isolated.

### Step 4: Verify Lab Status & Isolation
```powershell
.\scripts\lab.ps1 status
```
Confirm:
* `[PASS] Offline Root CA (hl-root-ca) is STOPPED / OFFLINE.`
* `[PASS] Docker network 'healthylife_net' is strictly isolated (internal: true).`
* All online containers report `Up (healthy)`.

### Step 5: Run the Full 20-Test Security Suite (`TC-01`–`TC-20`)
```powershell
.\scripts\lab.ps1 test
```
* Runs `pytest` inside `security-tester` across all 6 required test categories + Extensions **X2, X4, X6**.
* Saves labeled sanitized evidence files (`E-01`..`E-20`) to `./evidence/`.

### Step 6: Run the `testssl.sh` TLS Policy Scan
```powershell
.\scripts\lab.ps1 scan
```
* Scans `portal.healthylife.test:443` and `upload.healthylife.test:443` for protocol versions, cipher suites, HSTS, and OCSP stapling.
* Saves full output to `./evidence/E-21_testssl_scan.txt`.

### Step 7: Run the Guided 10-Step Demo Script (Spec §11.2)
```powershell
.\scripts\lab.ps1 demo
```
Walks through every recorded-demonstration step in exact specification order (isolation, offline Root CA, SoftHSM2 X2, portal HTTPS/TLS 1.3/OCSP stapling, downgrade refusal, branch mTLS rejections & live revocation, expiry & X4 policy alerts, signed/tampered/revoked PDF verification, AI-threat refusal, and remaining risks).

---

## Day-to-Day Operator Commands

| Task | Command | Description |
| :--- | :--- | :--- |
| **Open Portal Web UI** | `.\scripts\lab.ps1 ui` | Starts the loopback-only `portal-preview` proxy (`http://127.0.0.1:18088` — `/`, `/sign`, `/verify`, `/uploads`, `/monitor`) and opens it in your browser while keeping `healthylife_net` isolated (`internal: true`) and the Windows trust store untouched. |
| **Stop Portal Web UI** | `.\scripts\lab.ps1 ui-stop` | Stops and removes the `hl-portal-preview` loopback proxy container. |
| **Rebuild all images** | `.\scripts\lab.ps1 rebuild` | Rebuilds all project Docker images (including `root-ca`, `tools`, and `ui` profiles). |
| **Follow container logs** | `.\scripts\lab.ps1 logs [service]` | Streams the last 100 log lines for all services or one service (e.g., `.\scripts\lab.ps1 logs portal-app`). |
| **Remove containers only** | `.\scripts\lab.ps1 remove-containers` | Stops and removes all project containers + orphans while keeping CA volumes and built images. |
| **Remove containers, volumes & images** | `.\scripts\lab.ps1 clean-all` | Removes all project containers, CA/HSM volumes, network, and all built `healthylife/*` images. |
| **Manual branch upload (mTLS)** | `docker compose exec branch-client python3 /app/upload_cli.py` | Uploads a synthetic sample from `branch-01.healthylife.test` over mutual TLS. |
| **Revoke a certificate** | `.\scripts\lab.ps1 revoke branch-02` | Executes 2-officer dual-approval revocation, rebuilds CRL, reloads Nginx (<2s), restarts OCSP. |
| **Renew a certificate** | `.\scripts\lab.ps1 renew portal` | Executes 2-officer dual-approval zero-downtime renewal via SoftHSM2 PKCS#11. |
| **Export sanitized configs** | `.\scripts\lab.ps1 export-sanitized` | Copies sanitized configs + SHA-256 cert fingerprints to `./sanitized-export/` (zero private keys). |
| **Stop lab (keep volumes)** | `.\scripts\lab.ps1 down` | Stops all containers while preserving CA state and volumes. |
| **Restart lab later** | `.\scripts\lab.ps1 up` | Starts online containers again (keeps Root CA offline). |
| **Destroy lab keys (end of semester)** | `.\scripts\lab.ps1 destroy-keys` | Permanently removes all Docker CA volumes, private keys, and SoftHSM2 tokens (Spec §14). |

*(Every `.\scripts\lab.ps1 <command>` above also works in Command Prompt via `.\scripts\lab.cmd <command>`.)*

---

## Docker Management & Cleanup Commands

### Inspecting Containers, Images, Volumes & Networks
```powershell
docker ps -a              # List all containers (running and stopped)
docker images             # List all local Docker images
docker volume ls          # List named Docker volumes (CA vaults, SoftHSM2 tokens, audit logs)
docker network ls         # List Docker networks (including healthylife_net)
```

### Start, Stop, Restart, Rebuild & Logs
```powershell
docker compose up -d                      # Start online services in background
docker compose stop                       # Stop running containers without removing them
docker compose restart portal-app         # Restart a single service
docker compose build portal-app           # Rebuild a single service image (or omit name for all)
docker compose logs --tail=100 -f         # Follow logs across all services (Ctrl+C to stop)
docker compose logs -f tls-gateway        # Follow logs for a single service
```

### Removing Project Containers, Volumes & Images
```powershell
# 1. Remove ONLY project containers (keeps CA volumes, keys, and built images):
.\scripts\lab.cmd remove-containers
# Equivalent raw Docker Compose command:
docker compose --profile root-ca --profile tools --profile ui down --remove-orphans

# 2. Remove project containers + CA volumes/keys (keeps built images):
.\scripts\lab.cmd destroy-keys
# Equivalent raw Docker Compose command:
docker compose --profile root-ca --profile tools --profile ui down -v --remove-orphans

# 3. Remove project containers + CA volumes/keys + ALL built healthylife/* images:
.\scripts\lab.cmd clean-all
# Equivalent raw Docker Compose command:
docker compose --profile root-ca --profile tools --profile ui down -v --rmi all --remove-orphans

# 4. Remove a single container or image by name/ID:
docker rm -f <container_name>
docker rmi <image_name>

# 5. Clear unused Docker build cache:
docker builder prune -f
```

### Full-Machine Docker Cleanup *(Warning: Affects ALL Docker Projects on This PC)*
```powershell
# PowerShell — stop/remove ALL containers on this PC, then prune all unused images, networks & volumes:
docker ps -aq | ForEach-Object { docker rm -f $_ }
docker system prune -a --volumes -f
```
```bat
:: Command Prompt (cmd.exe) — stop/remove ALL containers on this PC, then prune everything:
for /f %i in ('docker ps -aq') do docker rm -f %i
docker system prune -a --volumes -f
```

---

## 5-Member Technical Ownership Map

| Member | Primary Containers / Modules | Requirements |
| :--- | :--- | :--- |
| **Member 1** | `root-ca`, `issuing-ca` (OpenSSL profiles + SoftHSM2 PKCS#11) | **R4, X2** |
| **Member 2** | `tls-gateway` (Nginx TLS 1.3/1.2, HSTS, mTLS, EKU checks), `legacy-branch-proxy` | **R5, R6** |
| **Member 3** | `issuing-ca` (CRL + OCSP), `tls-gateway` (OCSP stapling + hot CRL reload), link-loss tests | **R7, X6** |
| **Member 4** | `portal-app` (Portal UI, `pyHanko` per-pathologist signer, RFC 3161 TSA, `/verify` UI) | **R8** |
| **Member 5** | `ca_gateway.py` (Dual-Approval AI-threat workflow), `cert-monitor` (Expiry + CT Log), `security-tester` | **R9, R12, R13, X4** |

---

## Troubleshooting

* **`failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine`**: Open **Docker Desktop** from the Windows Start Menu and wait until it shows **"Engine running"**.
* **PowerShell script execution policy blocked**: Run once in PowerShell:
  ```powershell
  Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
  ```
* **Fresh reset from scratch**: Run `.\scripts\lab.ps1 destroy-keys` followed by `.\scripts\lab.ps1 bootstrap`.
* **Windows port conflict / `bind: forbidden by its access permissions`**: `portal-preview` maps host port `18088` (`127.0.0.1:18088:8088`) instead of `8088` because Windows Hyper-V/WinNAT reserves certain lower port ranges. To inspect reserved ports on any Windows PC, run:
  ```powershell
  netsh interface ipv4 show excludedportrange protocol=tcp
  ```

---

## Security Hygiene (Spec §14)

* Zero private keys, passphrases, or SoftHSM2 tokens are committed to Git (enforced by `.gitignore`).
* Never install the lab Root CA on your host OS or everyday browser.
* All patient and lab report data is 100% synthetic under the reserved `.test` TLD.
* See [implementation_plan.md](./implementation_plan.md) for full architecture diagrams and the 20-test matrix (`TC-01`–`TC-20`).
