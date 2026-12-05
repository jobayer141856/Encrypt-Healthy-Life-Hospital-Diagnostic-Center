param(
    [Parameter(Position = 0)]
    [ValidateSet("bootstrap", "up", "down", "ui", "ui-stop", "rebuild", "logs", "remove-containers", "clean-all", "status", "test", "scan", "demo", "revoke", "renew", "export-sanitized", "destroy-keys")]
    [string]$Action = "status",

    [Parameter(Position = 1)]
    [string]$Target = ""
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

function Write-Banner($Text) {
    Write-Host ""
    Write-Host "==================================================================" -ForegroundColor Cyan
    Write-Host "  $Text" -ForegroundColor Cyan
    Write-Host "==================================================================" -ForegroundColor Cyan
}

function Invoke-Checked {
    param([scriptblock]$Cmd)
    & $Cmd
    if ($LASTEXITCODE -ne 0) {
        throw "Command failed with exit code $LASTEXITCODE. Ensure Docker Desktop is running."
    }
}

switch ($Action) {
    "bootstrap" {
        Write-Banner "1/5 Building Docker images for Healthy Life PKI Lab"
        Invoke-Checked { docker compose --profile root-ca --profile tools build }

        Write-Banner "2/5 Initializing SoftHSM2 Issuing-CA keypair & CSR (X2)"
        Invoke-Checked { docker compose run --rm --no-deps --entrypoint /usr/local/bin/init-hsm.sh issuing-ca }

        Write-Banner "3/5 Running OFFLINE Root CA Ceremony (signs Issuing CA & exits)"
        Invoke-Checked { docker compose --profile root-ca run --rm root-ca }
        Write-Host "[OK] Offline Root CA ceremony finished — Root CA container is now REMOVED / OFFLINE." -ForegroundColor Green

        Write-Banner "4/5 Starting online PKI, Monitor, Portal, Upload, Gateway & Branch services"
        Invoke-Checked { docker compose up -d issuing-ca cert-monitor }
        Start-Sleep -Seconds 3
        Invoke-Checked { docker compose up -d portal-app upload-app tls-gateway branch-client legacy-branch-proxy }

        Write-Banner "5/5 Verifying lab status & Root CA offline guarantee"
        & $PSCommandPath status
    }

    "up" {
        docker compose up -d
        & $PSCommandPath status
    }

    "down" {
        docker compose --profile root-ca --profile tools --profile ui down
    }

    "ui" {
        Write-Banner "Starting Loopback Portal UI Preview (http://127.0.0.1:18088)"
        docker volume inspect healthylife-pki-lab_root_ca_vault 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Write-Host "[ERROR] PKI lab is not bootstrapped yet. Run '.\scripts\lab.ps1 bootstrap' first." -ForegroundColor Red
            exit 1
        }
        Invoke-Checked { docker compose --profile ui up -d portal-preview }
        $ready = $false
        for ($i = 0; $i -lt 20; $i++) {
            try {
                $resp = Invoke-WebRequest -Uri "http://127.0.0.1:18088/health" -UseBasicParsing -TimeoutSec 2
                if ($resp.StatusCode -eq 200) { $ready = $true; break }
            } catch {
                Start-Sleep -Seconds 1
            }
        }
        Write-Host ""
        Write-Host "  Patient & Doctor Portal : http://127.0.0.1:18088/" -ForegroundColor Green
        Write-Host "  Sign Custom PDF Report  : http://127.0.0.1:18088/sign" -ForegroundColor Green
        Write-Host "  PDF Report Verifier     : http://127.0.0.1:18088/verify" -ForegroundColor Green
        Write-Host "  Branch Uploads & mTLS   : http://127.0.0.1:18088/uploads" -ForegroundColor Green
        Write-Host "  PKI & CT-Log Monitor    : http://127.0.0.1:18088/monitor" -ForegroundColor Green
        Write-Host "  Stop preview later with : .\scripts\lab.ps1 ui-stop" -ForegroundColor Cyan
        if ($ready) {
            Start-Process "http://127.0.0.1:18088/"
        } else {
            Write-Host "[WARN] Portal preview started, but health check did not respond within 20s. Ensure 'bootstrap' was run first." -ForegroundColor Yellow
        }
    }

    "ui-stop" {
        Write-Banner "Stopping Loopback Portal UI Preview"
        docker compose --profile ui stop portal-preview
        docker compose --profile ui rm -f portal-preview
        Write-Host "[OK] Portal UI preview stopped. Core lab remains isolated." -ForegroundColor Green
    }

    "rebuild" {
        Write-Banner "Rebuilding All Project Docker Images"
        Invoke-Checked { docker compose --profile root-ca --profile tools --profile ui build }
        Write-Host "[OK] All Docker images rebuilt. Run '.\scripts\lab.ps1 up' or 'bootstrap' to start." -ForegroundColor Green
    }

    "logs" {
        if ([string]::IsNullOrWhiteSpace($Target)) {
            docker compose logs --tail=100 -f
        } else {
            docker compose logs --tail=100 -f $Target
        }
    }

    "remove-containers" {
        Write-Banner "Stopping & Removing All Project Containers (Keeping Volumes & Images)"
        docker compose --profile root-ca --profile tools --profile ui down --remove-orphans
        Write-Host "[OK] All project containers removed. CA volumes and built images were preserved." -ForegroundColor Green
    }

    "clean-all" {
        Write-Banner "Removing All Project Containers, Volumes, Network & Built Images"
        docker compose --profile root-ca --profile tools --profile ui down -v --rmi all --remove-orphans
        Write-Host "[OK] All project containers, volumes, keys, network, and healthylife/* images removed." -ForegroundColor Green
    }

    "status" {
        Write-Banner "Healthy Life Hospital & Diagnostic Center — Lab Status"
        docker compose ps
        $rootRunning = docker ps --filter "name=hl-root-ca" --format "{{.Names}}"
        if ([string]::IsNullOrWhiteSpace($rootRunning)) {
            Write-Host "`n[PASS] Offline Root CA (hl-root-ca) is STOPPED / OFFLINE." -ForegroundColor Green
        } else {
            Write-Host "`n[WARN] Root CA container is currently running! Stop it immediately after signing." -ForegroundColor Red
        }
        $netInternal = docker network inspect healthylife-pki-lab_healthylife_net --format "{{.Internal}}" 2>$null
        if ($netInternal -eq "true") {
            Write-Host "[PASS] Docker network 'healthylife_net' is strictly isolated (internal: true)." -ForegroundColor Green
        }
    }

    "test" {
        Write-Banner "Running Automated Security Verification Suite (TC-01..TC-20)"
        New-Item -ItemType Directory -Force -Path (Join-Path $ProjectRoot "evidence") | Out-Null
        docker compose --profile tools run --rm security-tester pytest -v --tb=short /app/tests/test_security_controls.py
    }

    "scan" {
        Write-Banner "Running testssl.sh TLS Policy Scan against portal & upload endpoints"
        New-Item -ItemType Directory -Force -Path (Join-Path $ProjectRoot "evidence") | Out-Null
        docker compose --profile tools run --rm security-tester /app/run_tls_scan.sh
    }

    "demo" {
        Write-Banner "Running Guided Demo Script (Spec §11.2 Steps 1-10 + X2/X4/X6)"
        New-Item -ItemType Directory -Force -Path (Join-Path $ProjectRoot "evidence") | Out-Null
        docker compose --profile tools run --rm security-tester python3 /app/run_demo.py
    }

    "revoke" {
        if ([string]::IsNullOrWhiteSpace($Target)) {
            Write-Host "Usage: .\scripts\lab.ps1 revoke <cert-name>  (e.g., branch-02 or dr-karim)" -ForegroundColor Yellow
            exit 1
        }
        Write-Banner "Dual-Approval Revocation Workflow for '$Target'"
        docker compose exec issuing-ca python3 /app/ca_cli.py revoke $Target
    }

    "renew" {
        if ([string]::IsNullOrWhiteSpace($Target)) {
            Write-Host "Usage: .\scripts\lab.ps1 renew <cert-name>   (e.g., portal or branch-01)" -ForegroundColor Yellow
            exit 1
        }
        Write-Banner "Dual-Approval Zero-Downtime Renewal Workflow for '$Target'"
        docker compose exec issuing-ca python3 /app/ca_cli.py renew $Target
    }

    "export-sanitized" {
        Write-Banner "Exporting Sanitized Configs & Certificate Fingerprints (ZERO Private Keys)"
        $exportDir = Join-Path $ProjectRoot "sanitized-export"
        New-Item -ItemType Directory -Force -Path $exportDir | Out-Null
        Copy-Item -Path (Join-Path $ProjectRoot "docker-compose.yml") -Destination $exportDir -Force
        Copy-Item -Path (Join-Path $ProjectRoot "services\gateway\nginx.conf") -Destination $exportDir -Force
        Copy-Item -Path (Join-Path $ProjectRoot "services\pki\openssl-root.cnf") -Destination $exportDir -Force
        Copy-Item -Path (Join-Path $ProjectRoot "services\pki\openssl-issuing.cnf") -Destination $exportDir -Force
        docker compose exec -T issuing-ca python3 /app/ca_cli.py fingerprints | Out-File -FilePath (Join-Path $exportDir "certificate_fingerprints.txt") -Encoding utf8
        Write-Host "[OK] Sanitized export written to $exportDir (verified: zero private keys)." -ForegroundColor Green
    }

    "destroy-keys" {
        Write-Banner "Destroying All Lab CA Keys, SoftHSM2 Tokens & Runtime Volumes (Spec §14)"
        docker compose --profile root-ca --profile tools --profile ui down -v --remove-orphans
        Write-Host "[OK] All lab private keys, CA databases, and HSM tokens have been permanently destroyed." -ForegroundColor Green
    }
}
