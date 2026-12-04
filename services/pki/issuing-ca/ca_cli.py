#!/usr/bin/env python3
"""Operator CLI for Healthy Life Hospital & Diagnostic Center Issuing CA."""
import subprocess
import sys
from pathlib import Path
import httpx

CA_URL = "http://127.0.0.1:8080"

CERT_MAP = {
    "portal": "/secrets/gateway/portal.crt",
    "upload": "/secrets/gateway/upload.crt",
    "branch-01": "/secrets/branch/branch-01.crt",
    "branch-02": "/secrets/tester/branch-02-revoke.crt",
    "branch-03": "/secrets/branch/branch-03-legacy.crt",
    "dr-rahman": "/secrets/portal/dr-rahman.crt",
    "dr-karim": "/secrets/portal/dr-karim.crt",
}


def cmd_fingerprints():
    print("Healthy Life Hospital & Diagnostic Center — Public Certificate Fingerprints (SHA-256)")
    print("=" * 84)
    paths = [
        Path("/certs/public/root.crt"),
        Path("/certs/public/issuing.crt"),
        *sorted(Path("/certs/public/monitored").glob("*.crt")),
    ]
    for p in paths:
        if not p.exists():
            continue
        out = subprocess.check_output(
            ["openssl", "x509", "-in", str(p), "-noout", "-subject", "-serial", "-dates", "-fingerprint", "-sha256"],
            text=True,
        )
        print(f"\n[{p.name}]")
        print(out.strip())


def cmd_revoke(target: str):
    cert_path = CERT_MAP.get(target)
    if not cert_path or not Path(cert_path).exists():
        print(f"[ERROR] Unknown or missing cert target '{target}'. Options: {', '.join(CERT_MAP)}")
        sys.exit(1)

    print(f"[1/2] IT Officer 1 submitting revocation request for {target}...")
    r1 = httpx.post(f"{CA_URL}/api/revoke/requests", json={
        "requester": "it_officer_1",
        "token": "hl-it1-2026",
        "cert_path": cert_path,
        "reason": "keyCompromise",
    }, timeout=10)
    r1.raise_for_status()
    d1 = r1.json()
    print(f"      Request ID: {d1['request_id']} | Status: {d1['status']} | OOB Code: {d1['challenge_code']}")

    print(f"[2/2] IT Officer 2 approving revocation via out-of-band verification...")
    r2 = httpx.post(f"{CA_URL}/api/revoke/requests/{d1['request_id']}/approve", json={
        "approver": "it_officer_2",
        "token": "hl-it2-2026",
        "challenge_code": d1["challenge_code"],
    }, timeout=15)
    r2.raise_for_status()
    print(f"[OK]  Revoked successfully: {r2.json()}")


def cmd_renew(target: str):
    if target not in ("portal", "upload", "branch-01"):
        print("[ERROR] Supported renew targets: portal, upload, branch-01")
        sys.exit(1)

    if target in ("portal", "upload"):
        key_path = Path(f"/secrets/gateway/{target}.key")
        crt_path = Path(f"/secrets/gateway/{target}.crt")
        san = f"{target}.healthylife.test"
        profile = "server"
        days = 90
    else:
        key_path = Path("/secrets/branch/branch-01.key")
        crt_path = Path("/secrets/branch/branch-01.crt")
        san = "branch-01.healthylife.test"
        profile = "branch_client"
        days = 14

    csr_pem = subprocess.check_output(
        [
            "openssl", "req", "-new", "-key", str(key_path),
            "-subj", f"/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Renewed/CN={san}",
        ],
        text=True,
    )
    print(f"[1/2] IT Officer 1 submitting renewal CSR for {san}...")
    r1 = httpx.post(f"{CA_URL}/api/requests", json={
        "requester": "it_officer_1",
        "token": "hl-it1-2026",
        "profile": profile,
        "csr_pem": csr_pem,
        "san_dns": san,
        "validity_days": days,
        "justification": f"Scheduled certificate renewal for {san}",
    }, timeout=10)
    r1.raise_for_status()
    d1 = r1.json()

    print(f"[2/2] IT Officer 2 approving renewal via out-of-band code {d1['challenge_code']}...")
    r2 = httpx.post(f"{CA_URL}/api/requests/{d1['request_id']}/approve", json={
        "approver": "it_officer_2",
        "token": "hl-it2-2026",
        "challenge_code": d1["challenge_code"],
    }, timeout=15)
    r2.raise_for_status()
    cert_pem = r2.json()["cert_pem"]
    crt_path.write_text(cert_pem, encoding="utf-8")
    if target in ("portal", "upload"):
        issuing = Path("/certs/public/issuing.crt").read_text(encoding="utf-8")
        Path(f"/secrets/gateway/{target}.fullchain.pem").write_text(cert_pem + issuing, encoding="utf-8")
    Path(f"/certs/public/monitored/{target}.crt").write_text(cert_pem, encoding="utf-8")
    print(f"[OK]  Renewed {san} cleanly via SoftHSM2 PKCS#11.")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: ca_cli.py <fingerprints|revoke|renew> [target]")
        sys.exit(1)
    cmd = sys.argv[1]
    if cmd == "fingerprints":
        cmd_fingerprints()
    elif cmd == "revoke" and len(sys.argv) == 3:
        cmd_revoke(sys.argv[2])
    elif cmd == "renew" and len(sys.argv) == 3:
        cmd_renew(sys.argv[2])
    else:
        print("Invalid arguments.")
        sys.exit(1)
