import hashlib
import json
import os
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

from cryptography import x509
from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="Healthy Life Hospital & Diagnostic Center — Expiry Monitor & CT Log Watchdog (R7, X4)")

AUDIT_DIR = Path(os.getenv("AUDIT_LOG_DIR", "/var/log/healthylife"))
CERTS_PUBLIC = Path(os.getenv("CERTS_PUBLIC_DIR", "/certs/public"))
WARN_DAYS = int(os.getenv("WARN_DAYS", "30"))
CRITICAL_DAYS = int(os.getenv("CRITICAL_DAYS", "7"))

AUDIT_DIR.mkdir(parents=True, exist_ok=True)
CT_LOG_FILE = AUDIT_DIR / "ct_issuance_log.jsonl"
POLICY_ALERTS_FILE = AUDIT_DIR / "policy_alerts.jsonl"
EXPIRY_ALERTS_FILE = AUDIT_DIR / "expiry_alerts.jsonl"

LOG_LOCK = threading.Lock()
GENESIS_HASH = "0" * 64

MAX_VALIDITY_BY_PROFILE = {
    "server": 90,
    "branch_client": 30,
    "doc_sign": 365,
    "ocsp": 365,
    "tsa": 365,
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def read_jsonl(path: Path) -> List[dict]:
    if not path.exists():
        return []
    lines = [ln.strip() for ln in path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return [json.loads(ln) for ln in lines]


def append_jsonl(path: Path, obj: dict) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(obj) + "\n")


def evaluate_policy(payload: dict) -> List[str]:
    """Checks an issued certificate entry against Healthy Life Certificate Policy (X4)."""
    violations: List[str] = []
    profile = payload.get("profile", "unknown")
    sans = payload.get("sans", [])
    cn = payload.get("subject_cn", "")
    validity_days = int(payload.get("validity_days", 0))
    approval_id = payload.get("approval_id", "")
    requester = payload.get("requester", "")
    approver = payload.get("approver", "")

    if profile not in MAX_VALIDITY_BY_PROFILE:
        violations.append(f"Unknown or unapproved certificate profile: '{profile}'")
    else:
        max_days = MAX_VALIDITY_BY_PROFILE[profile]
        if validity_days > max_days:
            violations.append(f"Validity {validity_days}d exceeds policy maximum {max_days}d for profile '{profile}'")

    # Domain scope enforcement: every SAN must be under .healthylife.test
    for san in sans:
        if not san.endswith(".healthylife.test"):
            violations.append(f"Unauthorized SAN domain outside *.healthylife.test: '{san}'")

    if profile in ("server", "branch_client") and not cn.endswith(".healthylife.test"):
        violations.append(f"Unauthorized CN '{cn}' outside *.healthylife.test")

    # Dual-approval enforcement (baseline bootstrap uses BOOTSTRAP-INIT)
    if approval_id != "BOOTSTRAP-INIT":
        if not approval_id:
            violations.append("Missing dual-approval ticket ID (unapproved issuance)")
        if not requester or not approver or requester == approver:
            violations.append(f"Separation of duties violated (requester='{requester}', approver='{approver}')")

    return violations


def append_ct_entry(payload: dict) -> dict:
    """Appends an immutable hash-chained record to ct_issuance_log.jsonl and alerts on policy violation."""
    with LOG_LOCK:
        existing = read_jsonl(CT_LOG_FILE)
        idx = len(existing)
        prev_hash = existing[-1]["entry_hash"] if existing else GENESIS_HASH
        violations = evaluate_policy(payload)
        entry_body = {
            "index": idx,
            "timestamp": now_iso(),
            "prev_hash": prev_hash,
            "payload": payload,
            "policy_compliant": len(violations) == 0,
            "violations": violations,
        }
        canonical = json.dumps(entry_body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry_hash = hashlib.sha256(canonical).hexdigest()
        entry = {**entry_body, "entry_hash": entry_hash}
        append_jsonl(CT_LOG_FILE, entry)

        if violations:
            alert = {
                "timestamp": now_iso(),
                "severity": "CRITICAL",
                "event": "POLICY_VIOLATION_ISSUANCE_DETECTED",
                "log_index": idx,
                "entry_hash": entry_hash,
                "subject_cn": payload.get("subject_cn"),
                "sans": payload.get("sans", []),
                "violations": violations,
            }
            append_jsonl(POLICY_ALERTS_FILE, alert)

        return entry


def scan_certificate_expiry() -> List[dict]:
    """Scans all monitored public certificates and emits WARNING / CRITICAL expiry alerts (R7)."""
    alerts: List[dict] = []
    monitored_dir = CERTS_PUBLIC / "monitored"
    candidates = []
    for base in (CERTS_PUBLIC / "root.crt", CERTS_PUBLIC / "issuing.crt"):
        if base.exists():
            candidates.append(base)
    if monitored_dir.exists():
        candidates.extend(sorted(monitored_dir.glob("*.crt")))

    now = datetime.now(timezone.utc)
    for cert_path in candidates:
        try:
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
            remaining = (cert.not_valid_after_utc - now).total_seconds() / 86400.0
            severity = None
            if remaining <= CRITICAL_DAYS:
                severity = "EXPIRY_CRITICAL"
            elif remaining <= WARN_DAYS:
                severity = "EXPIRY_WARNING"

            if severity:
                alert = {
                    "timestamp": now_iso(),
                    "severity": severity,
                    "file": cert_path.name,
                    "subject_cn": cn,
                    "serial_hex": format(cert.serial_number, "X"),
                    "not_after_utc": cert.not_valid_after_utc.isoformat(),
                    "days_remaining": round(remaining, 2),
                }
                alerts.append(alert)
        except Exception:
            continue

    if alerts:
        EXPIRY_ALERTS_FILE.write_text(
            "\n".join(json.dumps(a) for a in alerts) + "\n",
            encoding="utf-8",
        )
    return alerts


def seed_baseline_ct_log() -> None:
    """Seeds initial operational certificates into the append-only CT log on first boot."""
    if CT_LOG_FILE.exists() and CT_LOG_FILE.stat().st_size > 0:
        return
    monitored_dir = CERTS_PUBLIC / "monitored"
    if not monitored_dir.exists():
        return
    for cert_path in sorted(monitored_dir.glob("*.crt")):
        try:
            raw = cert_path.read_text(encoding="utf-8")
            cert = x509.load_pem_x509_certificate(raw.encode("utf-8"))
            cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
            sans = []
            try:
                sans = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
            except x509.ExtensionNotFound:
                pass
            name = cert_path.stem
            if name in ("portal", "upload"):
                profile = "server"
            elif name.startswith("branch"):
                profile = "branch_client"
            elif name.startswith("dr-"):
                profile = "doc_sign"
            elif name == "ocsp":
                profile = "ocsp"
            elif name == "tsa":
                profile = "tsa"
            else:
                profile = "branch_client"

            append_ct_entry({
                "serial_hex": format(cert.serial_number, "X"),
                "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                "subject_cn": cn,
                "sans": sans,
                "profile": profile,
                "validity_days": (cert.not_valid_after_utc - cert.not_valid_before_utc).days,
                "approval_id": "BOOTSTRAP-INIT",
                "requester": "bootstrap",
                "approver": "bootstrap",
            })
        except Exception:
            continue


def background_loop() -> None:
    while True:
        try:
            seed_baseline_ct_log()
            scan_certificate_expiry()
        except Exception:
            pass
        time.sleep(30)


@app.on_event("startup")
def on_startup():
    t = threading.Thread(target=background_loop, daemon=True)
    t.start()


class IssuanceLogEntry(BaseModel):
    serial_hex: str
    sha256: str
    subject_cn: str
    sans: List[str] = []
    ekus: List[str] = []
    profile: str
    validity_days: int
    approval_id: str = ""
    requester: str = ""
    approver: str = ""


@app.get("/health")
def health():
    return {"status": "ok", "service": "cert-monitor", "warn_days": WARN_DAYS, "critical_days": CRITICAL_DAYS}


@app.post("/scan")
def trigger_scan():
    alerts = scan_certificate_expiry()
    return {"alerts_found": len(alerts), "alerts": alerts}


@app.get("/expiry-alerts")
def get_expiry_alerts():
    return {"alerts": read_jsonl(EXPIRY_ALERTS_FILE)}


@app.post("/log/issuance")
def log_issuance(body: IssuanceLogEntry):
    entry = append_ct_entry(body.model_dump())
    return entry


@app.get("/log/entries")
def get_ct_entries():
    return {"entries": read_jsonl(CT_LOG_FILE)}


@app.get("/log/verify")
def verify_ct_chain():
    """Replays the entire SHA-256 hash chain from genesis to head to verify append-only integrity (X4)."""
    entries = read_jsonl(CT_LOG_FILE)
    expected_prev = GENESIS_HASH
    for i, entry in enumerate(entries):
        if entry.get("index") != i or entry.get("prev_hash") != expected_prev:
            return {"chain_valid": False, "broken_at_index": i, "total_entries": len(entries)}
        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        recomputed = hashlib.sha256(canonical).hexdigest()
        if recomputed != entry.get("entry_hash"):
            return {"chain_valid": False, "broken_at_index": i, "total_entries": len(entries)}
        expected_prev = recomputed
    return {"chain_valid": True, "total_entries": len(entries), "head_hash": expected_prev}


@app.get("/alerts")
def get_policy_alerts():
    return {"policy_alerts": read_jsonl(POLICY_ALERTS_FILE)}
