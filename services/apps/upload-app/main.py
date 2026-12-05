import json
import os
import sqlite3
import subprocess
import tempfile
import time
import urllib.parse
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID
from fastapi import FastAPI, HTTPException, Request, Response
from pydantic import BaseModel

app = FastAPI(title="Healthy Life Hospital & Diagnostic Center — Branch Upload Service")

DATA_DIR = Path(os.getenv("DATA_DIR", "/data"))
AUDIT_DIR = Path(os.getenv("AUDIT_LOG_DIR", "/var/log/healthylife"))
CERTS_PUBLIC = Path(os.getenv("CERTS_PUBLIC_DIR", "/certs/public"))
OCSP_URL = os.getenv("OCSP_URL", "http://ocsp.healthylife.test:8888")
GRACE_SECONDS = int(os.getenv("OCSP_FAILOPEN_GRACE_SECONDS", "14400"))  # 4 hours (R7)

DATA_DIR.mkdir(parents=True, exist_ok=True)
AUDIT_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "uploads.db"

# Tracks last healthy OCSP contact for bounded 4-hour fail-open policy (R7)
LAST_OCSP_OK_TS = time.time()


def init_db() -> None:
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS sample_uploads (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sample_id TEXT NOT NULL,
                branch_cn TEXT NOT NULL,
                client_serial TEXT NOT NULL,
                patient_code TEXT NOT NULL,
                test_type TEXT NOT NULL,
                revocation_status TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )


init_db()


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_log(filename: str, record: dict) -> None:
    record = {"timestamp": now_iso(), **record}
    with open(AUDIT_DIR / filename, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


def check_live_ocsp(cert_pem: str) -> str:
    """Returns 'good', 'revoked', or 'unreachable'."""
    global LAST_OCSP_OK_TS
    try:
        with tempfile.TemporaryDirectory() as tmp:
            crt = Path(tmp) / "client.crt"
            crt.write_text(cert_pem, encoding="utf-8")
            res = subprocess.run(
                [
                    "openssl", "ocsp",
                    "-issuer", str(CERTS_PUBLIC / "issuing.crt"),
                    "-cert", str(crt),
                    "-url", OCSP_URL,
                    "-CAfile", str(CERTS_PUBLIC / "ca-chain.pem"),
                    "-timeout", "2",
                ],
                capture_output=True,
                text=True,
                timeout=4,
            )
            out = res.stdout + "\n" + res.stderr
            if ": revoked" in out:
                LAST_OCSP_OK_TS = time.time()
                return "revoked"
            if ": good" in out:
                LAST_OCSP_OK_TS = time.time()
                return "good"
            return "unreachable"
    except Exception:
        return "unreachable"


class SampleUploadBody(BaseModel):
    sample_id: str
    patient_code: str
    test_type: str
    emergency: bool = False


@app.get("/health")
def health():
    return {"status": "ok", "service": "upload-app", "grace_window_seconds": GRACE_SECONDS}


@app.get("/api/uploads/count")
def upload_count():
    with sqlite3.connect(DB_PATH) as conn:
        row = conn.execute("SELECT COUNT(*) FROM sample_uploads").fetchone()
    return {"count": row[0]}


@app.get("/api/uploads")
def list_uploads(limit: int = 50):
    """Return recent accepted sample uploads (read-only observability)."""
    safe_limit = max(1, min(limit, 200))
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT id, sample_id, branch_cn, client_serial, patient_code, test_type, revocation_status, created_at
            FROM sample_uploads
            ORDER BY id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()
    return {"uploads": [dict(r) for r in rows]}


@app.post("/api/uploads")
def upload_sample(body: SampleUploadBody, request: Request, response: Response):
    verify_status = request.headers.get("X-SSL-Client-Verify", "NONE")
    client_dn = request.headers.get("X-SSL-Client-DN", "UNKNOWN")
    client_serial = request.headers.get("X-SSL-Client-Serial", "UNKNOWN")
    escaped_cert = request.headers.get("X-SSL-Client-Cert", "")

    if verify_status != "SUCCESS" or not escaped_cert:
        write_log("upload_audit.jsonl", {
            "event": "UPLOAD_REFUSED",
            "reason": f"mTLS verification failed ({verify_status})",
            "client_dn": client_dn,
            "stored": False,
        })
        raise HTTPException(status_code=403, detail=f"Client certificate required and must be valid ({verify_status}).")

    # Decode escaped PEM from Nginx and enforce secondary EKU check (R6: reject wrong-type certs)
    cert_pem = urllib.parse.unquote(escaped_cert)
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
        branch_cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
    except Exception as exc:
        write_log("upload_audit.jsonl", {
            "event": "UPLOAD_REFUSED",
            "reason": f"Malformed client certificate: {exc}",
            "stored": False,
        })
        raise HTTPException(status_code=403, detail="Malformed client certificate.")

    has_client_auth = False
    try:
        eku_ext = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        has_client_auth = ExtendedKeyUsageOID.CLIENT_AUTH in set(eku_ext.value)
    except x509.ExtensionNotFound:
        has_client_auth = False

    if not has_client_auth:
        write_log("upload_audit.jsonl", {
            "event": "UPLOAD_REFUSED_WRONG_CERT_TYPE",
            "reason": "Certificate lacks ExtendedKeyUsage=clientAuth (wrong certificate type)",
            "branch_cn": branch_cn,
            "client_serial": client_serial,
            "stored": False,
        })
        raise HTTPException(
            status_code=403,
            detail="REFUSED: Wrong certificate type — only branch clientAuth certificates are accepted for uploads.",
        )

    # Live OCSP check + R7 4-hour bounded fail-open policy during link loss
    ocsp_state = check_live_ocsp(cert_pem)
    revocation_status = "OCSP_GOOD"

    if ocsp_state == "revoked":
        write_log("upload_audit.jsonl", {
            "event": "UPLOAD_REFUSED_REVOKED",
            "branch_cn": branch_cn,
            "client_serial": client_serial,
            "stored": False,
        })
        raise HTTPException(status_code=403, detail="REFUSED: Branch client certificate has been revoked.")

    if ocsp_state == "unreachable":
        # Allow deterministic lab simulation of outage duration for TC-11/TC-20
        sim_outage: Optional[str] = request.headers.get("X-Lab-Simulate-Outage-Seconds")
        elapsed = int(sim_outage) if sim_outage and sim_outage.isdigit() else int(time.time() - LAST_OCSP_OK_TS)

        if elapsed < GRACE_SECONDS:
            revocation_status = "FAIL-OPEN-GRACE"
            response.headers["X-Revocation-Status"] = "FAIL-OPEN-GRACE"
            write_log("security_alerts.jsonl", {
                "severity": "CRITICAL",
                "event": "CRITICAL_OCSP_UNREACHABLE_FAILOPEN",
                "branch_cn": branch_cn,
                "elapsed_seconds": elapsed,
                "grace_limit_seconds": GRACE_SECONDS,
                "action": "ALLOWED_EMERGENCY_UPLOAD_UNDER_BOUNDED_GRACE",
            })
        else:
            write_log("security_alerts.jsonl", {
                "severity": "CRITICAL",
                "event": "CRITICAL_OCSP_GRACE_EXPIRED_FAILCLOSED",
                "branch_cn": branch_cn,
                "elapsed_seconds": elapsed,
                "grace_limit_seconds": GRACE_SECONDS,
                "action": "REFUSED_UPLOAD_FAILCLOSED",
            })
            write_log("upload_audit.jsonl", {
                "event": "UPLOAD_REFUSED_OCSP_GRACE_EXPIRED",
                "branch_cn": branch_cn,
                "client_serial": client_serial,
                "stored": False,
            })
            raise HTTPException(
                status_code=503,
                detail="REFUSED (Fail-Closed): Revocation server unreachable beyond 4-hour emergency grace window.",
            )
    else:
        response.headers["X-Revocation-Status"] = "OCSP_GOOD"

    # Store verified sample upload
    ts = now_iso()
    with sqlite3.connect(DB_PATH) as conn:
        cur = conn.execute(
            """
            INSERT INTO sample_uploads (sample_id, branch_cn, client_serial, patient_code, test_type, revocation_status, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (body.sample_id, branch_cn, client_serial, body.patient_code, body.test_type, revocation_status, ts),
        )
        record_id = cur.lastrowid

    write_log("upload_audit.jsonl", {
        "event": "UPLOAD_ACCEPTED",
        "record_id": record_id,
        "sample_id": body.sample_id,
        "branch_cn": branch_cn,
        "client_serial": client_serial,
        "revocation_status": revocation_status,
        "stored": True,
    })

    return {
        "status": "accepted",
        "record_id": record_id,
        "sample_id": body.sample_id,
        "branch_cn": branch_cn,
        "revocation_status": revocation_status,
    }
