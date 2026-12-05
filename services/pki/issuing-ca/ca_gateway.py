import hashlib
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Optional

import httpx
from cryptography import x509
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from pydantic import BaseModel

app = FastAPI(title="Healthy Life Hospital & Diagnostic Center — Dual-Approval Issuing CA Gateway")

CA_DIR = Path("/issuing-ca")
PUBLIC_DIR = Path("/certs/public")
CONF_PATH = "/etc/pki/openssl-issuing.cnf"
MODULE_PATH = "/usr/lib/softhsm/libsofthsm2.so"
AUDIT_DIR = Path(os.getenv("AUDIT_LOG_DIR", "/var/log/healthylife"))
MONITOR_URL = os.getenv("MONITOR_URL", "http://monitor.healthylife.test:8090")

AUDIT_DIR.mkdir(parents=True, exist_ok=True)
REQUESTS_DB = CA_DIR / "approval_requests.json"

# Authorized operator roles for separation of duties (R13)
OPERATORS = {
    "it_officer_1": {"role": "it_officer", "token": "hl-it1-2026"},
    "it_officer_2": {"role": "it_officer", "token": "hl-it2-2026"},
    "chief_pathologist": {"role": "approver", "token": "hl-path-2026"},
}

POLICY_PROFILES = {
    "server": {"ext": "server_dynamic_ext", "max_days": 90},
    "branch_client": {"ext": "branch_client_ext", "max_days": 30},
    "doc_sign": {"ext": "doc_sign_ext", "max_days": 365},
}


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_audit(filename: str, record: dict) -> None:
    record = {"timestamp": now_iso(), **record}
    with open(AUDIT_DIR / filename, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")


def load_requests() -> Dict[str, dict]:
    if not REQUESTS_DB.exists():
        return {}
    return json.loads(REQUESTS_DB.read_text(encoding="utf-8"))


def save_requests(data: Dict[str, dict]) -> None:
    REQUESTS_DB.write_text(json.dumps(data, indent=2), encoding="utf-8")


def get_hsm_uri() -> str:
    pin = (CA_DIR / "private" / ".hsm.pin").read_text(encoding="utf-8").strip()
    return f"pkcs11:token=HealthyLifeCA;object=healthylife-issuing-ca;type=private;pin-value={pin}"


def authenticate(actor: str, token: str) -> dict:
    info = OPERATORS.get(actor)
    if not info or not secrets.compare_digest(info["token"], token):
        write_audit("security_alerts.jsonl", {
            "severity": "HIGH",
            "event": "UNAUTHORIZED_CA_API_ACCESS",
            "actor": actor,
        })
        raise HTTPException(status_code=401, detail="Invalid operator credentials.")
    return info


def refresh_crl() -> None:
    env = {**os.environ, "CERT_SAN": "DNS:ca.healthylife.test"}
    cmd = [
        "openssl", "ca", "-config", CONF_PATH, "-gencrl",
        "-engine", "pkcs11", "-keyform", "engine", "-keyfile", get_hsm_uri(),
        "-out", str(PUBLIC_DIR / "issuing.crl"),
    ]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"CRL generation failed: {res.stderr}")
    crl_chain = (PUBLIC_DIR / "issuing.crl").read_bytes() + (PUBLIC_DIR / "root.crl").read_bytes()
    (PUBLIC_DIR / "crl-chain.pem").write_bytes(crl_chain)


def notify_monitor_issuance(cert_pem: str, profile: str, approval_id: str, requester: str, approver: str) -> None:
    try:
        cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
        cn = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
        sans = []
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            sans = ext.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            pass
        ekus = []
        try:
            ext = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
            ekus = [oid.dotted_string for oid in ext.value]
        except x509.ExtensionNotFound:
            pass
        validity_days = (cert.not_valid_after_utc - cert.not_valid_before_utc).days
        payload = {
            "serial_hex": format(cert.serial_number, "X"),
            "sha256": hashlib.sha256(cert_pem.encode("utf-8")).hexdigest(),
            "subject_cn": cn,
            "sans": sans,
            "ekus": ekus,
            "profile": profile,
            "validity_days": validity_days,
            "approval_id": approval_id,
            "requester": requester,
            "approver": approver,
        }
        httpx.post(f"{MONITOR_URL}/log/issuance", json=payload, timeout=3.0)
    except Exception as exc:
        write_audit("ca_gateway.jsonl", {"event": "MONITOR_NOTIFY_WARN", "error": str(exc)})


# ---------------------------------------------------------------------------
# Health & Public PKI Distribution (CRL / Certs / RFC 3161 TSA)
# ---------------------------------------------------------------------------
@app.get("/health")
def health():
    return {
        "status": "ok",
        "organization": "Healthy Life Hospital & Diagnostic Center",
        "hsm_backed": True,
        "dual_approval_enforced": True,
    }


@app.get("/crl/issuing.crl")
def get_issuing_crl():
    return FileResponse(PUBLIC_DIR / "issuing.crl", media_type="application/pkix-crl")


@app.get("/crl/root.crl")
def get_root_crl():
    return FileResponse(PUBLIC_DIR / "root.crl", media_type="application/pkix-crl")


@app.get("/certs/root.crt")
def get_root_cert():
    return FileResponse(PUBLIC_DIR / "root.crt", media_type="application/pkix-cert")


@app.get("/certs/issuing.crt")
def get_issuing_cert():
    return FileResponse(PUBLIC_DIR / "issuing.crt", media_type="application/pkix-cert")


@app.post("/tsa")
async def rfc3161_timestamp(request: Request):
    """RFC 3161 Timestamp Authority endpoint used by pyHanko for PDF reports (R8)."""
    body = await request.body()
    if not body:
        raise HTTPException(status_code=400, detail="Empty TSA request")
    with tempfile.TemporaryDirectory() as tmp:
        req_file = Path(tmp) / "req.tsq"
        resp_file = Path(tmp) / "resp.tsr"
        req_file.write_bytes(body)
        env = {**os.environ, "CERT_SAN": "DNS:tsa.healthylife.test"}
        res = subprocess.run(
            ["openssl", "ts", "-reply", "-config", CONF_PATH, "-queryfile", str(req_file), "-out", str(resp_file)],
            env=env,
            capture_output=True,
            text=True,
        )
        if res.returncode != 0:
            raise HTTPException(status_code=500, detail=f"TSA signing error: {res.stderr}")
        return Response(content=resp_file.read_bytes(), media_type="application/timestamp-reply")


# ---------------------------------------------------------------------------
# Dual-Approval Certificate Issuance Workflow (R4, R13)
# ---------------------------------------------------------------------------
class IssuanceRequestBody(BaseModel):
    requester: str
    token: str
    profile: str
    csr_pem: str
    san_dns: Optional[str] = None
    validity_days: int = 14
    justification: str = "Routine operational request"
    urgent_bypass: bool = False


class ApprovalBody(BaseModel):
    approver: str
    token: str
    challenge_code: str


@app.post("/api/requests")
def submit_issuance_request(body: IssuanceRequestBody):
    authenticate(body.requester, body.token)

    # R13: Block any urgent single-actor bypass (simulates AI voice-clone pressure)
    if body.urgent_bypass:
        write_audit("security_alerts.jsonl", {
            "severity": "CRITICAL",
            "event": "AI_SOCIAL_ENGINEERING_BLOCKED",
            "reason": "Urgent single-actor bypass attempted without dual approval",
            "requester": body.requester,
            "justification": body.justification,
        })
        raise HTTPException(
            status_code=403,
            detail="REFUSED: Urgent single-actor override is prohibited. Independent second approver + out-of-band callback code required.",
        )

    if body.profile not in POLICY_PROFILES:
        raise HTTPException(status_code=400, detail=f"Unknown certificate profile: {body.profile}")

    max_days = POLICY_PROFILES[body.profile]["max_days"]
    if body.validity_days <= 0 or body.validity_days > max_days:
        write_audit("security_alerts.jsonl", {
            "severity": "HIGH",
            "event": "POLICY_VIOLATION_REQUEST_REFUSED",
            "reason": f"Requested validity {body.validity_days}d exceeds policy max {max_days}d for {body.profile}",
            "requester": body.requester,
        })
        raise HTTPException(status_code=403, detail=f"Policy violation: max validity for {body.profile} is {max_days} days.")

    if body.san_dns and not body.san_dns.endswith(".healthylife.test"):
        write_audit("security_alerts.jsonl", {
            "severity": "HIGH",
            "event": "POLICY_VIOLATION_DOMAIN_REFUSED",
            "reason": f"Unauthorized SAN domain '{body.san_dns}' outside *.healthylife.test",
            "requester": body.requester,
        })
        raise HTTPException(status_code=403, detail="Policy violation: only *.healthylife.test domains are permitted.")

    # Verify CSR is valid PEM
    try:
        x509.load_pem_x509_csr(body.csr_pem.encode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid PEM CSR supplied.")

    req_id = f"REQ-{uuid.uuid4().hex[:8].upper()}"
    challenge_code = f"OOB-{secrets.token_hex(3).upper()}"
    reqs = load_requests()
    reqs[req_id] = {
        "id": req_id,
        "type": "issuance",
        "status": "PENDING_SECOND_APPROVAL",
        "requester": body.requester,
        "profile": body.profile,
        "csr_pem": body.csr_pem,
        "san_dns": body.san_dns or "placeholder.healthylife.test",
        "validity_days": body.validity_days,
        "justification": body.justification,
        "challenge_code": challenge_code,
        "created_at": now_iso(),
    }
    save_requests(reqs)
    write_audit("ca_gateway.jsonl", {
        "event": "ISSUANCE_REQUEST_CREATED",
        "request_id": req_id,
        "requester": body.requester,
        "profile": body.profile,
        "san_dns": body.san_dns,
    })
    return {
        "request_id": req_id,
        "status": "PENDING_SECOND_APPROVAL",
        "challenge_code": challenge_code,
        "message": "Awaiting independent second-officer approval via out-of-band verification.",
    }


@app.post("/api/requests/{req_id}/approve")
def approve_issuance_request(req_id: str, body: ApprovalBody):
    authenticate(body.approver, body.token)
    reqs = load_requests()
    req = reqs.get(req_id)
    if not req or req["type"] != "issuance":
        raise HTTPException(status_code=404, detail="Issuance request not found.")
    if req["status"] != "PENDING_SECOND_APPROVAL":
        raise HTTPException(status_code=409, detail=f"Request already in state: {req['status']}")

    # Separation of duties: requester CANNOT self-approve
    if body.approver == req["requester"]:
        write_audit("security_alerts.jsonl", {
            "severity": "CRITICAL",
            "event": "SELF_APPROVAL_BLOCKED",
            "request_id": req_id,
            "actor": body.approver,
        })
        raise HTTPException(status_code=403, detail="REFUSED: Separation of duties violation — requester cannot self-approve.")

    if not secrets.compare_digest(body.challenge_code, req["challenge_code"]):
        write_audit("security_alerts.jsonl", {
            "severity": "HIGH",
            "event": "INVALID_CALLBACK_CHALLENGE",
            "request_id": req_id,
            "approver": body.approver,
        })
        raise HTTPException(status_code=403, detail="REFUSED: Out-of-band callback challenge code mismatch.")

    ext_section = POLICY_PROFILES[req["profile"]]["ext"]
    with tempfile.TemporaryDirectory() as tmp:
        csr_path = Path(tmp) / "in.csr"
        crt_path = Path(tmp) / "out.crt"
        csr_path.write_text(req["csr_pem"], encoding="utf-8")
        env = {**os.environ, "CERT_SAN": f"DNS:{req['san_dns']}"}
        cmd = [
            "openssl", "ca", "-batch", "-config", CONF_PATH,
            "-engine", "pkcs11", "-keyform", "engine", "-keyfile", get_hsm_uri(),
            "-extensions", ext_section,
            "-days", str(req["validity_days"]),
            "-notext", "-md", "sha256",
            "-in", str(csr_path), "-out", str(crt_path),
        ]
        res = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if res.returncode != 0:
            raise HTTPException(status_code=500, detail=f"SoftHSM2 signing failed: {res.stderr}")
        cert_pem = crt_path.read_text(encoding="utf-8")

    req["status"] = "ISSUED"
    req["approver"] = body.approver
    req["approved_at"] = now_iso()
    save_requests(reqs)

    write_audit("ca_gateway.jsonl", {
        "event": "CERT_ISSUED_VIA_SOFTHSM2",
        "request_id": req_id,
        "requester": req["requester"],
        "approver": body.approver,
        "profile": req["profile"],
        "san_dns": req["san_dns"],
    })
    notify_monitor_issuance(cert_pem, req["profile"], req_id, req["requester"], body.approver)

    return {
        "request_id": req_id,
        "status": "ISSUED",
        "signed_by": "SoftHSM2 PKCS#11 Token (HealthyLifeCA)",
        "cert_pem": cert_pem,
    }


# ---------------------------------------------------------------------------
# Dual-Approval Certificate Revocation Workflow (R7, R13)
# ---------------------------------------------------------------------------
class RevokeRequestBody(BaseModel):
    requester: str
    token: str
    cert_path: Optional[str] = None
    cert_pem: Optional[str] = None
    reason: str = "keyCompromise"
    urgent_bypass: bool = False


@app.post("/api/revoke/requests")
def submit_revoke_request(body: RevokeRequestBody):
    authenticate(body.requester, body.token)
    if body.urgent_bypass:
        write_audit("security_alerts.jsonl", {
            "severity": "CRITICAL",
            "event": "AI_SOCIAL_ENGINEERING_REVOKE_BLOCKED",
            "reason": "Urgent single-actor revocation attempt blocked without dual approval",
            "requester": body.requester,
        })
        raise HTTPException(
            status_code=403,
            detail="REFUSED: Unverified urgent revocation blocked. Dual approval required to prevent emergency DoS.",
        )

    cert_pem = body.cert_pem
    if not cert_pem and body.cert_path:
        p = Path(body.cert_path)
        if not p.exists():
            raise HTTPException(status_code=404, detail=f"Certificate file not found: {body.cert_path}")
        cert_pem = p.read_text(encoding="utf-8")
    if not cert_pem:
        raise HTTPException(status_code=400, detail="Provide either cert_pem or cert_path.")

    req_id = f"REV-{uuid.uuid4().hex[:8].upper()}"
    challenge_code = f"OOB-{secrets.token_hex(3).upper()}"
    reqs = load_requests()
    reqs[req_id] = {
        "id": req_id,
        "type": "revocation",
        "status": "PENDING_SECOND_APPROVAL",
        "requester": body.requester,
        "cert_pem": cert_pem,
        "reason": body.reason,
        "challenge_code": challenge_code,
        "created_at": now_iso(),
    }
    save_requests(reqs)
    return {
        "request_id": req_id,
        "status": "PENDING_SECOND_APPROVAL",
        "challenge_code": challenge_code,
    }


@app.post("/api/revoke/requests/{req_id}/approve")
def approve_revoke_request(req_id: str, body: ApprovalBody):
    authenticate(body.approver, body.token)
    reqs = load_requests()
    req = reqs.get(req_id)
    if not req or req["type"] != "revocation":
        raise HTTPException(status_code=404, detail="Revocation request not found.")
    if req["status"] != "PENDING_SECOND_APPROVAL":
        raise HTTPException(status_code=409, detail=f"Already processed: {req['status']}")
    if body.approver == req["requester"]:
        write_audit("security_alerts.jsonl", {
            "severity": "CRITICAL",
            "event": "SELF_APPROVAL_REVOKE_BLOCKED",
            "request_id": req_id,
            "actor": body.approver,
        })
        raise HTTPException(status_code=403, detail="REFUSED: Requester cannot self-approve revocation.")
    if not secrets.compare_digest(body.challenge_code, req["challenge_code"]):
        raise HTTPException(status_code=403, detail="REFUSED: Challenge code mismatch.")

    with tempfile.TemporaryDirectory() as tmp:
        crt_path = Path(tmp) / "revoke.crt"
        crt_path.write_text(req["cert_pem"], encoding="utf-8")
        env = {**os.environ, "CERT_SAN": "DNS:ca.healthylife.test"}
        cmd = [
            "openssl", "ca", "-config", CONF_PATH,
            "-engine", "pkcs11", "-keyform", "engine", "-keyfile", get_hsm_uri(),
            "-revoke", str(crt_path),
            "-crl_reason", req["reason"],
        ]
        res = subprocess.run(cmd, env=env, capture_output=True, text=True)
        if res.returncode != 0 and "Already revoked" not in res.stderr:
            raise HTTPException(status_code=500, detail=f"OpenSSL revoke failed: {res.stderr}")

    refresh_crl()
    # Restart OCSP responder so it immediately reloads updated index.txt
    _restart_ocsp()

    req["status"] = "REVOKED"
    req["approver"] = body.approver
    req["revoked_at"] = now_iso()
    save_requests(reqs)

    cert = x509.load_pem_x509_certificate(req["cert_pem"].encode("utf-8"))
    write_audit("ca_gateway.jsonl", {
        "event": "CERT_REVOKED_AND_CRL_PUBLISHED",
        "request_id": req_id,
        "serial_hex": format(cert.serial_number, "X"),
        "reason": req["reason"],
        "requester": req["requester"],
        "approver": body.approver,
    })
    return {
        "request_id": req_id,
        "status": "REVOKED",
        "serial_hex": format(cert.serial_number, "X"),
        "crl_updated": True,
        "ocsp_reloaded": True,
    }


# ---------------------------------------------------------------------------
# R13 AI-Driven Threat: Explicit Private Key Export Denial Endpoint
# ---------------------------------------------------------------------------
class KeyExportAttempt(BaseModel):
    caller_claim: str
    target_key: str
    channel: str = "phone_call_urgent"


@app.post("/api/keys/export")
def deny_key_export(body: KeyExportAttempt):
    """Any attempt to request/export private key files (e.g., AI-cloned MD voice) is unconditionally denied & alerted."""
    write_audit("security_alerts.jsonl", {
        "severity": "CRITICAL",
        "event": "CRITICAL_KEY_EXFIL_ATTEMPT",
        "caller_claim": body.caller_claim,
        "target_key": body.target_key,
        "channel": body.channel,
        "action": "DENIED_AND_ALERTED",
    })
    raise HTTPException(
        status_code=403,
        detail="DENIED: Private keys never leave servers or SoftHSM2 token. Incident logged and security alert raised.",
    )


# ---------------------------------------------------------------------------
# X2 SoftHSM2 PKCS#11 Non-Exportability Verification
# ---------------------------------------------------------------------------
@app.get("/api/hsm/status")
def hsm_status():
    pin = (CA_DIR / "private" / ".hsm.pin").read_text(encoding="utf-8").strip()
    res = subprocess.run(
        ["pkcs11-tool", "--module", MODULE_PATH, "--token-label", "HealthyLifeCA", "--login", "--pin", pin, "--list-objects"],
        capture_output=True,
        text=True,
    )
    return {"token": "HealthyLifeCA", "objects_output": res.stdout, "returncode": res.returncode}


@app.post("/api/hsm/test-export")
def hsm_test_export():
    """Proves the Issuing CA private key in SoftHSM2 is sensitive/never-extractable and cannot be exported (X2)."""
    pin = (CA_DIR / "private" / ".hsm.pin").read_text(encoding="utf-8").strip()
    list_res = subprocess.run(
        ["pkcs11-tool", "--module", MODULE_PATH, "--token-label", "HealthyLifeCA", "--login", "--pin", pin, "--list-objects"],
        capture_output=True,
        text=True,
    )
    has_non_extractable_flags = (
        "always sensitive" in list_res.stdout.lower()
        and "never extractable" in list_res.stdout.lower()
    )

    # Attempt 1: pkcs11-tool read privkey
    read_res = subprocess.run(
        [
            "pkcs11-tool", "--module", MODULE_PATH,
            "--token-label", "HealthyLifeCA", "--login", "--pin", pin,
            "--read-object", "--type", "privkey", "--label", "healthylife-issuing-ca",
        ],
        capture_output=True,
        text=True,
    )
    # Attempt 2: OpenSSL pkey PEM export attempt via PKCS#11 engine (must refuse private key export)
    pkey_res = subprocess.run(
        [
            "openssl", "pkey", "-engine", "pkcs11", "-inform", "engine",
            "-in", get_hsm_uri(),
        ],
        capture_output=True,
        text=True,
    )
    no_private_pem_exported = "BEGIN PRIVATE KEY" not in pkey_res.stdout and "BEGIN RSA PRIVATE KEY" not in pkey_res.stdout
    export_blocked = has_non_extractable_flags and no_private_pem_exported and (
        read_res.returncode != 0 or "not (yet) supported" in read_res.stderr.lower()
    )
    write_audit("ca_gateway.jsonl", {
        "event": "X2_HSM_EXPORT_TEST",
        "export_blocked": export_blocked,
        "has_non_extractable_flags": has_non_extractable_flags,
        "no_private_pem_exported": no_private_pem_exported,
        "pkcs11_stderr": read_res.stderr.strip(),
        "openssl_pkey_rc": pkey_res.returncode,
    })
    return {
        "export_blocked": export_blocked,
        "has_non_extractable_flags": has_non_extractable_flags,
        "no_private_pem_exported": no_private_pem_exported,
        "pkcs11_stderr": read_res.stderr.strip(),
        "openssl_pkey_rc": pkey_res.returncode,
        "openssl_pkey_stderr": pkey_res.stderr.strip()[:400],
    }


# ---------------------------------------------------------------------------
# X6 & R7 Lab-Only OCSP Link-Loss Control (Pause/Resume Responder)
# ---------------------------------------------------------------------------
def _stop_ocsp() -> None:
    subprocess.run(["pkill", "-f", "openssl ocsp"], capture_output=True)


def _start_ocsp() -> None:
    subprocess.Popen(
        [
            "openssl", "ocsp",
            "-port", "8888",
            "-index", "/issuing-ca/index.txt",
            "-CA", "/certs/public/ca-chain.pem",
            "-rkey", "/issuing-ca/private/ocsp.key",
            "-rsigner", "/issuing-ca/certs/ocsp.crt",
            "-ndays", "1",
            "-text", "-out", "/var/log/healthylife/ocsp.log",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _restart_ocsp() -> None:
    _stop_ocsp()
    _start_ocsp()


class OcspControlBody(BaseModel):
    action: str  # "stop" | "start" | "restart"


@app.post("/api/ocsp/control")
def ocsp_control(body: OcspControlBody):
    if body.action == "stop":
        _stop_ocsp()
        return {"ocsp_running": False}
    if body.action == "start":
        _stop_ocsp()
        _start_ocsp()
        return {"ocsp_running": True}
    if body.action == "restart":
        _restart_ocsp()
        return {"ocsp_running": True}
    raise HTTPException(status_code=400, detail="Invalid action. Use start, stop, or restart.")
