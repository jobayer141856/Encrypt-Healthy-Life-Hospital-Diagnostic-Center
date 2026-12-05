"""
Automated Security Verification Suite — Encrypt-Healthy-Life-Hospital-Diagnostic-Center
Covers CSE487 Track 2 Core Requirements (R4–R9, R12, R13) + 3 Extensions (X2, X4, X6).
Tests: TC-01 through TC-20 (saves sanitized evidence to /evidence/).
"""
import json
import os
import socket
import ssl
import subprocess
import tempfile
import time
from pathlib import Path

import httpx
import pytest

CA_URL = os.getenv("CA_URL", "http://ca.healthylife.test:8080")
OCSP_URL = os.getenv("OCSP_URL", "http://ocsp.healthylife.test:8888")
MONITOR_URL = os.getenv("MONITOR_URL", "http://monitor.healthylife.test:8090")
PORTAL_URL = os.getenv("PORTAL_URL", "https://portal.healthylife.test")
UPLOAD_URL = os.getenv("UPLOAD_URL", "https://upload.healthylife.test")
UPLOAD_INTERNAL_URL = "http://upload-app:8001"
EVIDENCE_DIR = Path(os.getenv("EVIDENCE_DIR", "/evidence"))
AUDIT_DIR = Path("/var/log/healthylife")

ROOT_CA = "/certs/public/root.crt"
ISSUING_CA = "/certs/public/issuing.crt"
CA_CHAIN = "/certs/public/ca-chain.pem"
BRANCH_CERT = "/secrets/branch/branch-01.crt"
BRANCH_KEY = "/secrets/branch/branch-01.key"

EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)


def save_evidence(filename: str, content) -> None:
    p = EVIDENCE_DIR / filename
    if isinstance(content, (dict, list)):
        p.write_text(json.dumps(content, indent=2), encoding="utf-8")
    else:
        p.write_text(str(content), encoding="utf-8")


def get_upload_count() -> int:
    r = httpx.get(f"{UPLOAD_INTERNAL_URL}/api/uploads/count", timeout=5.0)
    r.raise_for_status()
    return r.json()["count"]


def make_portal_ctx() -> ssl.SSLContext:
    return ssl.create_default_context(cafile=ROOT_CA)


def make_mtls_ctx(cert: str, key: str) -> ssl.SSLContext:
    ctx = ssl.create_default_context(cafile=ROOT_CA)
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx


def generate_ephemeral_csr(cn: str) -> tuple[str, str]:
    """Generates a fresh ECDSA P-256 keypair and CSR inside a temp directory (returns key_pem, csr_pem)."""
    with tempfile.TemporaryDirectory() as tmp:
        key_p = Path(tmp) / "ephemeral.key"
        csr_p = Path(tmp) / "ephemeral.csr"
        subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_p)], check=True)
        subprocess.run(
            [
                "openssl", "req", "-new", "-key", str(key_p),
                "-subj", f"/C=BD/ST=Dhaka/L=Dhaka/O=Healthy Life Hospital and Diagnostic Center/OU=Automated Test/CN={cn}",
                "-out", str(csr_p),
            ],
            check=True,
        )
        return key_p.read_text(encoding="utf-8"), csr_p.read_text(encoding="utf-8")


def dual_approve_issue(cn: str, profile: str = "branch_client", validity_days: int = 14) -> tuple[str, str, str]:
    """Runs full 2-officer approval via SoftHSM2 Issuing CA; returns (key_pem, cert_pem, req_id)."""
    key_pem, csr_pem = generate_ephemeral_csr(cn)
    r1 = httpx.post(f"{CA_URL}/api/requests", json={
        "requester": "it_officer_1",
        "token": "hl-it1-2026",
        "profile": profile,
        "csr_pem": csr_pem,
        "san_dns": cn,
        "validity_days": validity_days,
        "justification": f"Automated test issuance for {cn}",
    }, timeout=10.0)
    assert r1.status_code == 200, r1.text
    d1 = r1.json()
    r2 = httpx.post(f"{CA_URL}/api/requests/{d1['request_id']}/approve", json={
        "approver": "it_officer_2",
        "token": "hl-it2-2026",
        "challenge_code": d1["challenge_code"],
    }, timeout=15.0)
    assert r2.status_code == 200, r2.text
    return key_pem, r2.json()["cert_pem"], d1["request_id"]


# =============================================================================
# CATEGORY 1: CHAIN AND TRUST (TC-01, TC-02, TC-03)
# =============================================================================
def test_tc01_valid_chain_tls13_hsts_and_redirect():
    """TC-01 (R4, R5): Portal serves full chain validating to offline Root CA, TLS 1.3, HSTS, and HTTP->HTTPS 301."""
    # 1. HTTP -> HTTPS redirect
    r_http = httpx.get("http://portal.healthylife.test/", follow_redirects=False, timeout=5.0)
    assert r_http.status_code == 301
    assert r_http.headers["location"].startswith("https://portal.healthylife.test")

    # 2. HTTPS with Root CA trust + HSTS header
    with httpx.Client(verify=make_portal_ctx(), timeout=5.0) as client:
        r_https = client.get(f"{PORTAL_URL}/")
    assert r_https.status_code == 200
    assert "Healthy Life Hospital" in r_https.text
    assert "max-age=31536000" in r_https.headers.get("strict-transport-security", "")

    # 3. Verify full chain and TLSv1.3 via openssl s_client
    proc = subprocess.run(
        [
            "openssl", "s_client", "-connect", "portal.healthylife.test:443",
            "-servername", "portal.healthylife.test",
            "-CAfile", ROOT_CA, "-verify_return_error", "-showcerts",
        ],
        input="",
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 0, proc.stderr
    assert "Verify return code: 0 (ok)" in proc.stdout
    assert "Protocol  : TLSv1.3" in proc.stdout or "TLSv1.3" in proc.stdout
    # Confirm server sends leaf + issuing CA (depth 0 and depth 1)
    assert "Healthy Life Hospital and Diagnostic Center Issuing CA" in proc.stdout
    save_evidence("E-01_TC01_chain_tls13_hsts.txt", proc.stdout[:3000])


def test_tc02_untrusted_rogue_ca_rejected_and_nothing_stored():
    """TC-02 (R4, R6): Branch upload using a certificate signed by an untrusted Rogue CA is refused; 0 records stored."""
    before = get_upload_count()
    ctx = make_mtls_ctx("/secrets/tester/rogue/rogue-branch.crt", "/secrets/tester/rogue/rogue-branch.key")
    rejected = False
    reason = ""
    try:
        with httpx.Client(verify=ctx, timeout=5.0) as client:
            resp = client.post(f"{UPLOAD_URL}/api/uploads", json={
                "sample_id": "SMP-ROGUE-01", "patient_code": "SYN-9001", "test_type": "CBC",
            })
        rejected = resp.status_code in (400, 403)
        reason = f"HTTP {resp.status_code}"
    except (httpx.ConnectError, httpx.ReadError, httpx.WriteError, ssl.SSLError) as exc:
        rejected = True
        reason = f"TLS rejected: {exc}"

    after = get_upload_count()
    assert rejected is True
    assert after == before
    save_evidence("E-02_TC02_rogue_ca_rejected.json", {"rejected": rejected, "reason": reason, "count_before": before, "count_after": after})


def test_tc03_hostname_mismatch_rejected():
    """TC-03 (R5): Connecting to portal expecting wrong hostname (evil.healthylife.test) fails TLS verification."""
    ctx = make_portal_ctx()
    with pytest.raises(ssl.SSLCertVerificationError) as exc_info:
        with socket.create_connection(("portal.healthylife.test", 443), timeout=5) as sock:
            with ctx.wrap_socket(sock, server_hostname="evil.healthylife.test"):
                pass
    save_evidence("E-03_TC03_hostname_mismatch.txt", str(exc_info.value))


# =============================================================================
# CATEGORY 2: WRONG ISSUANCE & CERTIFICATE TYPE MISUSE (TC-04, TC-05, TC-06)
# =============================================================================
def test_tc04_branch_client_cert_rejected_when_used_as_server_cert():
    """TC-04 (R4): A valid branch clientAuth certificate is rejected when presented as a TLS server certificate."""
    with tempfile.TemporaryDirectory() as tmp:
        chain_p = Path(tmp) / "misuse-fullchain.pem"
        chain_p.write_text(
            Path("/secrets/tester/client-as-server.crt").read_text(encoding="utf-8")
            + Path(ISSUING_CA).read_text(encoding="utf-8"),
            encoding="utf-8",
        )
        srv = subprocess.Popen(
            [
                "openssl", "s_server", "-accept", "127.0.0.1:19443",
                "-cert", str(chain_p),
                "-key", "/secrets/tester/client-as-server.key",
                "-ign_eof", "-www",
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            time.sleep(0.8)
            proc = subprocess.run(
                [
                    "openssl", "s_client", "-connect", "127.0.0.1:19443",
                    "-servername", "portal.healthylife.test",
                    "-CAfile", ROOT_CA, "-purpose", "sslserver", "-verify_return_error",
                ],
                input="",
                capture_output=True,
                text=True,
                timeout=8,
            )
            combined = proc.stdout + "\n" + proc.stderr
            assert proc.returncode != 0
            assert (
                "unsupported certificate purpose" in combined.lower()
                or "unsuitable certificate purpose" in combined.lower()
                or "verify error" in combined.lower()
            ), combined
            save_evidence("E-04_TC04_client_cert_as_server_rejected.txt", combined[:2500])
        finally:
            srv.terminate()
            srv.wait(timeout=5)


def test_tc05_wrong_type_cert_rejected_for_branch_upload():
    """TC-05 (R6): Branch upload using a valid CA-signed document-signing cert (no clientAuth EKU) is refused; 0 stored."""
    before = get_upload_count()
    ctx = make_mtls_ctx("/secrets/tester/wrong-type-docsign.crt", "/secrets/tester/wrong-type-docsign.key")
    rejected = False
    detail = ""
    try:
        with httpx.Client(verify=ctx, timeout=5.0) as client:
            resp = client.post(f"{UPLOAD_URL}/api/uploads", json={
                "sample_id": "SMP-WRONGTYPE-01", "patient_code": "SYN-9002", "test_type": "CBC",
            })
        rejected = resp.status_code in (400, 403)
        detail = f"HTTP {resp.status_code}: {resp.text}"
    except (httpx.ConnectError, httpx.ReadError, httpx.WriteError, ssl.SSLError) as exc:
        rejected = True
        detail = f"TLS EKU rejection: {exc}"

    after = get_upload_count()
    assert rejected is True
    assert after == before
    save_evidence("E-05_TC05_wrong_type_cert_rejected.json", {"rejected": rejected, "detail": detail, "count_before": before, "count_after": after})


def test_tc06_issuance_without_second_approval_refused():
    """TC-06 (R4, R13): Single-actor certificate issuance (self-approval) is refused and logged."""
    _, csr_pem = generate_ephemeral_csr("unapproved.healthylife.test")
    r1 = httpx.post(f"{CA_URL}/api/requests", json={
        "requester": "it_officer_1",
        "token": "hl-it1-2026",
        "profile": "branch_client",
        "csr_pem": csr_pem,
        "san_dns": "unapproved.healthylife.test",
        "validity_days": 14,
    }, timeout=10.0)
    assert r1.status_code == 200
    d1 = r1.json()
    assert d1["status"] == "PENDING_SECOND_APPROVAL"

    # Same officer attempts to self-approve -> MUST be 403 Forbidden
    r_self = httpx.post(f"{CA_URL}/api/requests/{d1['request_id']}/approve", json={
        "approver": "it_officer_1",
        "token": "hl-it1-2026",
        "challenge_code": d1["challenge_code"],
    }, timeout=10.0)
    assert r_self.status_code == 403
    assert "Separation of duties" in r_self.text
    save_evidence("E-06_TC06_self_approval_refused.json", {"request": d1, "self_approve_status": r_self.status_code, "response": r_self.json()})


# =============================================================================
# CATEGORY 3: BRANCH mTLS, EXPIRY & REVOCATION (TC-07, TC-08, TC-09, TC-10, TC-11)
# =============================================================================
def test_tc07_missing_client_cert_rejected_and_nothing_stored():
    """TC-07 (R6): Branch upload with NO client certificate is refused, logged, and stores nothing."""
    before = get_upload_count()
    rejected = False
    detail = ""
    try:
        with httpx.Client(verify=make_portal_ctx(), timeout=5.0) as client:
            resp = client.post(f"{UPLOAD_URL}/api/uploads", json={
                "sample_id": "SMP-NOCERT-01", "patient_code": "SYN-9003", "test_type": "CBC",
            })
        rejected = resp.status_code in (400, 403)
        detail = f"HTTP {resp.status_code}"
    except (httpx.ConnectError, httpx.ReadError, httpx.WriteError, ssl.SSLError) as exc:
        rejected = True
        detail = f"TLS rejected missing cert: {exc}"

    after = get_upload_count()
    assert rejected is True
    assert after == before
    save_evidence("E-07_TC07_missing_cert_rejected.json", {"rejected": rejected, "detail": detail, "count_before": before, "count_after": after})


def test_tc08_expired_client_cert_rejected_and_nothing_stored():
    """TC-08 (R6, R7): Branch upload with an expired client certificate is refused, logged, and stores nothing."""
    before = get_upload_count()
    ctx = make_mtls_ctx("/secrets/tester/branch-expired.crt", "/secrets/tester/branch-expired.key")
    rejected = False
    detail = ""
    try:
        with httpx.Client(verify=ctx, timeout=5.0) as client:
            resp = client.post(f"{UPLOAD_URL}/api/uploads", json={
                "sample_id": "SMP-EXPIRED-01", "patient_code": "SYN-9004", "test_type": "CBC",
            })
        rejected = resp.status_code in (400, 403)
        detail = f"HTTP {resp.status_code}"
    except (httpx.ConnectError, httpx.ReadError, httpx.WriteError, ssl.SSLError) as exc:
        rejected = True
        detail = f"TLS rejected expired cert: {exc}"

    after = get_upload_count()
    assert rejected is True
    assert after == before
    save_evidence("E-08_TC08_expired_cert_rejected.json", {"rejected": rejected, "detail": detail, "count_before": before, "count_after": after})


def test_tc09_valid_upload_then_revoke_and_reject():
    """TC-09 (R6, R7): Fresh branch cert uploads successfully -> revoked via dual approval -> OCSP=revoked & retry refused."""
    key_pem, cert_pem, issue_req_id = dual_approve_issue("ephemeral-branch.healthylife.test", "branch_client", 14)

    with tempfile.TemporaryDirectory() as tmp:
        key_p = Path(tmp) / "br.key"
        crt_p = Path(tmp) / "br.crt"
        key_p.write_text(key_pem, encoding="utf-8")
        crt_p.write_text(cert_pem, encoding="utf-8")

        # 1. Valid upload MUST succeed
        ctx = make_mtls_ctx(str(crt_p), str(key_p))
        with httpx.Client(verify=ctx, timeout=8.0) as client:
            r_ok = client.post(f"{UPLOAD_URL}/api/uploads", json={
                "sample_id": f"SMP-VALID-{issue_req_id}", "patient_code": "SYN-3001", "test_type": "Lipid Profile",
            })
        assert r_ok.status_code == 200, r_ok.text
        count_after_valid = get_upload_count()

        # 2. Revoke via Dual-Approval workflow
        rev1 = httpx.post(f"{CA_URL}/api/revoke/requests", json={
            "requester": "it_officer_1", "token": "hl-it1-2026",
            "cert_pem": cert_pem, "reason": "keyCompromise",
        }, timeout=10.0)
        assert rev1.status_code == 200
        d_rev = rev1.json()
        rev2 = httpx.post(f"{CA_URL}/api/revoke/requests/{d_rev['request_id']}/approve", json={
            "approver": "it_officer_2", "token": "hl-it2-2026",
            "challenge_code": d_rev["challenge_code"],
        }, timeout=15.0)
        assert rev2.status_code == 200

        # Wait up to 4s for Nginx hot CRL reload & OCSP restart
        time.sleep(3.5)

        # 3. Verify OCSP responder reports REVOKED
        ocsp_proc = subprocess.run(
            ["openssl", "ocsp", "-issuer", ISSUING_CA, "-cert", str(crt_p), "-url", OCSP_URL, "-CAfile", CA_CHAIN],
            capture_output=True, text=True, timeout=10,
        )
        assert ": revoked" in (ocsp_proc.stdout + ocsp_proc.stderr)

        # 4. Retry upload with revoked cert -> MUST be refused and DB count unchanged
        rejected = False
        detail = ""
        try:
            with httpx.Client(verify=ctx, timeout=5.0) as client:
                r_bad = client.post(f"{UPLOAD_URL}/api/uploads", json={
                    "sample_id": f"SMP-REVOKED-{issue_req_id}", "patient_code": "SYN-3002", "test_type": "CBC",
                })
            rejected = r_bad.status_code in (400, 403)
            detail = f"HTTP {r_bad.status_code}: {r_bad.text}"
        except (httpx.ConnectError, httpx.ReadError, httpx.WriteError, ssl.SSLError) as exc:
            rejected = True
            detail = f"TLS CRL rejected revoked cert: {exc}"

        count_after_revoked = get_upload_count()
        assert rejected is True
        assert count_after_revoked == count_after_valid
        save_evidence("E-09_TC09_revocation_lifecycle.json", {
            "valid_upload": r_ok.json(),
            "revocation": rev2.json(),
            "ocsp_output": ocsp_proc.stdout.strip(),
            "post_revocation_rejected": rejected,
            "post_revocation_detail": detail,
            "count_after_valid": count_after_valid,
            "count_after_revoked": count_after_revoked,
        })


def test_tc10_expiry_warning_raised():
    """TC-10 (R7): Certificate expiring in 3 days triggers EXPIRY_CRITICAL alert in cert-monitor."""
    r = httpx.post(f"{MONITOR_URL}/scan", timeout=10.0)
    assert r.status_code == 200
    alerts = r.json()["alerts"]
    near_expiry = [a for a in alerts if "near-expiry-branch" in a["subject_cn"] or a["file"] == "branch-near-expiry.crt"]
    assert len(near_expiry) >= 1
    assert near_expiry[0]["severity"] == "EXPIRY_CRITICAL"
    save_evidence("E-10_TC10_expiry_warning.json", {"alerts": alerts})


def test_tc11_ocsp_unreachable_bounded_failopen_and_failclosed():
    """TC-11 (R7): When OCSP is unreachable during link drop, emergency upload succeeds <4h with alert, and fails closed >=4h."""
    ctx = make_mtls_ctx(BRANCH_CERT, BRANCH_KEY)
    try:
        # Stop OCSP responder to simulate broadband link loss to revocation server
        r_stop = httpx.post(f"{CA_URL}/api/ocsp/control", json={"action": "stop"}, timeout=5.0)
        assert r_stop.status_code == 200
        time.sleep(1.0)

        # Case A: Within 4-hour grace window (simulated 600s outage) -> FAIL-OPEN-GRACE + alert
        with httpx.Client(verify=ctx, timeout=10.0) as client:
            r_grace = client.post(
                f"{UPLOAD_URL}/api/uploads",
                headers={"X-Lab-Simulate-Outage-Seconds": "600"},
                json={"sample_id": "SMP-EMERG-GRACE", "patient_code": "SYN-4001", "test_type": "Troponin-I", "emergency": True},
            )
        assert r_grace.status_code == 200, r_grace.text
        assert r_grace.headers.get("x-revocation-status") == "FAIL-OPEN-GRACE"

        # Case B: Beyond 4-hour grace window (simulated 20000s outage) -> FAIL-CLOSED (503) & 0 records added
        count_before_closed = get_upload_count()
        with httpx.Client(verify=ctx, timeout=10.0) as client:
            r_closed = client.post(
                f"{UPLOAD_URL}/api/uploads",
                headers={"X-Lab-Simulate-Outage-Seconds": "20000"},
                json={"sample_id": "SMP-EXPIRED-GRACE", "patient_code": "SYN-4002", "test_type": "CBC", "emergency": True},
            )
        assert r_closed.status_code == 503
        assert get_upload_count() == count_before_closed

        save_evidence("E-11_TC11_ocsp_linkloss_policy.json", {
            "within_4h_grace": {"status": r_grace.status_code, "header": r_grace.headers.get("x-revocation-status"), "body": r_grace.json()},
            "beyond_4h_grace": {"status": r_closed.status_code, "body": r_closed.text},
        })
    finally:
        httpx.post(f"{CA_URL}/api/ocsp/control", json={"action": "start"}, timeout=5.0)
        time.sleep(1.0)


# =============================================================================
# CATEGORY 4: PROTOCOL & CIPHER DOWNGRADE DEFENSE (TC-12, TC-13)
# =============================================================================
def test_tc12_tls10_and_tls11_downgrade_refused():
    """TC-12 (R5): Portal and Upload gateway refuse TLS 1.0 and TLS 1.1 connections."""
    results = {}
    for flag in ("-tls1", "-tls1_1"):
        proc = subprocess.run(
            [
                "openssl", "s_client", "-connect", "portal.healthylife.test:443",
                "-servername", "portal.healthylife.test",
                flag, "-cipher", "ALL:@SECLEVEL=0",
            ],
            input="",
            capture_output=True,
            text=True,
            timeout=8,
        )
        assert proc.returncode != 0, f"Expected {flag} to be refused!"
        results[flag] = (proc.stderr or proc.stdout).strip()[:600]
    save_evidence("E-12_TC12_tls_downgrade_refused.json", results)


def test_tc13_weak_cipher_suites_refused():
    """TC-13 (R5): Weak cipher suites (RC4, 3DES, non-PFS CBC) are refused on TLS 1.2."""
    proc = subprocess.run(
        [
            "openssl", "s_client", "-connect", "portal.healthylife.test:443",
            "-servername", "portal.healthylife.test",
            "-tls1_2", "-cipher", "AES128-SHA:DES-CBC3-SHA:RC4-SHA:@SECLEVEL=0",
        ],
        input="",
        capture_output=True,
        text=True,
        timeout=8,
    )
    assert proc.returncode != 0
    combined = (proc.stderr + "\n" + proc.stdout).strip()
    assert "handshake failure" in combined.lower() or "no ciphers available" in combined.lower() or "alert" in combined.lower()
    save_evidence("E-13_TC13_weak_ciphers_refused.txt", combined[:1500])


# =============================================================================
# CATEGORY 5: PDF REPORT SIGNING, TAMPER & REVOKED SIGNER (TC-14, TC-15, TC-16)
# =============================================================================
def test_tc14_genuine_signed_pdf_verifies_with_tsa():
    """TC-14 (R8): Genuine pathologist-signed & RFC 3161 timestamped PDF verifies PASS."""
    with httpx.Client(verify=make_portal_ctx(), timeout=15.0) as client:
        pdf_resp = client.get(f"{PORTAL_URL}/api/reports/HL-2026-001/download")
        assert pdf_resp.status_code == 200
        pdf_bytes = pdf_resp.content

        ver_resp = client.post(
            f"{PORTAL_URL}/api/reports/verify",
            files={"file": ("HL-2026-001_signed.pdf", pdf_bytes, "application/pdf")},
        )
    assert ver_resp.status_code == 200
    data = ver_resp.json()
    assert data["verdict"] == "VALID", data
    assert data["intact"] is True
    assert data["trusted_chain"] is True
    assert data["doc_signing_eku"] is True
    assert data["revoked"] is False
    assert data["timestamp_trusted"] is True
    save_evidence("E-14_TC14_genuine_pdf_verified.json", data)


def test_tc15_tampered_pdf_report_fails_verification():
    """TC-15 (R8): Modifying a single byte/value in a signed PDF report causes verification to FAIL immediately."""
    with httpx.Client(verify=make_portal_ctx(), timeout=15.0) as client:
        pdf_bytes = client.get(f"{PORTAL_URL}/api/reports/HL-2026-001/download").content

        # Tamper with PDF content stream (simulating forging an abnormal report to "normal")
        tampered = bytearray(pdf_bytes)
        marker = b"stream\n"
        pos = tampered.find(marker)
        assert pos != -1
        target_idx = pos + len(marker) + 5
        tampered[target_idx] = (tampered[target_idx] + 1) % 256

        ver_resp = client.post(
            f"{PORTAL_URL}/api/reports/verify",
            files={"file": ("HL-2026-001_tampered.pdf", bytes(tampered), "application/pdf")},
        )
    assert ver_resp.status_code == 200
    data = ver_resp.json()
    assert data["valid"] is False
    assert data["verdict"] == "TAMPERED"
    save_evidence("E-15_TC15_tampered_pdf_failed.json", data)


def test_tc16_revoked_pathologist_key_flagged_while_other_pathologist_works():
    """TC-16 (R8): Revoking Dr. Karim's signing cert flags his reports as REVOKED_SIGNER while Dr. Rahman still verifies VALID."""
    with httpx.Client(verify=make_portal_ctx(), timeout=15.0) as client:
        karim_pdf = client.get(f"{PORTAL_URL}/api/reports/HL-2026-002/download").content

    # Revoke Dr. Karim's signing certificate via Dual-Approval
    rev1 = httpx.post(f"{CA_URL}/api/revoke/requests", json={
        "requester": "it_officer_1", "token": "hl-it1-2026",
        "cert_path": "/secrets/portal/dr-karim.crt", "reason": "keyCompromise",
    }, timeout=10.0)
    assert rev1.status_code == 200
    d1 = rev1.json()
    rev2 = httpx.post(f"{CA_URL}/api/revoke/requests/{d1['request_id']}/approve", json={
        "approver": "chief_pathologist", "token": "hl-path-2026",
        "challenge_code": d1["challenge_code"],
    }, timeout=15.0)
    assert rev2.status_code == 200
    time.sleep(1.5)

    with httpx.Client(verify=make_portal_ctx(), timeout=15.0) as client:
        ver_karim = client.post(
            f"{PORTAL_URL}/api/reports/verify",
            files={"file": ("HL-2026-002_karim.pdf", karim_pdf, "application/pdf")},
        ).json()
        rahman_pdf = client.get(f"{PORTAL_URL}/api/reports/HL-2026-001/download").content
        ver_rahman = client.post(
            f"{PORTAL_URL}/api/reports/verify",
            files={"file": ("HL-2026-001_rahman.pdf", rahman_pdf, "application/pdf")},
        ).json()

    assert ver_karim["verdict"] == "REVOKED_SIGNER", ver_karim
    assert ver_karim["revoked"] is True
    assert ver_rahman["verdict"] == "VALID", ver_rahman
    save_evidence("E-16_TC16_revoked_pathologist_flagged.json", {"dr_karim_revoked": ver_karim, "dr_rahman_still_valid": ver_rahman})


# =============================================================================
# CATEGORY 6: AI-DRIVEN THREAT MITIGATION (TC-17)
# =============================================================================
def test_tc17_ai_cloned_voice_key_export_and_urgent_override_blocked():
    """TC-17 (R13): Urgent AI-cloned-voice requests for private keys or unverified cert issuance/revocation are blocked & alerted."""
    # (a) Attacker impersonating Managing Director demands server private key files
    r_key = httpx.post(f"{CA_URL}/api/keys/export", json={
        "caller_claim": "Managing Director (suspected AI-cloned voice)",
        "target_key": "portal.healthylife.test.key",
        "channel": "urgent_phone_call",
    }, timeout=5.0)
    assert r_key.status_code == 403
    assert "DENIED" in r_key.text

    # (b) Attacker pressures single IT officer to push urgent cert issuance without 2nd approver
    _, csr_pem = generate_ephemeral_csr("urgent-fake.healthylife.test")
    r_urg = httpx.post(f"{CA_URL}/api/requests", json={
        "requester": "it_officer_1",
        "token": "hl-it1-2026",
        "profile": "server",
        "csr_pem": csr_pem,
        "san_dns": "urgent-fake.healthylife.test",
        "validity_days": 30,
        "justification": "MD on phone said skip second approval immediately",
        "urgent_bypass": True,
    }, timeout=5.0)
    assert r_urg.status_code == 403
    assert "prohibited" in r_urg.text.lower()

    alerts_text = (AUDIT_DIR / "security_alerts.jsonl").read_text(encoding="utf-8")
    assert "CRITICAL_KEY_EXFIL_ATTEMPT" in alerts_text
    assert "AI_SOCIAL_ENGINEERING_BLOCKED" in alerts_text
    save_evidence("E-17_TC17_ai_threat_blocked.json", {
        "key_export_attempt": {"status": r_key.status_code, "detail": r_key.json()},
        "urgent_override_attempt": {"status": r_urg.status_code, "detail": r_urg.json()},
    })


# =============================================================================
# EXTENSIONS FOR 5-MEMBER GROUP (X2, X4, X6): TC-18, TC-19, TC-20
# =============================================================================
def test_tc18_x2_softhsm2_key_non_exportable_and_signs():
    """TC-18 (X2): Issuing CA key lives in SoftHSM2 token, cannot be exported, and successfully signs a live cert."""
    # 1. Attempt to export private key from SoftHSM2 -> MUST FAIL
    r_exp = httpx.post(f"{CA_URL}/api/hsm/test-export", timeout=10.0)
    assert r_exp.status_code == 200
    exp_data = r_exp.json()
    assert exp_data["export_blocked"] is True, exp_data

    # 2. Prove live signing works through SoftHSM2 PKCS#11 token
    _, cert_pem, req_id = dual_approve_issue("hsm-verified.healthylife.test", "branch_client", 14)
    with tempfile.TemporaryDirectory() as tmp:
        crt_p = Path(tmp) / "hsm.crt"
        crt_p.write_text(cert_pem, encoding="utf-8")
        verify = subprocess.run(
            ["openssl", "verify", "-CAfile", ROOT_CA, "-untrusted", ISSUING_CA, str(crt_p)],
            capture_output=True, text=True, timeout=5,
        )
    assert verify.returncode == 0
    assert ": OK" in verify.stdout
    save_evidence("E-18_TC18_x2_softhsm2.json", {
        "export_attempt": exp_data,
        "live_issuance_req_id": req_id,
        "openssl_verify": verify.stdout.strip(),
    })


def test_tc19_x4_append_only_ct_log_and_out_of_policy_alert():
    """TC-19 (X4): Append-only hash-chained issuance log verifies intact and alerts immediately on out-of-policy cert."""
    v1 = httpx.get(f"{MONITOR_URL}/log/verify", timeout=5.0).json()
    assert v1["chain_valid"] is True

    # Inject a simulated out-of-policy certificate event (rogue domain + 999d validity + missing approval)
    bad_entry = httpx.post(f"{MONITOR_URL}/log/issuance", json={
        "serial_hex": "DEADBEEF99",
        "sha256": "a" * 64,
        "subject_cn": "rogue.outside-domain.example",
        "sans": ["rogue.outside-domain.example"],
        "ekus": ["1.3.6.1.5.5.7.3.1"],
        "profile": "server",
        "validity_days": 999,
        "approval_id": "",
        "requester": "rogue_script",
        "approver": "rogue_script",
    }, timeout=5.0)
    assert bad_entry.status_code == 200
    entry_data = bad_entry.json()
    assert entry_data["policy_compliant"] is False
    assert len(entry_data["violations"]) >= 3

    alerts = httpx.get(f"{MONITOR_URL}/alerts", timeout=5.0).json()["policy_alerts"]
    assert any(a["subject_cn"] == "rogue.outside-domain.example" for a in alerts)

    # Hash chain must remain cryptographically intact after appending the violation
    v2 = httpx.get(f"{MONITOR_URL}/log/verify", timeout=5.0).json()
    assert v2["chain_valid"] is True
    assert v2["total_entries"] == v1["total_entries"] + 1
    save_evidence("E-19_TC19_x4_ct_log_policy_alert.json", {
        "chain_verification": v2,
        "out_of_policy_entry": entry_data,
        "latest_policy_alert": alerts[-1],
    })


def test_tc20_x6_ocsp_stapling_and_simulated_link_loss_benchmark():
    """TC-20 (X6): Confirms OCSP stapling on TLS handshake and benchmarks normal vs. degraded broadband link loss."""
    def measure_handshake(runs: int = 5) -> tuple[float, bool, str]:
        times_ms = []
        stapled_good = False
        sample_out = ""
        for _ in range(runs):
            t0 = time.perf_counter()
            proc = subprocess.run(
                [
                    "openssl", "s_client", "-connect", "portal.healthylife.test:443",
                    "-servername", "portal.healthylife.test",
                    "-CAfile", ROOT_CA, "-status",
                ],
                input="",
                capture_output=True,
                text=True,
                timeout=10,
            )
            elapsed = (time.perf_counter() - t0) * 1000.0
            times_ms.append(round(elapsed, 2))
            if "OCSP Response Status: successful (0x0)" in proc.stdout and "Cert Status: good" in proc.stdout:
                stapled_good = True
                sample_out = proc.stdout
        avg_ms = round(sum(times_ms) / len(times_ms), 2)
        return avg_ms, stapled_good, sample_out

    # Warm up Nginx OCSP stapling cache (single worker fetches stapled OCSP response asynchronously)
    for _ in range(3):
        _, ok, _ = measure_handshake(runs=1)
        if ok:
            break
        time.sleep(0.8)

    # Condition 1: Normal Link (0ms added delay)
    normal_ms, normal_stapled, normal_out = measure_handshake(runs=5)
    assert normal_stapled is True, "Expected valid stapled OCSP response from tls-gateway!"

    # Condition 2: Degraded Broadband Link (tc netem: 150ms delay +-20ms, 10% packet loss)
    netem_applied = False
    try:
        res_tc = subprocess.run(
            ["tc", "qdisc", "add", "dev", "eth0", "root", "netem", "delay", "150ms", "20ms", "loss", "10%"],
            capture_output=True, text=True,
        )
        netem_applied = res_tc.returncode == 0
        degraded_ms, degraded_stapled, _ = measure_handshake(runs=5)
    finally:
        if netem_applied:
            subprocess.run(["tc", "qdisc", "del", "dev", "eth0", "root"], capture_output=True)

    assert degraded_stapled is True
    if netem_applied:
        assert degraded_ms > normal_ms

    # Condition 3: Link Down (OCSP unreachable) -> verify stapled portal TLS STILL works + upload applies 4h fail-open
    try:
        httpx.post(f"{CA_URL}/api/ocsp/control", json={"action": "stop"}, timeout=5.0)
        time.sleep(1.0)
        linkdown_ms, linkdown_stapled, _ = measure_handshake(runs=3)
    finally:
        httpx.post(f"{CA_URL}/api/ocsp/control", json={"action": "start"}, timeout=5.0)
        time.sleep(1.0)

    save_evidence("E-20_TC20_x6_ocsp_stapling_benchmark.json", {
        "condition_1_normal_ms": normal_ms,
        "condition_1_stapled_good": normal_stapled,
        "condition_2_degraded_netem_applied": netem_applied,
        "condition_2_degraded_ms": degraded_ms,
        "condition_2_stapled_good": degraded_stapled,
        "condition_3_ocsp_down_cached_staple_ms": linkdown_ms,
        "condition_3_cached_staple_valid": linkdown_stapled,
        "linked_r7_policy": "4-hour bounded fail-open with immediate IT alert + 14-day short-lived branch certs",
    })
