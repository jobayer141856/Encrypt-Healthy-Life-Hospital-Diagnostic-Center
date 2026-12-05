import asyncio
import json
import os
import re
import ssl
from pathlib import Path
from typing import Dict, Optional

import httpx
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from pdf_signer import sign_report_pdf, verify_report_pdf

app = FastAPI(title="Healthy Life Hospital & Diagnostic Center — Patient & Doctor Portal")
templates = Jinja2Templates(directory="/app/templates")

DATA_DIR = Path(os.getenv("DATA_DIR", "/data"))
REPORTS_DIR = DATA_DIR / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

AUDIT_DIR = Path(os.getenv("AUDIT_LOG_DIR", "/var/log/healthylife"))
CERTS_PUBLIC = Path(os.getenv("CERTS_PUBLIC_DIR", "/certs/public"))
CA_URL = os.getenv("CA_URL", "http://ca.healthylife.test:8080")
MONITOR_URL = os.getenv("MONITOR_URL", "http://monitor.healthylife.test:8090")
UPLOAD_INTERNAL_URL = os.getenv("UPLOAD_INTERNAL_URL", "http://upload-app:8001")
UPLOAD_GATEWAY_URL = os.getenv("UPLOAD_GATEWAY_URL", "https://upload.healthylife.test")
LEGACY_PROXY_URL = os.getenv("LEGACY_PROXY_URL", "http://legacy-proxy.branch-03.healthylife.test:8085")

PATHOLOGISTS = {
    "dr-rahman": "Dr. A. Rahman (Senior Pathologist)",
    "dr-karim": "Dr. S. Karim (Consultant Pathologist)",
}

# 100% synthetic diagnostic reports (Spec §14: zero real patient data)
SYNTHETIC_REPORTS: Dict[str, dict] = {
    "HL-2026-001": {
        "report_id": "HL-2026-001",
        "patient_code": "SYN-PT-1001",
        "patient_name": "Synthetic Patient Alpha",
        "doctor_name": "Dr. M. Hasan (Referring Physician)",
        "test_name": "HbA1c (Glycated Hemoglobin)",
        "result_value": "8.4% (Elevated)",
        "reference_range": "4.0% - 5.6% (Normal)",
        "clinical_flag": "ABNORMAL — Clinical Follow-up Required",
        "pathologist_slug": "dr-rahman",
        "pathologist_name": "Dr. A. Rahman (Senior Pathologist)",
    },
    "HL-2026-002": {
        "report_id": "HL-2026-002",
        "patient_code": "SYN-PT-1002",
        "patient_name": "Synthetic Patient Beta",
        "doctor_name": "Dr. N. Sultana (Corporate Medical Officer)",
        "test_name": "Hepatitis B Surface Antigen (HBsAg)",
        "result_value": "REACTIVE (Positive)",
        "reference_range": "Non-Reactive (Negative)",
        "clinical_flag": "ABNORMAL — Confirmatory Testing Required",
        "pathologist_slug": "dr-karim",
        "pathologist_name": "Dr. S. Karim (Consultant Pathologist)",
    },
}


def safe_filename_stem(raw: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", raw).strip("._")[:64] or "custom_report"


def read_jsonl_tail(filename: str, limit: int = 30) -> list[dict]:
    """Read up to the newest `limit` valid JSON lines from AUDIT_DIR, newest first."""
    path = AUDIT_DIR / filename
    if not path.exists():
        return []
    entries: list[dict] = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        raw = line.strip()
        if not raw:
            continue
        try:
            entries.append(json.loads(raw))
        except json.JSONDecodeError:
            continue
    return list(reversed(entries[-limit:]))


def fetch_json(url: str, timeout: float = 2.5) -> tuple[Optional[dict], Optional[str]]:
    """Perform a read-only GET request returning (payload, error_message)."""
    try:
        resp = httpx.get(url, timeout=timeout)
        resp.raise_for_status()
        return resp.json(), None
    except Exception as exc:
        return None, f"{type(exc).__name__}: {exc}"


def render_uploads_page(request: Request, test_result: Optional[dict] = None) -> HTMLResponse:
    uploads_data, uploads_error = fetch_json(f"{UPLOAD_INTERNAL_URL}/api/uploads?limit=30")
    count_data, count_error = fetch_json(f"{UPLOAD_INTERNAL_URL}/api/uploads/count")
    uploads = uploads_data.get("uploads", []) if uploads_data else []
    upload_count = count_data.get("count", len(uploads)) if count_data else ("?" if count_error else len(uploads))
    audit_events = read_jsonl_tail("upload_audit.jsonl", limit=30)
    refused_count = sum(1 for ev in audit_events if not ev.get("stored", False))
    return templates.TemplateResponse(
        request,
        "uploads.html",
        {
            "active_nav": "uploads",
            "test_result": test_result,
            "uploads": uploads,
            "uploads_error": uploads_error,
            "upload_count": upload_count,
            "refused_count": refused_count,
            "audit_events": audit_events,
        },
    )


@app.get("/health")
def health():
    return {"status": "ok", "service": "portal-app", "organization": "Healthy Life Hospital & Diagnostic Center"}


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "active_nav": "reports",
            "reports": list(SYNTHETIC_REPORTS.values()),
            "tls_protocol": request.headers.get("X-TLS-Protocol", "Direct/Internal"),
            "tls_cipher": request.headers.get("X-TLS-Cipher", "N/A"),
        },
    )


@app.get("/sign", response_class=HTMLResponse)
def sign_page(request: Request):
    return templates.TemplateResponse(request, "sign.html", {"active_nav": "sign"})


@app.post("/sign")
async def sign_form_submit(
    report_id: str = Form("HL-2026-CUSTOM"),
    patient_code: str = Form("SYN-PT-9999"),
    patient_name: str = Form("Synthetic Test Patient"),
    doctor_name: str = Form("Dr. M. Hasan (Referring Physician)"),
    test_name: str = Form("Complete Blood Count (CBC)"),
    result_value: str = Form("WBC 14.8 x10^9/L (High)"),
    reference_range: str = Form("4.0 - 11.0 x10^9/L"),
    clinical_flag: str = Form("ABNORMAL — Clinical Follow-up Required"),
    pathologist_slug: str = Form("dr-rahman"),
):
    if pathologist_slug not in PATHOLOGISTS:
        raise HTTPException(status_code=400, detail="Unsupported pathologist signing identity.")
    report = {
        "report_id": report_id,
        "patient_code": patient_code,
        "patient_name": patient_name,
        "doctor_name": doctor_name,
        "test_name": test_name,
        "result_value": result_value,
        "reference_range": reference_range,
        "clinical_flag": clinical_flag,
        "pathologist_slug": pathologist_slug,
        "pathologist_name": PATHOLOGISTS[pathologist_slug],
    }
    pdf_bytes = await asyncio.to_thread(sign_report_pdf, report, pathologist_slug)
    filename = f"{safe_filename_stem(report_id)}_signed.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@app.get("/verify", response_class=HTMLResponse)
def verify_page(request: Request):
    return templates.TemplateResponse(request, "verify.html", {"active_nav": "verify", "result": None})


@app.post("/verify", response_class=HTMLResponse)
async def verify_form_submit(request: Request, file: UploadFile = File(...)):
    pdf_bytes = await file.read()
    result = await asyncio.to_thread(verify_report_pdf, pdf_bytes)
    return templates.TemplateResponse(
        request,
        "verify.html",
        {"active_nav": "verify", "result": result, "filename": file.filename},
    )


@app.get("/uploads", response_class=HTMLResponse)
def uploads_page(request: Request):
    return render_uploads_page(request)


@app.post("/uploads/test-legacy", response_class=HTMLResponse)
def test_legacy_upload(
    request: Request,
    sample_id: str = Form("SMP-UI-2026"),
    patient_code: str = Form("SYN-PT-3001"),
    test_type: str = Form("CBC"),
):
    payload = {
        "sample_id": sample_id,
        "patient_code": patient_code,
        "test_type": test_type,
        "emergency": False,
    }
    try:
        resp = httpx.post(f"{LEGACY_PROXY_URL}/legacy-upload", json=payload, timeout=10.0)
        if resp.status_code == 200:
            data = resp.json()
            upstream = data.get("upstream_response", {})
            test_result = {
                "ok": True,
                "title": "TLS 1.3 + mTLS Legacy Proxy Upload Accepted",
                "detail": (
                    f"Relayed via {data.get('proxied_over')} — record_id={upstream.get('record_id')}, "
                    f"sample_id={upstream.get('sample_id')}, revocation_status={upstream.get('revocation_status')}."
                ),
            }
        else:
            test_result = {
                "ok": False,
                "title": f"Legacy Proxy Upload Failed (HTTP {resp.status_code})",
                "detail": resp.text,
            }
    except Exception as exc:
        test_result = {
            "ok": False,
            "title": "Legacy Proxy Unreachable",
            "detail": f"{type(exc).__name__}: {exc}",
        }
    return render_uploads_page(request, test_result=test_result)


@app.post("/uploads/test-no-cert", response_class=HTMLResponse)
def test_no_cert_upload(request: Request):
    before_data, _ = fetch_json(f"{UPLOAD_INTERNAL_URL}/api/uploads/count")
    before = before_data.get("count", 0) if before_data else 0

    refused_reason = ""
    refused = False
    try:
        ctx = ssl.create_default_context(cafile=str(CERTS_PUBLIC / "root.crt"))
        with httpx.Client(verify=ctx, timeout=5.0) as client:
            resp = client.post(
                f"{UPLOAD_GATEWAY_URL}/api/uploads",
                json={"sample_id": "SMP-NOCERT-UI", "patient_code": "SYN-PT-0000", "test_type": "CBC"},
            )
        refused = resp.status_code in (400, 403)
        refused_reason = f"HTTP {resp.status_code} returned by gateway"
    except Exception as exc:
        refused = True
        refused_reason = f"TLS handshake rejected connection ({type(exc).__name__}: {exc})"

    after_data, _ = fetch_json(f"{UPLOAD_INTERNAL_URL}/api/uploads/count")
    after = after_data.get("count", before) if after_data else before
    records_added = after - before

    test_result = {
        "ok": refused and records_added == 0,
        "title": "Unauthenticated Upload Refused as Expected (R6)" if refused else "Unexpected Upload Response",
        "detail": f"{refused_reason}. Records added to uploads.db: {records_added}.",
    }
    return render_uploads_page(request, test_result=test_result)


@app.get("/monitor", response_class=HTMLResponse)
def monitor_page(request: Request):
    ca_health, ca_error = fetch_json(f"{CA_URL}/health")
    hsm_status, hsm_error = fetch_json(f"{CA_URL}/api/hsm/status")
    monitor_health, monitor_error = fetch_json(f"{MONITOR_URL}/health")
    ct_verify, ct_verify_error = fetch_json(f"{MONITOR_URL}/log/verify")
    ct_entries_data, ct_entries_error = fetch_json(f"{MONITOR_URL}/log/entries")
    expiry_data, _ = fetch_json(f"{MONITOR_URL}/expiry-alerts")
    policy_data, _ = fetch_json(f"{MONITOR_URL}/alerts")

    ct_entries = list(reversed(ct_entries_data.get("entries", []))) if ct_entries_data else []
    expiry_alerts = expiry_data.get("alerts", []) if expiry_data else []
    policy_alerts = list(reversed(policy_data.get("policy_alerts", []))) if policy_data else []
    security_alerts = read_jsonl_tail("security_alerts.jsonl", limit=30)

    return templates.TemplateResponse(
        request,
        "monitor.html",
        {
            "active_nav": "monitor",
            "ca_health": ca_health,
            "ca_error": ca_error,
            "hsm_status": hsm_status,
            "hsm_error": hsm_error,
            "monitor_health": monitor_health,
            "monitor_error": monitor_error or ct_entries_error,
            "ct_verify": ct_verify,
            "ct_verify_error": ct_verify_error,
            "ct_entries": ct_entries,
            "expiry_alerts": expiry_alerts,
            "policy_alerts": policy_alerts,
            "security_alerts": security_alerts,
        },
    )


@app.get("/api/reports/{report_id}/download")
def download_signed_report(report_id: str):
    report = SYNTHETIC_REPORTS.get(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found.")
    pdf_bytes = sign_report_pdf(report, pathologist_slug=report["pathologist_slug"])
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{report_id}_signed.pdf"'},
    )


class SignCustomReportBody(BaseModel):
    report_id: str = "HL-2026-CUSTOM"
    patient_code: str = "SYN-PT-9999"
    patient_name: str = "Synthetic Test Patient"
    doctor_name: str = "Dr. Demo Referrer"
    test_name: str = "Complete Blood Count (CBC)"
    result_value: str = "WBC 14.8 x10^9/L (High)"
    reference_range: str = "4.0 - 11.0 x10^9/L"
    clinical_flag: str = "ABNORMAL"
    pathologist_slug: str = "dr-rahman"


@app.post("/api/reports/sign")
def api_sign_report(body: SignCustomReportBody):
    report = body.model_dump()
    report["pathologist_name"] = PATHOLOGISTS.get(body.pathologist_slug, PATHOLOGISTS["dr-karim"])
    pdf_bytes = sign_report_pdf(report, pathologist_slug=body.pathologist_slug)
    return Response(content=pdf_bytes, media_type="application/pdf")


@app.post("/api/reports/verify")
async def api_verify_report(file: UploadFile = File(...)):
    pdf_bytes = await file.read()
    return await asyncio.to_thread(verify_report_pdf, pdf_bytes)
