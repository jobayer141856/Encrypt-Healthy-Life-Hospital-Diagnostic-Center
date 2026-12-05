import asyncio
import os
from pathlib import Path
from typing import Dict

from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

from pdf_signer import sign_report_pdf, verify_report_pdf

app = FastAPI(title="Healthy Life Hospital & Diagnostic Center — Patient & Doctor Portal")
templates = Jinja2Templates(directory="/app/templates")

DATA_DIR = Path(os.getenv("DATA_DIR", "/data"))
REPORTS_DIR = DATA_DIR / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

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


@app.get("/health")
def health():
    return {"status": "ok", "service": "portal-app", "organization": "Healthy Life Hospital & Diagnostic Center"}


@app.get("/", response_class=HTMLResponse)
def index(request: Request):
    return templates.TemplateResponse(
        request,
        "index.html",
        {
            "reports": list(SYNTHETIC_REPORTS.values()),
            "tls_protocol": request.headers.get("X-TLS-Protocol", "Direct/Internal"),
            "tls_cipher": request.headers.get("X-TLS-Cipher", "N/A"),
        },
    )


@app.get("/verify", response_class=HTMLResponse)
def verify_page(request: Request):
    return templates.TemplateResponse(request, "verify.html", {"result": None})


@app.post("/verify", response_class=HTMLResponse)
async def verify_form_submit(request: Request, file: UploadFile = File(...)):
    pdf_bytes = await file.read()
    result = await asyncio.to_thread(verify_report_pdf, pdf_bytes)
    return templates.TemplateResponse(request, "verify.html", {"result": result, "filename": file.filename})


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
    report["pathologist_name"] = (
        "Dr. A. Rahman (Senior Pathologist)"
        if body.pathologist_slug == "dr-rahman"
        else "Dr. S. Karim (Consultant Pathologist)"
    )
    pdf_bytes = sign_report_pdf(report, pathologist_slug=body.pathologist_slug)
    return Response(content=pdf_bytes, media_type="application/pdf")


@app.post("/api/reports/verify")
async def api_verify_report(file: UploadFile = File(...)):
    pdf_bytes = await file.read()
    return await asyncio.to_thread(verify_report_pdf, pdf_bytes)
