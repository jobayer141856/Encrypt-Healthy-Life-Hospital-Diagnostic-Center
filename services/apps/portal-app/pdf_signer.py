import io
import os
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Any

from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID, ObjectIdentifier
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import fields, signers, timestamps
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext
from pyhanko.keys import load_cert_from_pemder
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

CERTS_PUBLIC = Path(os.getenv("CERTS_PUBLIC_DIR", "/certs/public"))
PORTAL_SECRETS = Path(os.getenv("PORTAL_SECRETS_DIR", "/secrets/portal"))
TSA_URL = os.getenv("TSA_URL", "http://ca.healthylife.test:8080/tsa")
OCSP_URL = os.getenv("OCSP_URL", "http://ocsp.healthylife.test:8888")

DOC_SIGNING_OID = ObjectIdentifier("1.3.6.1.5.5.7.3.36")


def generate_unsigned_report_pdf(report: Dict[str, Any]) -> bytes:
    """Generates a clean synthetic diagnostic PDF report using ReportLab."""
    buf = io.BytesIO()
    c = canvas.Canvas(buf, pagesize=A4)
    width, height = A4

    # Header banner
    c.setFillColorRGB(0.06, 0.32, 0.44)
    c.rect(0, height - 95, width, 95, fill=True, stroke=False)
    c.setFillColorRGB(1, 1, 1)
    c.setFont("Helvetica-Bold", 18)
    c.drawString(45, height - 45, "HEALTHY LIFE HOSPITAL & DIAGNOSTIC CENTER")
    c.setFont("Helvetica", 10)
    c.drawString(45, height - 65, "Central Pathology Laboratory, Dhaka  |  SYNTHETIC LAB REPORT (TEST ENVIRONMENT)")
    c.drawString(45, height - 80, "Verify authenticity online at: https://portal.healthylife.test/verify")

    # Patient & Report Info
    c.setFillColorRGB(0.1, 0.1, 0.1)
    c.setFont("Helvetica-Bold", 12)
    c.drawString(45, height - 130, f"Report ID: {report['report_id']}")
    c.setFont("Helvetica", 11)
    c.drawString(45, height - 155, f"Synthetic Patient Code: {report['patient_code']}")
    c.drawString(45, height - 175, f"Patient Name (Synthetic): {report['patient_name']}")
    c.drawString(45, height - 195, f"Referring Physician: {report['doctor_name']}")
    c.drawString(45, height - 215, f"Sample Type / Test: {report['test_name']}")
    c.drawString(45, height - 235, f"Report Date (UTC): {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}")

    # Results box
    c.setStrokeColorRGB(0.06, 0.32, 0.44)
    c.setLineWidth(1.2)
    c.rect(45, height - 370, width - 90, 110, fill=False, stroke=True)
    c.setFont("Helvetica-Bold", 12)
    c.drawString(60, height - 285, "Laboratory Findings:")
    c.setFont("Helvetica-Bold", 13)
    c.drawString(60, height - 315, f"Result: {report['result_value']}")
    c.setFont("Helvetica", 11)
    c.drawString(60, height - 340, f"Reference Range: {report['reference_range']}")
    c.drawString(60, height - 360, f"Clinical Flag: {report['clinical_flag']}")

    # Cryptographic Signature Notice
    c.setFont("Helvetica-Bold", 11)
    c.drawString(45, height - 430, "Digital Signature Attestation (PAdES + RFC 3161 Timestamp):")
    c.setFont("Helvetica", 10)
    c.drawString(45, height - 450, f"Approved & Cryptographically Signed By: {report['pathologist_name']}")
    c.drawString(45, height - 468, "Any modification to this PDF invalidates the embedded cryptographic signature.")

    c.showPage()
    c.save()
    return buf.getvalue()


def sign_report_pdf(report: Dict[str, Any], pathologist_slug: str = "dr-rahman") -> bytes:
    """Generates and signs a PDF report using the pathologist's personal document-signing cert + RFC 3161 TSA."""
    key_path = PORTAL_SECRETS / f"{pathologist_slug}.key"
    cert_path = PORTAL_SECRETS / f"{pathologist_slug}.crt"
    issuing_path = CERTS_PUBLIC / "issuing.crt"

    if not key_path.exists() or not cert_path.exists():
        raise FileNotFoundError(f"Signing credentials not found for pathologist '{pathologist_slug}'")

    unsigned_pdf = generate_unsigned_report_pdf(report)
    signer = signers.SimpleSigner.load(
        str(key_path),
        str(cert_path),
        ca_chain_files=(str(issuing_path),),
    )

    timestamper = timestamps.HTTPTimeStamper(TSA_URL)

    in_buf = io.BytesIO(unsigned_pdf)
    writer = IncrementalPdfFileWriter(in_buf)
    fields.append_signature_field(
        writer,
        fields.SigFieldSpec(sig_field_name="PathologistSignature", box=(45, 250, 380, 320)),
    )

    meta = signers.PdfSignatureMetadata(
        field_name="PathologistSignature",
        reason=f"Pathologist Approval ({report['report_id']})",
        location="Healthy Life Hospital & Diagnostic Center — Dhaka Central Lab",
    )
    pdf_signer = signers.PdfSigner(meta, signer=signer, timestamper=timestamper)
    out_buf = io.BytesIO()
    pdf_signer.sign_pdf(writer, output=out_buf)
    return out_buf.getvalue()


def check_signer_revocation(cert_der: bytes) -> Dict[str, Any]:
    """Checks signer certificate revocation status against Issuing CRL and live OCSP responder."""
    cert = x509.load_der_x509_certificate(cert_der)
    serial = cert.serial_number
    revoked_crl = False
    ocsp_status = "unknown"

    # 1. Check local Issuing CRL
    crl_path = CERTS_PUBLIC / "issuing.crl"
    if crl_path.exists():
        crl = x509.load_pem_x509_crl(crl_path.read_bytes())
        if crl.get_revoked_certificate_by_serial_number(serial) is not None:
            revoked_crl = True

    # 2. Check live OCSP responder
    try:
        with tempfile.TemporaryDirectory() as tmp:
            cert_pem = Path(tmp) / "signer.crt"
            from cryptography.hazmat.primitives import serialization
            cert_pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            res = subprocess.run(
                [
                    "openssl", "ocsp",
                    "-issuer", str(CERTS_PUBLIC / "issuing.crt"),
                    "-cert", str(cert_pem),
                    "-url", OCSP_URL,
                    "-CAfile", str(CERTS_PUBLIC / "ca-chain.pem"),
                    "-timeout", "3",
                ],
                capture_output=True,
                text=True,
                timeout=5,
            )
            out = res.stdout + "\n" + res.stderr
            if ": revoked" in out:
                ocsp_status = "revoked"
            elif ": good" in out:
                ocsp_status = "good"
            else:
                ocsp_status = "unreachable"
    except Exception:
        ocsp_status = "unreachable"

    return {
        "revoked": revoked_crl or (ocsp_status == "revoked"),
        "crl_revoked": revoked_crl,
        "ocsp_status": ocsp_status,
    }


def verify_report_pdf(pdf_bytes: bytes) -> Dict[str, Any]:
    """Verifies PDF integrity, Healthy Life CA trust chain, Document-Signing EKU, TSA timestamp, and revocation."""
    try:
        reader = PdfFileReader(io.BytesIO(pdf_bytes))
        sigs = reader.embedded_signatures
    except Exception as exc:
        return {
            "verdict": "INVALID_PDF",
            "valid": False,
            "summary": f"Unable to parse PDF file: {exc}",
        }

    if not sigs:
        return {
            "verdict": "UNSIGNED",
            "valid": False,
            "summary": "This PDF does NOT contain a cryptographic digital signature.",
        }

    sig = sigs[0]
    root_cert = load_cert_from_pemder(str(CERTS_PUBLIC / "root.crt"))
    issuing_cert = load_cert_from_pemder(str(CERTS_PUBLIC / "issuing.crt"))
    other = [issuing_cert]
    tsa_path = CERTS_PUBLIC / "tsa.crt"
    if tsa_path.exists():
        other.append(load_cert_from_pemder(str(tsa_path)))

    vc = ValidationContext(trust_roots=[root_cert], other_certs=other, allow_fetching=False)

    try:
        status = validate_pdf_signature(sig, vc)
        intact = bool(status.intact)
        crypto_valid = bool(status.valid)
        trusted = bool(status.trusted)
        ts_valid = bool(status.timestamp_validity and status.timestamp_validity.trusted)
        ts_time = str(status.timestamp_validity.timestamp) if status.timestamp_validity else None
    except Exception as exc:
        return {
            "verdict": "TAMPERED",
            "valid": False,
            "intact": False,
            "summary": f"Signature verification failed (file may be tampered or corrupted): {exc}",
        }

    signer_der = sig.signer_cert.dump()
    signer_x509 = x509.load_der_x509_certificate(signer_der)
    signer_cn = signer_x509.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
    serial_hex = format(signer_x509.serial_number, "X")

    # Verify Document Signing EKU
    has_doc_eku = False
    try:
        eku_ext = signer_x509.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        oids = set(eku_ext.value)
        has_doc_eku = (DOC_SIGNING_OID in oids) or (ExtendedKeyUsageOID.EMAIL_PROTECTION in oids)
    except x509.ExtensionNotFound:
        has_doc_eku = False

    rev_info = check_signer_revocation(signer_der)

    if not intact or not crypto_valid:
        verdict = "TAMPERED"
        summary = "ALERT: Document was modified after signing! Do NOT trust this report."
    elif not trusted:
        verdict = "UNTRUSTED_SIGNER"
        summary = "ALERT: Signer certificate does not chain to Healthy Life Root CA."
    elif not has_doc_eku:
        verdict = "WRONG_CERT_TYPE"
        summary = "ALERT: Certificate is not authorized for document signing."
    elif rev_info["revoked"]:
        verdict = "REVOKED_SIGNER"
        summary = f"WARNING: Signer certificate ({signer_cn}) has been REVOKED! Treat this report as suspect."
    else:
        verdict = "VALID"
        summary = f"GENUINE REPORT: Cryptographically intact, trusted, and signed by active pathologist {signer_cn}."

    return {
        "verdict": verdict,
        "valid": verdict == "VALID",
        "intact": intact,
        "crypto_valid": crypto_valid,
        "trusted_chain": trusted,
        "doc_signing_eku": has_doc_eku,
        "signer_cn": signer_cn,
        "signer_serial_hex": serial_hex,
        "revoked": rev_info["revoked"],
        "crl_revoked": rev_info["crl_revoked"],
        "ocsp_status": rev_info["ocsp_status"],
        "timestamp_trusted": ts_valid,
        "timestamp_utc": ts_time,
        "summary": summary,
    }
