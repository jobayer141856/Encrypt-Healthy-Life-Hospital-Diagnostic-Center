#!/usr/bin/env python3
"""
Guided Demo Script matching CSE487 Spec §11.2 (Steps 1–10) + Extensions X2, X4, X6.
Never prints or exposes private keys or passphrases.
"""
import json
import subprocess
from pathlib import Path

EVIDENCE_DIR = Path("/evidence")


def section(num: str, title: str):
    print("\n" + "=" * 78)
    print(f"  DEMO STEP {num}: {title}")
    print("=" * 78)


def main():
    section("1", "Lab Isolation, Offline Root CA & SoftHSM2 Non-Exportable Key (X2 / TC-18)")
    print("- Docker network: healthylife_net (internal: true — zero external routing)")
    print("- Root CA container: STOPPED / OFFLINE (only started during signing ceremony)")
    print("- Running X2 SoftHSM2 export-denial check...")
    subprocess.run(["pytest", "-q", "/app/tests/test_security_controls.py", "-k", "test_tc18"], check=True)

    section("2–3", "Certificate Chain, Portal HTTPS (TLS 1.3), HSTS, HTTP->HTTPS & OCSP Stapling (TC-01, TC-20)")
    subprocess.run(["pytest", "-q", "/app/tests/test_security_controls.py", "-k", "test_tc01 or test_tc03 or test_tc20"], check=True)

    section("4", "Protocol Downgrade (TLS 1.0/1.1) & Weak Cipher Refusal (TC-12, TC-13)")
    subprocess.run(["pytest", "-q", "/app/tests/test_security_controls.py", "-k", "test_tc12 or test_tc13"], check=True)

    section("5–6", "Branch mTLS (Valid, Missing, Untrusted, Expired, Wrong-Type) & Live Revocation (TC-02..TC-09)")
    subprocess.run(
        ["pytest", "-q", "/app/tests/test_security_controls.py", "-k",
         "test_tc02 or test_tc04 or test_tc05 or test_tc06 or test_tc07 or test_tc08 or test_tc09"],
        check=True,
    )

    section("7", "Expiry Warnings (TC-10), OCSP Link-Loss Fail-Open (TC-11) & Append-Only CT Policy Watchdog (X4 / TC-19)")
    subprocess.run(["pytest", "-q", "/app/tests/test_security_controls.py", "-k", "test_tc10 or test_tc11 or test_tc19"], check=True)

    section("8", "PDF Report Signing (Per-Pathologist + TSA), Tamper Detection & Revoked Signer (TC-14..TC-16)")
    subprocess.run(["pytest", "-q", "/app/tests/test_security_controls.py", "-k", "test_tc14 or test_tc15 or test_tc16"], check=True)

    section("9", "AI-Driven Threat Test (Cloned Voice Key-Export & Urgent Override Blocked — TC-17)")
    subprocess.run(["pytest", "-q", "/app/tests/test_security_controls.py", "-k", "test_tc17"], check=True)

    section("10", "Evidence Summary & Remaining Risks")
    files = sorted(EVIDENCE_DIR.glob("E-*"))
    print(f"Generated {len(files)} sanitized evidence artifacts in ./evidence/:")
    for f in files:
        print(f"  - {f.name}")
    print("\nRemaining Risks (for final 30s of recorded demo):")
    print("  1. SoftHSM2 is a software stand-in; production should use server TPM 2.0 / FIPS HSM.")
    print("  2. 4-hour bounded fail-open allows a revoked branch cert for at most 4h during total OCSP outage.")
    print("  3. Legacy branch PC remains isolated behind local TLS-1.3 proxy until hardware replacement next year.")
    print("  4. Private-CA PDF signatures need a licensed CCA-approved CA if statutory digital-signature status is required.")


if __name__ == "__main__":
    main()
