#!/usr/bin/env python3
"""Front-desk branch upload CLI with clear plain-language error messages (R6)."""
import argparse
import ssl
import sys
import httpx


def main():
    parser = argparse.ArgumentParser(description="Healthy Life Branch Sample Uploader (mTLS)")
    parser.add_argument("--sample-id", default="SMP-2026-0001")
    parser.add_argument("--patient-code", default="SYN-PT-2001")
    parser.add_argument("--test-type", default="CBC")
    parser.add_argument("--cert", default="/secrets/branch/branch-01.crt")
    parser.add_argument("--key", default="/secrets/branch/branch-01.key")
    parser.add_argument("--ca", default="/certs/public/root.crt")
    parser.add_argument("--url", default="https://upload.healthylife.test/api/uploads")
    args = parser.parse_args()

    ctx = ssl.create_default_context(cafile=args.ca)
    ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)

    payload = {
        "sample_id": args.sample_id,
        "patient_code": args.patient_code,
        "test_type": args.test_type,
        "emergency": False,
    }
    try:
        with httpx.Client(verify=ctx, timeout=10.0) as client:
            resp = client.post(args.url, json=payload)
        if resp.status_code == 200:
            print(f"[SUCCESS] Sample uploaded securely over mutual TLS: {resp.json()}")
            sys.exit(0)
        else:
            print(f"[UPLOAD REFUSED — HTTP {resp.status_code}] {resp.text}")
            print("Action for Branch Staff: Contact IT Officers (ext. 201) to check this PC's device certificate.")
            sys.exit(2)
    except httpx.ConnectError as exc:
        print(f"[TLS CONNECTION REFUSED] Could not authenticate this branch PC: {exc}")
        print("Action for Branch Staff: Your device certificate may be expired or revoked. Contact IT immediately.")
        sys.exit(3)


if __name__ == "__main__":
    main()
