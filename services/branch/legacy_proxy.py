"""
Isolated Local Legacy-Branch TLS 1.3 + mTLS Upgrade Proxy (R5).

Architectural solution for the single non-upgradable old branch PC:
Instead of weakening the central head-office server to accept insecure TLS 1.0
and weak ciphers, the old PC connects ONLY over a physically isolated local
branch loopback/VLAN to this proxy, which terminates and upgrades traffic to
hardened TLS 1.3 + Mutual TLS before traversing the broadband WAN.
"""
import ssl
import httpx
import uvicorn
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Healthy Life Legacy Branch PC Local TLS-1.3 Wrapper (Branch-03)")

CA_FILE = "/certs/public/root.crt"
CLIENT_CERT = "/secrets/branch/branch-03-legacy.crt"
CLIENT_KEY = "/secrets/branch/branch-03-legacy.key"
UPSTREAM_URL = "https://upload.healthylife.test/api/uploads"


class LegacySamplePayload(BaseModel):
    sample_id: str
    patient_code: str
    test_type: str
    emergency: bool = False


@app.get("/health")
def health():
    return {"status": "ok", "service": "legacy-branch-proxy", "upstream_tls": "TLS 1.3 + mTLS"}


@app.post("/legacy-upload")
def forward_from_legacy_pc(body: LegacySamplePayload):
    ctx = ssl.create_default_context(cafile=CA_FILE)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(certfile=CLIENT_CERT, keyfile=CLIENT_KEY)
    try:
        with httpx.Client(verify=ctx, timeout=10.0) as client:
            resp = client.post(UPSTREAM_URL, json=body.model_dump())
        if resp.status_code != 200:
            raise HTTPException(status_code=resp.status_code, detail=resp.text)
        return {"proxied_over": "TLS 1.3 + mTLS (branch-03-legacy)", "upstream_response": resp.json()}
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Upstream mTLS relay error: {exc}")


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8085)
