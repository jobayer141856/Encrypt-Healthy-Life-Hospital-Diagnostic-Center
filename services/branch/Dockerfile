FROM python:3.12-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    openssl \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
    fastapi==0.115.6 \
    uvicorn==0.34.0 \
    httpx==0.28.1

WORKDIR /app
COPY upload_cli.py /app/upload_cli.py
COPY legacy_proxy.py /app/legacy_proxy.py

EXPOSE 8085
