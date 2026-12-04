FROM python:3.12-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    openssl \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
    fastapi==0.115.6 \
    uvicorn==0.34.0 \
    python-multipart==0.0.19 \
    jinja2==3.1.4 \
    httpx==0.28.1 \
    reportlab==4.2.5 \
    pyHanko==0.25.3 \
    pyhanko-certvalidator==0.26.3 \
    cryptography==44.0.0

WORKDIR /app
COPY pdf_signer.py /app/pdf_signer.py
COPY main.py /app/main.py
COPY templates /app/templates

EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
