FROM python:3.12-slim-bookworm

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir \
    fastapi==0.115.6 \
    uvicorn==0.34.0 \
    cryptography==44.0.0

WORKDIR /app
COPY monitor.py /app/monitor.py

EXPOSE 8090
CMD ["uvicorn", "monitor:app", "--host", "0.0.0.0", "--port", "8090"]
