# Build from the repository root:  docker build -f docker/Dockerfile -t asus-log-sentinel .
FROM python:3.12-slim

LABEL org.opencontainers.image.title="ASUS Log Sentinel" \
      org.opencontainers.image.description="Collects ASUS router logs and highlights security and stability issues" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 ASL_EDITION=docker DATA_DIR=/data TZ=UTC
WORKDIR /opt/sentinel
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app ./app

VOLUME ["/data"]
# 8080 = web UI, 5514 = syslog receiver (UDP + TCP)
EXPOSE 8080 5514/udp 5514/tcp
HEALTHCHECK --interval=60s --timeout=5s --start-period=20s \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz').status==200 else 1)" || exit 1
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--no-access-log"]
