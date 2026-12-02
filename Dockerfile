# mailguard – single container, based on python:3.12-slim, process does not run as root
FROM python:3.12-slim AS base

LABEL org.opencontainers.image.title="mailguard" \
      org.opencontainers.image.description="Self-hosted spam filter with whitelists and blacklists for IMAP mailboxes (Docker/Unraid)" \
      org.opencontainers.image.source="https://github.com/thomasbeckert-mab/mailguard"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    MAILGUARD_CONFIG_DIR=/config \
    PUID=99 PGID=100 TZ=Europe/Berlin

RUN apt-get update \
 && apt-get install -y --no-install-recommends tzdata curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY alembic.ini .
COPY app ./app
COPY docker/entrypoint.sh /entrypoint.sh
RUN chmod 0755 /entrypoint.sh \
 && python -m compileall -q app

VOLUME ["/config"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/health || exit 1

# The entrypoint prepares /config for PUID:PGID and starts uvicorn without root privileges
ENTRYPOINT ["/entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--forwarded-allow-ips", "*", "--timeout-graceful-shutdown", "20"]
