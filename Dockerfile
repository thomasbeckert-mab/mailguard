# mailguard – ein Container, Basis python:3.12-slim, Prozess läuft nicht als root
FROM python:3.12-slim AS base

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

# htmx fest versioniert mitliefern (keine CDN-Abhängigkeit zur Laufzeit)
ARG HTMX_VERSION=2.0.4
RUN mkdir -p /app/app/web/static \
 && curl -fsSL "https://unpkg.com/htmx.org@${HTMX_VERSION}/dist/htmx.min.js" -o /app/htmx.min.js

COPY alembic.ini .
COPY app ./app
COPY docker/entrypoint.sh /entrypoint.sh
RUN mv /app/htmx.min.js /app/app/web/static/htmx.min.js \
 && chmod 0755 /entrypoint.sh \
 && python -m compileall -q app

VOLUME ["/config"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/health || exit 1

# Der Entrypoint richtet /config für PUID:PGID ein und startet uvicorn ohne root-Rechte
ENTRYPOINT ["/entrypoint.sh"]
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--forwarded-allow-ips", "*", "--timeout-graceful-shutdown", "20"]
