ARG PYTHON_VERSION=3.14-slim

FROM python:${PYTHON_VERSION} AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /build

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY requirements-prod.txt ./requirements-prod.txt
RUN pip install --no-cache-dir -r requirements-prod.txt

FROM python:${PYTHON_VERSION} AS runtime

ARG BUILD_DATE=unknown
ARG VCS_REF=unknown
ARG IMAGE_VERSION=1.0.0

LABEL org.opencontainers.image.title="Permission Monitor Backend API" \
      org.opencontainers.image.description="Hardened FastAPI runtime for Permission Monitor (Project 072)" \
      org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.revision="${VCS_REF}"

ENV PATH="/opt/venv/bin:$PATH" \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONFAULTHANDLER=1 \
    PYTHONPATH="/app/backend/app" \
    APP_ENV="production" \
    P072_DB_SCHEMA_MODE="alembic" \
    P072_POLICY_FILE="/app/backend/config/evaluation_policy.yaml" \
    P072_RESULTS_DIR="/app/results"

RUN groupadd --system --gid 10001 p072 \
    && useradd --system --uid 10001 --gid p072 --home-dir /app --shell /usr/sbin/nologin p072 \
    && mkdir -p /app/backend/config /app/results /var/lib/project072/audit_ledger \
    && chown 10001:10001 /app/results /var/lib/project072/audit_ledger \
    && chmod 0750 /app/results /var/lib/project072/audit_ledger

WORKDIR /app/backend

COPY --from=builder /opt/venv /opt/venv
COPY --chown=root:p072 app ./app
COPY --chown=root:p072 config/evaluation_policy.yaml ./config/evaluation_policy.yaml
COPY --chown=root:p072 alembic.ini ./alembic.ini
COPY --chown=root:p072 alembic ./alembic
COPY --chown=root:p072 scripts ./scripts

RUN chmod -R a-w /app/backend

USER 10001:10001

EXPOSE 8000

STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import os, ssl, sys, urllib.request; scheme = 'https' if os.getenv('P072_TLS_CERT_FILE') else 'http'; path = os.getenv('P072_HEALTHCHECK_PATH', '/api/v1/health/ready'); url = f'{scheme}://127.0.0.1:8000{path}'; ctx = ssl._create_unverified_context() if scheme == 'https' else None; resp = urllib.request.urlopen(urllib.request.Request(url), timeout=4, context=ctx); sys.exit(0 if resp.status == 200 else 1)"]

CMD ["uvicorn", "permission_monitor.api.main:app", "--host", "0.0.0.0", "--port", "8000", "--timeout-graceful-shutdown", "20", "--no-proxy-headers", "--no-server-header"]

FROM runtime AS backup_runtime

LABEL org.opencontainers.image.title="Permission Monitor Backup Runtime" \
      org.opencontainers.image.description="Least-privilege PostgreSQL 18 client and encrypted backup runner for Permission Monitor (Project 072)"

ENV PATH="/opt/venv/bin:/usr/lib/postgresql/18/bin:$PATH"

USER root

COPY --from=postgres:18 /usr/local/share/keyrings/postgres.gpg.asc /usr/local/share/keyrings/postgres.gpg.asc

RUN echo "deb [ signed-by=/usr/local/share/keyrings/postgres.gpg.asc ] http://apt.postgresql.org/pub/repos/apt trixie-pgdg main 18" > /etc/apt/sources.list.d/pgdg.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends postgresql-client-18 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /var/lib/project072/backups \
    && chown 10001:10001 /var/lib/project072/backups \
    && chmod 0750 /var/lib/project072/backups

USER 10001:10001

HEALTHCHECK NONE

CMD ["python", "/app/backend/scripts/backup_coordinated.py", "--help"]

FROM runtime AS api
