# The base image is pinned by digest, so a rebuild of the same commit starts
# from the same bytes. The tag stays readable; Dependabot moves the digest.
FROM python:3.11-slim@sha256:61e01f72680f86a5279ad510818ab7b2ee9f049822589d4e34e33e044360356c AS base

WORKDIR /app

# Install system dependencies
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    postgresql-client \
    curl \
    gosu \
    && rm -rf /var/lib/apt/lists/*

# Install the Python dependencies from the lock file (backend/requirements.txt,
# generated from backend/requirements.in). --require-hashes refuses any package
# that is not pinned in it or whose download does not match a recorded hash,
# --no-deps stops pip from resolving anything beyond the lock, and
# --only-binary means no sdist, and so no build backend, is ever downloaded or
# run. pip and setuptools are upgraded from the same lock file.
COPY backend/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check \
        --require-hashes --no-deps --only-binary=:all: \
        -r requirements.txt && \
    pip check

# Copy backend application code
COPY backend/app/ /app/app/

# Copy Alembic migrations (applied on startup; CLI usable inside the container)
COPY backend/alembic.ini /app/alembic.ini
COPY backend/alembic/ /app/alembic/

# Copy frontend files
COPY frontend/ /app/frontend/

# Copy VERSION file
COPY VERSION /app/VERSION

# Create non-root user
RUN useradd -m -u 1000 appuser && \
    chown -R appuser:appuser /app

# Copy entrypoint script
COPY entrypoint.sh /app/entrypoint.sh
RUN chmod +x /app/entrypoint.sh

EXPOSE 8080

# Before docker rollout stops an old container, the hook turns its health check
# red, so a proxy that follows Docker health stops sending requests to it first.
HEALTHCHECK --interval=5s --timeout=10s --start-period=40s --start-interval=2s --retries=3 \
    CMD test ! -e /tmp/drain && curl -fsS -o /dev/null http://localhost:8080/api/health || exit 1
LABEL docker-rollout.pre-stop-hook="touch /tmp/drain && sleep 40"

ENTRYPOINT ["./entrypoint.sh"]

# Public demo image (tag `demo`): the same application plus the demo package,
# which cuts every outbound connection and serves fictional data. Only this
# stage copies backend/demo, so the regular image never contains it.
FROM base AS demo
COPY --chown=appuser:appuser backend/demo/ /app/demo/
# Help panels normally fetch these from GitHub; the demo serves them locally
COPY --chown=appuser:appuser documentation/HelpDocs/ /app/demo/HelpDocs/
# The asyncio loop matters: uvloop connects in C and would bypass the
# Python-level network guard in demo/network_guard.py. The mailcow API keys
# and the Rspamd password are generated at start (demo/main.py).
ENV DEMO_MODE=true \
    APP_MODULE=demo.main:app \
    UVICORN_LOOP=asyncio \
    MAILCOW_URL=https://mail.example.com \
    SETTINGS_EDIT_VIA_UI_ENABLED=true
# Settings set in ENV cannot be changed from the UI. Visitors can change
# everything else; these would lock every other visitor out, load other
# visitors' browsers with an outside image, or let one visitor slow down or
# empty the demo for everyone until the nightly reset. RAW_LOGS_SERVICES is
# free text the Logs page builds its service buttons from.
ENV BASIC_AUTH_ENABLED=false \
    RAW_LOGS_SERVICES=acme,api,autodiscover,dovecot,netfilter,postfix,ratelimited,rspamd-history,sogo,watchdog \
    OAUTH2_ENABLED=false \
    APP_LOGO_URL= \
    LOG_LEVEL=WARNING \
    RETENTION_DAYS=7 \
    RAW_LOGS_RETENTION_DAYS=2 \
    DMARC_RETENTION_DAYS=60 \
    FETCH_INTERVAL=60 \
    FETCH_COUNT_POSTFIX=2000 \
    FETCH_COUNT_RSPAMD=500 \
    FETCH_COUNT_NETFILTER=500 \
    FETCH_MAX_PAGES=50 \
    RAW_LOGS_FETCH_INTERVAL=30 \
    RAW_LOGS_FETCH_COUNT=1000 \
    MAX_CORRELATION_AGE_MINUTES=10 \
    CORRELATION_CHECK_INTERVAL=120 \
    SCHEDULER_WORKERS=4 \
    MAX_SEARCH_RESULTS=1000 \
    CSV_EXPORT_LIMIT=10000

# The regular image. Kept last so a plain `docker build` produces it.
FROM base AS app
