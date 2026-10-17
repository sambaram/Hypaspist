# syntax=docker/dockerfile:1
# ---------------------------------------------------------------------------
# Hypaspist — non-custodial Solana trading bot (Python 3.12, non-root).
#
# The container NEVER bakes in secrets: .env is copied in at runtime via an env
# file / orchestrator secret, and .dockerignore excludes .env, *.db, .venv.
# ---------------------------------------------------------------------------
FROM python:3.12-slim AS base

# Fail fast on unhandled exceptions, unbuffered logs for `docker logs`.
#
# PYTHONFAULTHANDLER gives a native traceback if a C extension (solders / the
# Rust crypto wheel) segfaults, which is otherwise an unexplained container exit.
# PIP_DISABLE_PIP_VERSION_CHECK keeps the build log free of the "new pip" nag.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONFAULTHANDLER=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# System deps: build tools for wheels that lack manylinux binaries. Kept minimal
# and removed from the final image via the clean-up in the same layer.
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential \
 && rm -rf /var/lib/apt/lists/*

# Install Python deps first (better layer caching).
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt \
 && apt-get purge -y --auto-remove build-essential

# Application source. ``*.py`` covers bot.py, the domain modules, and the
# standalone test suites (test_core.py). conftest.py is included so the suites
# can also be driven by ``pytest`` inside the image when the dev extras are
# installed; it is inert otherwise. Docs are excluded by .dockerignore to keep
# the runtime image lean — operators read them from the repo, not the container.
COPY *.py ./
# The test suites ship so an operator can smoke-test the image without the repo:
#   docker run --rm --env-file .env hypaspist:local python test_core.py
COPY tests/ ./tests/

# Non-root user owns the app + data dirs.
RUN useradd --create-home --uid 10001 hypaspist \
 && mkdir -p /data /app/backups \
 && chown -R hypaspist:hypaspist /app /data /app/backups
USER hypaspist

# Default to a mounted volume for the DB + backups (see docker-compose.yml).
ENV DATABASE_PATH=/data/hypaspist.db \
    BACKUP_DIR=/data/backups \
    NETWORK=devnet \
    WEB_ENABLED=false

# No EXPOSE by default (web gateway is off and binds to loopback only).

# --- Health / liveness --------------------------------------------------- #
# The bot is a long-lived poller with no listening port, so there is no socket
# to probe. Instead we assert the *configuration* still parses: `python -c
# "import config; config.settings.get()"` re-runs load_settings(), which fails
# loudly on a missing/malformed production key. A container whose env was
# revoked at runtime (or a bad rolling redeploy) is reported unhealthy instead
# of silently spinning with a stale config. Interval/timeout/retries give ~90s
# before Docker marks it unhealthy, well past the post_shutdown drain window.
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import config; config.settings.get()"]

CMD ["python", "bot.py"]
