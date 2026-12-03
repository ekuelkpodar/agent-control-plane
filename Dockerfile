# Multi-stage build: builder installs hash-pinned deps, runtime stays slim.
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /build

# System deps for building wheels (psycopg, etc.)
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Dependencies come from the lock file: exact versions, verified hashes.
COPY requirements.lock ./
RUN pip install --prefix=/install --no-warn-script-location --require-hashes -r requirements.lock

COPY pyproject.toml README.md ./
COPY src/ ./src/
RUN pip install --prefix=/install --no-warn-script-location --no-deps .

# ---- runtime ----
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/usr/local/bin:$PATH"

# Security updates published since the base image was built are applied here;
# the image scan in CI fails the build when a fixable one is left.
RUN apt-get update && apt-get upgrade -y && apt-get install -y --no-install-recommends \
        libpq5 wget \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 acp

COPY --from=builder /install /usr/local
COPY src/ /app/src/
COPY apps/ /app/apps/
COPY alembic/ /app/alembic/
COPY alembic.ini /app/alembic.ini
COPY integrations/opa/policies/ /app/policies/
COPY infrastructure/postgres/ /app/infrastructure/postgres/

WORKDIR /app
ENV PYTHONPATH=/app/src:/app/apps

USER acp
EXPOSE 8000

# Serves on all interfaces inside the container; TLS and client-certificate
# verification come from ACP_TLS_* (see docs/deployment/production.md).
ENV ACP_HOST=0.0.0.0 ACP_PORT=8000
CMD ["python", "-m", "acp.api"]
