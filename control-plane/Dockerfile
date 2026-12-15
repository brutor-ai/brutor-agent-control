# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# =============================================================================
# Brutor Agent Control, control plane — COMMUNITY Edition image
#
#     docker build -t control-community .
#
# The build context (`.dockerignore`) has no `enterprise/` directory: this
# image cannot contain Enterprise code. It installs the Community package's
# dependencies only (`pyproject.toml`), ships the sources as they are
# with their bytecode beside them (no bytecode-only step), installs no
# cloud CLI, and runs
# the Community application factory. It needs no licence key.
#
# The Enterprise Edition's image is `enterprise/Dockerfile`.
# =============================================================================

# =============================================================================
# Stage 1: Builder - Install dependencies
# =============================================================================
FROM python:3.14-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e AS builder

WORKDIR /build

# Build dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    g++ \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# The package definition (and the README it names) and the lock. No source
# yet, so this layer changes only with the dependencies.
COPY pyproject.toml README.md constraints.txt constraints.hashes.txt ./

# Every package comes from the lock, each file checked against its sha256
# (`constraints.hashes.txt`, written from `constraints.txt` by
# `scripts/hash_pins.py`): the environment the image ships is exactly that
# list, and nothing is fetched that the lock does not hash. pip, setuptools and
# wheel first, so that the sdist of psycopg2 and the package itself build with
# them, in this environment, with no isolated build environment that would
# fetch its own unhashed tools. The package itself is the source in this
# directory, installed with no dependencies.
RUN grep -E '^(pip|setuptools|wheel)==' constraints.hashes.txt > /tmp/build-tools.hashes.txt && \
    pip install --no-cache-dir --no-deps --require-hashes -r /tmp/build-tools.hashes.txt && \
    pip install --no-cache-dir --no-deps --require-hashes --no-build-isolation --no-binary psycopg2 -r constraints.hashes.txt && \
    pip install --no-cache-dir --no-deps --no-build-isolation -e . && \
    rm /tmp/build-tools.hashes.txt

# The PostgreSQL driver is compiled here against Debian's libpq (libpq-dev,
# gcc), never taken from a wheel (`--no-binary psycopg2`): the
# psycopg2-binary wheel bundles libpq, OpenSSL and Kerberos without their
# licence texts. At run time it links the image's libpq5 and what that
# depends on, Debian packages whose copyright files ship in
# /usr/share/doc. The build fails if it links anything bundled.
RUN ldd /usr/local/lib/python3.14/site-packages/psycopg2/_psycopg*.so | grep -Eq 'libpq.so.5 => /(usr/)?lib/' && \
    ! ls -d /usr/local/lib/python3.14/site-packages/psycopg2*.libs 2>/dev/null

# The third-party licences: every package of that environment, which ships
# unmodified, with its licence and full licence texts. pip-licenses
# (pinned, with hashes) runs from a virtual environment of its own, which the
# final stage does not copy. The build fails on an unknown or disallowed
# licence, or on an environment that is not exactly the lock.
COPY scripts/third_party_licenses.py scripts/third_party_licenses.toml scripts/third_party_licenses_tool.txt scripts/
COPY scripts/licence-texts/ scripts/licence-texts/
RUN python -m venv /opt/pip-licenses && \
    /opt/pip-licenses/bin/pip install --no-cache-dir --no-deps --require-hashes -r scripts/third_party_licenses_tool.txt && \
    python scripts/third_party_licenses.py generate community --site-packages /usr/local/lib/python3.14/site-packages --pip-licenses /opt/pip-licenses/bin/pip-licenses --out /build/THIRD_PARTY_LICENSES

# =============================================================================
# Stage 2: Runtime
# =============================================================================
FROM python:3.14-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e

# Platform version baked into the image. Read by /health and stamped into
# schema_version.app_version on boot (app/database/__init__.py). CI passes
# the release tag as `--build-arg BRUTOR_VERSION=<semver>`; a local build
# reports "dev". The compose environment may override it at run time.
ARG BRUTOR_VERSION=dev
ENV BRUTOR_VERSION=${BRUTOR_VERSION}

# The image is `ghcr.io/brutor-ai/brutor-agent-control-control-plane`, the
# target `control-plane` of `package/docker-bake.hcl`; these labels are those
# of its edition, and `tests/test_image_names.py` holds this file to them.
# The version and revision labels (`org.opencontainers.image.version`,
# `.revision`) are given by the build that knows them.
LABEL org.opencontainers.image.title="Brutor Agent Control Control Plane (Community Edition)"
LABEL org.opencontainers.image.description="Brutor Agent Control Control Plane, Community Edition: the admin API behind the Admin Console, owner of the database schema"
LABEL org.opencontainers.image.licenses="Apache-2.0"
LABEL org.opencontainers.image.source="https://github.com/brutor-ai/brutor-agent-control"
LABEL org.opencontainers.image.vendor="Brutor AI Ltd"
LABEL ai.brutor.edition="community"
LABEL ai.brutor.third-party-licenses="/usr/share/licenses/brutor/THIRD_PARTY_LICENSES"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DEBIAN_FRONTEND=noninteractive

# Runtime dependencies
#   - libpq5    — Postgres client libs
#   - curl      — the health check
RUN apt-get update && apt-get install -y \
    libpq5 \
    curl \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN groupadd -r brutor && \
    useradd -r -g brutor -u 1000 -m -s /bin/bash brutor

WORKDIR /app

# Python dependencies from the builder
COPY --from=builder /usr/local/lib/python3.14/site-packages /usr/local/lib/python3.14/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin

# The application: sources, as they are in the repository.
COPY --chown=brutor:brutor . .

# The third-party licences the build generated, where the label says and
# beside the application.
COPY --from=builder /build/THIRD_PARTY_LICENSES /usr/share/licenses/brutor/THIRD_PARTY_LICENSES
COPY --from=builder /build/THIRD_PARTY_LICENSES /app/THIRD_PARTY_LICENSES

# Install the package where it is: its dependencies came from the builder;
# this points the package and its console script
# (`brutor-agent-control-plane`) at /app. It builds with the setuptools the
# builder installed from the hashed lock, never an isolated build environment
# that would fetch its own.
RUN pip install --no-cache-dir --no-deps --no-build-isolation -e .

# The application's bytecode, beside its sources (which stay as they are):
# the container runs with PYTHONDONTWRITEBYTECODE, so without this every start
# compiled the whole application and its migrations again before it could
# answer, and the core, which waits for the Control Plane's health, waited
# too. The dependencies' bytecode came from the builder's pip install.
RUN python -m compileall -q -j 0 /app/app /app/alembic /app/main.py /app/gunicorn.conf.py

RUN mkdir -p /app/logs /app/data && \
    chown -R brutor:brutor /app

USER brutor

# Must match `gunicorn.conf.py` (BRUTOR_CONTROL_PLANE_LISTEN_ADDR default 0.0.0.0:5050).
EXPOSE 5050

HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
    CMD curl -f http://localhost:5050/health || exit 1

# The edition is the application factory named here: Community.
CMD ["gunicorn", "app.app:create_app()", "--config", "gunicorn.conf.py"]
