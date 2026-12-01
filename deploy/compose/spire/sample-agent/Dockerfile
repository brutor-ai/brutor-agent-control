# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# The sample agent of the spire profile, built by Compose from this directory
# (docker-compose.yml, service spire-sample-agent). Never published.
#
# Every package is installed by its sha256, with pip's --require-hashes:
#   - the dependencies from requirements.txt (requirements.in says how it is
#     written), wheels only;
#   - the SDK, brutor-agent-auth with its spiffe extra, by the one sha256
#     sdk.txt pins: from the wheel in wheels/ when there is one (wheels/build.py
#     builds it in a clone, with the SDK's reproducible release build), else
#     from PyPI. Either way it is the same file, or the build stops.
# Nothing else is installed, and `pip check` holds the result to every
# installed package's requirements.
FROM python:3.14.10-slim-trixie@sha256:f57c4c23b985d95deea5bc5249e2f9c8a512b4cc9d5d3fd31900cbd2f5f0a604

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /opt/sample-agent
COPY requirements.txt sdk.txt ./
COPY wheels/ ./wheels/
RUN set -eu; \
    pip install --require-hashes --no-deps --only-binary :all: --requirement requirements.txt; \
    if ls wheels/brutor_agent_auth-*.whl > /dev/null 2>&1; then \
      pip install --require-hashes --no-deps --no-index --find-links wheels --requirement sdk.txt; \
    else \
      pip install --require-hashes --no-deps --only-binary :all: --requirement sdk.txt; \
    fi; \
    pip check; \
    rm -rf wheels

COPY sample_agent.py ./

# The uid the registration entry names (unix:uid:10201): the SPIRE Agent
# issues the sample agent's identity to this uid and to no other.
RUN groupadd --system --gid 10201 sample-agent \
    && useradd --system --uid 10201 --gid 10201 --no-create-home --shell /usr/sbin/nologin sample-agent
USER 10201:10201

ENTRYPOINT ["python", "-I", "/opt/sample-agent/sample_agent.py"]
