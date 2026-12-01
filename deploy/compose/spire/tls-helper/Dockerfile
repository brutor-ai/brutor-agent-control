# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# spire-tls-helper of the mTLS override (docker-compose.mtls.yml), built by
# Compose from this directory. Never published.
#
# spiffe-helper (the SPIFFE project's, Apache-2.0), from its release image
# pinned by version and digest (spire/README.md records both), on the Python
# image the sample agent is built on: spiffe-helper's own image has no shell
# and no program a container health check could run, and the gateway must not
# start before its server certificate exists. healthcheck.py (standard
# library only) checks the files and asks spiffe-helper whether it is ready.
FROM ghcr.io/spiffe/spiffe-helper:0.12.3@sha256:58f28329f6be32ab5a80248931845157d858f0aebdf7e462217a43f019e3452f AS spiffe-helper

FROM python:3.14.10-slim-trixie@sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# A static binary: nothing else is taken from that image.
COPY --from=spiffe-helper /spiffe-helper /usr/local/bin/spiffe-helper
COPY healthcheck.py /opt/tls-helper/healthcheck.py

# The uid the registration entry of brutor-core names (unix:uid:10202): the
# SPIRE Agent issues the gateway's identity to this uid and to no other. The
# directory the volume brutor-mtls-server is mounted on belongs to it, with
# the group 10202, which only the gateway's container is also given: a new
# volume takes this owner and mode.
RUN groupadd --system --gid 10202 brutor-tls \
    && useradd --system --uid 10202 --gid 10202 --no-create-home --shell /usr/sbin/nologin brutor-tls \
    && install -d -o 10202 -g 10202 -m 0750 /run/brutor/mtls
USER 10202:10202

ENTRYPOINT ["/usr/local/bin/spiffe-helper", "-config", "/opt/spire/helper.conf"]
