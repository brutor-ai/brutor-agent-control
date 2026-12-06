# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# The Brutor CLI image (ghcr.io/brutor-ai/brutor), for one `brutor` command
# per container (`docker run ... ghcr.io/brutor-ai/brutor:<version> <command>`,
# a CI step that runs a container, a host with no install): the static musl
# binary of the release, verified against its Sigstore bundle before this
# build, on distroless's static base (CA certificates, tzdata, a non-root user,
# no shell, no package manager). With no shell it is not a job image for a CI
# system that runs a job's script with one (GitLab CI): such a job installs the
# CLI in an image of its own.
#
# cli-publish.yml builds it from the release's verified archives:
#   <context>/linux-amd64/brutor, <context>/linux-arm64/brutor, and the
#   archives' LICENSE, NOTICE and THIRD_PARTY_LICENSES (the licence texts of
#   every third-party crate the binary is built from) at <context>/
#   docker buildx build --platform linux/amd64,linux/arm64 -f cli/packaging/Dockerfile <context>
# and signs it, with its provenance and SBOM, through sign-images.yml.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

ARG TARGETARCH
ARG VERSION
ARG REVISION

LABEL org.opencontainers.image.title="Brutor CLI" \
      org.opencontainers.image.description="One command line for people and agents: Brutor Agent Control from a terminal or a CI job" \
      org.opencontainers.image.vendor="Brutor AI Ltd" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.url="https://docs.brutor.ai/cli/" \
      org.opencontainers.image.source="https://github.com/brutor-ai/brutor-agent-control" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}" \
      ai.brutor.third-party-licenses="/usr/share/licenses/brutor/THIRD_PARTY_LICENSES"

COPY --chmod=0755 linux-${TARGETARCH}/brutor /usr/local/bin/brutor
COPY --chmod=0644 LICENSE NOTICE /usr/share/doc/brutor/
COPY --chmod=0644 THIRD_PARTY_LICENSES /usr/share/licenses/brutor/THIRD_PARTY_LICENSES

USER nonroot:nonroot
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/brutor"]
CMD ["--help"]
