# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# ==============================================================================
# Brutor Agent Control — Skill Runner (multi-stage Rust build + hardened runtime)
#
# Stage 1: cargo-chef plans the dep graph for caching
# Stage 2: cargo-chef cooks deps, then build the binary
# Stage 3: minimal Debian runtime with pinned language interpreters,
#          non-root user, no proxy secrets, no shell.
#
# The threat model is THREAT-MODEL.md in this repository — read it before
# changing any of the hardening flags below.
# ==============================================================================

# The builder: the Core Gateway's compiler (core-gateway/rust-toolchain.toml),
# pinned by version and digest; -bookworm, because the runtime stage is
# debian:bookworm-slim (a newer builder release links a newer glibc).
FROM rust:1.100.0-slim-bookworm@sha256:7c7d4eb4d05b7781187a327809466cfddf29753f6defdc3d19a0e291951b7a37 AS chef
RUN apt-get update && \
    apt-get install -y --no-install-recommends pkg-config libssl-dev ca-certificates && \
    rm -rf /var/lib/apt/lists/*
RUN cargo install --locked cargo-chef@0.1.78

# The third-party licences generator (scripts/third-party-licenses.sh), pinned.
RUN cargo install --locked --features cli cargo-about@0.9.3
WORKDIR /build

# ------------------------------------------------------------------------------
# Planner: analyse dependencies
# ------------------------------------------------------------------------------
FROM chef AS planner
COPY Cargo.toml Cargo.lock* ./
COPY src/ src/
RUN cargo chef prepare --recipe-path recipe.json

# ------------------------------------------------------------------------------
# Builder: build deps (cached) then application
# ------------------------------------------------------------------------------
FROM chef AS builder
COPY --from=planner /build/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json
COPY Cargo.toml Cargo.lock* ./
COPY src/ src/
RUN cargo build --release --bin brutor-skill-runner

# Third-party licences (shipped in each image): generated here from
# Cargo.lock, offline, from the crates this build used; the build fails when
# a crate's licence is outside about.toml's accepted list or cannot be read,
# and when the committed copy is not current.
COPY about.toml about.hbs THIRD_PARTY_LICENSES ./
COPY scripts/third-party-licenses.sh scripts/
RUN scripts/third-party-licenses.sh --check --out /build/THIRD_PARTY_LICENSES.generated

# ------------------------------------------------------------------------------
# Node for JAVASCRIPT and TYPESCRIPT skills: the platform's Node, exactly the
# release .nvmrc pins (26.13.1, the Active LTS line), from the official image
# at its digest, built for the runtime's Debian release (glibc). tsx is
# installed here with that Node's npm, so that npm never reaches the runtime.
#
# `tsx` for TypeScript skills is installed at build time so that no skill run
# reaches for the registry: `npm ci` from tsx/package-lock.json, which pins
# tsx and every package under it by version and integrity hash. No install
# script runs. Raise the version in tsx/package.json and regenerate the lock
# (`npm install --package-lock-only` in tsx/).
# ------------------------------------------------------------------------------
FROM node:26.13.1-bookworm-slim@sha256:5df79989ed685e09f0a98019db4cebfb22fb9df1a53c0161664a011f7ff6b0f1 AS node
COPY tsx/package.json tsx/package-lock.json /opt/tsx/
RUN npm ci --prefix /opt/tsx --omit=dev --ignore-scripts --no-audit --no-fund \
    && /opt/tsx/node_modules/.bin/tsx --version

# ------------------------------------------------------------------------------
# The skill scanners (src/scan.rs; POST /v1/runner/scan): each a virtual
# environment of its own under /opt/scanners/<id>, on the runtime's own Python
# (the same image, so the environment's interpreter link resolves there).
#
# Cisco AI Defense skill-scanner 2.3.2 (Apache-2.0,
# https://github.com/cisco-ai-defense/skill-scanner, tag sha
# f7824651ffeb9b89f7682ddd97d6fba8fe9c10b1): installed from
# scanners/cisco-skill-scanner/constraints.hashes.txt with --no-deps
# --require-hashes --only-binary=:all:, so the environment is exactly that
# list and nothing is fetched or built that the lock does not hash. Then:
# identity.json (the version checked, the digest of its code and rules,
# scanners/identity.py), the environment's licences (generated, checked
# against the committed copy, and refused for a licence no Brutor image
# ships, scanners/third_party_licenses.py), and pip removed. The runner runs
# only its local static analysers, in the script sandbox, with no network.
#
# What a scanner declares for its other parts (the model clients, a web server,
# an editor) is not installed: scanners/<id>/left-out.txt names each package
# and why, and scanners/check.py stops the build when the list is not right.
#
# NVIDIA SkillSpector 2.13.7 (Apache-2.0, https://github.com/NVIDIA/SkillSpector,
# tag v2.13.7, commit c323ad4c43e3c8f2de051572cc25b2711d11e648): the same, from
# scanners/skillspector/constraints.hashes.txt, plus its YARA engine,
# yara-python 4.5.4, of which PyPI has no wheel for Python 3.14: the stage
# `scanner-wheels` below builds that one wheel from its hash-pinned source
# distribution, and it is installed with --no-deps --no-index. The runner runs
# only its static analysers (--no-llm), with the OSV.dev lookup given no time
# (SKILLSPECTOR_OSV_TIMEOUT=0, src/scan_skillspector.rs), in the script
# sandbox, with no network.
# ------------------------------------------------------------------------------

# yara-python 4.5.4 from scanners/skillspector/sdist.hashes.txt, built with the
# build backend of scanners/skillspector/build.hashes.txt and no build
# isolation (so pip fetches nothing the locks do not hash), on the runtime's
# own Python image with Debian's C compiler added for this stage only. No
# OpenSSL headers: libyara is built without its hash and Authenticode modules,
# which SkillSpector's rules do not import, so the wheel needs no libcrypto.
# Only the wheel leaves this stage.
FROM python:3.14-slim-bookworm@sha256:3fe1a0b6c2d6b2ebb572906cdabeca75aeb558c0c17db5ffefbcf8094871c32b AS scanner-wheels
RUN apt-get update && \
    apt-get install -y --no-install-recommends gcc libc6-dev && \
    rm -rf /var/lib/apt/lists/*
COPY scanners/skillspector/build.hashes.txt scanners/skillspector/sdist.hashes.txt /build/
RUN set -eux; \
    python -m venv /opt/build; \
    /opt/build/bin/pip install --no-cache-dir --root-user-action=ignore --disable-pip-version-check \
        --no-deps --require-hashes --only-binary=:all: -r /build/build.hashes.txt; \
    /opt/build/bin/pip wheel --no-cache-dir --disable-pip-version-check \
        --no-deps --require-hashes --no-binary=:all: --no-build-isolation -r /build/sdist.hashes.txt -w /wheels; \
    ls /wheels/yara_python-4.5.4-cp314-cp314-linux_*.whl

FROM python:3.14-slim-bookworm@sha256:3fe1a0b6c2d6b2ebb572906cdabeca75aeb558c0c17db5ffefbcf8094871c32b AS scanners
COPY scanners/ /build/scanners/
COPY --from=scanner-wheels /wheels/ /build/wheels/
RUN set -eux; \
    python -m venv /opt/pip-licenses; \
    /opt/pip-licenses/bin/pip install --no-cache-dir --root-user-action=ignore --disable-pip-version-check --no-deps --require-hashes -r /build/scanners/third_party_licenses_tool.txt; \
    v=/opt/scanners/cisco-skill-scanner/venv; \
    python -m venv "$v"; \
    "$v/bin/pip" install --no-cache-dir --root-user-action=ignore --disable-pip-version-check --no-deps --require-hashes --only-binary=:all: -r /build/scanners/cisco-skill-scanner/constraints.hashes.txt; \
    "$v/bin/pip" uninstall --no-cache-dir --root-user-action=ignore --disable-pip-version-check --yes pip; \
    ! test -e "$v/bin/pip"; \
    "$v/bin/python3" -I /build/scanners/identity.py cisco-skill-scanner cisco-ai-skill-scanner 2.3.2 skill_scanner /opt/scanners/cisco-skill-scanner/identity.json; \
    python3 -I /build/scanners/third_party_licenses.py --scanner cisco-skill-scanner \
        --pip-licenses /opt/pip-licenses/bin/pip-licenses --python "$v/bin/python3" \
        --out /opt/scanners/cisco-skill-scanner/THIRD_PARTY_LICENSES \
        --check /build/scanners/cisco-skill-scanner/THIRD_PARTY_LICENSES; \
    "$v/bin/python3" -I -B -m skill_scanner.cli.cli --version | grep -qE ' 2\.3\.2$'; \
    v=/opt/scanners/skillspector/venv; \
    python -m venv "$v"; \
    "$v/bin/pip" install --no-cache-dir --root-user-action=ignore --disable-pip-version-check --no-deps --require-hashes --only-binary=:all: -r /build/scanners/skillspector/constraints.hashes.txt; \
    "$v/bin/pip" install --no-cache-dir --root-user-action=ignore --disable-pip-version-check --no-deps --no-index --no-build-isolation /build/wheels/yara_python-4.5.4-cp314-cp314-linux_*.whl; \
    "$v/bin/pip" uninstall --no-cache-dir --root-user-action=ignore --disable-pip-version-check --yes pip; \
    ! test -e "$v/bin/pip"; \
    "$v/bin/python3" -I /build/scanners/identity.py skillspector skillspector 2.13.7 skillspector /opt/scanners/skillspector/identity.json; \
    python3 -I /build/scanners/third_party_licenses.py --scanner skillspector \
        --pip-licenses /opt/pip-licenses/bin/pip-licenses --python "$v/bin/python3" \
        --out /opt/scanners/skillspector/THIRD_PARTY_LICENSES \
        --check /build/scanners/skillspector/THIRD_PARTY_LICENSES; \
    "$v/bin/python3" -I -B -m skillspector.cli --version | grep -qE ' v2\.13\.7$'; \
    "$v/bin/python3" -I -c 'import yara; assert yara.__version__ == "4.5.4", yara.__version__'
# Each scanner without the packages of its left-out.txt: complete but for them,
# and a scan of scanners/check/skill reports what it should (scanners/check.py).
# With no network, as the runner scans.
RUN --network=none set -eux; \
    for s in cisco-skill-scanner skillspector; do \
        "/opt/scanners/$s/venv/bin/python3" -I -B /build/scanners/check.py "$s"; \
    done

# ------------------------------------------------------------------------------
# Runtime: the platform's Python on Debian slim, plus the platform's Node.
#
# Why slim Debian and not distroless: we *must* ship a real shell
# + python3 + node + tsx + bash so the skill scripts can run.
# Distroless can't host all four.
#
# The interpreters are the platform's, on supported lines, never Debian's
# (bookworm's nodejs is 18, past its end of life):
#   python3        — PYTHON skills: the official Python image's interpreter,
#                    the Control Plane's line (3.14), on bookworm like the
#                    builder. pip is removed: nothing installs at run time
#                    and the runner has no network.
#   node           — JAVASCRIPT skills: the binary of the stage above.
#   tsx            — TYPESCRIPT skills, run directly (never `npx`, which can
#                    reach for the registry); no npm in this image.
# And from Debian, no others:
#   bash           — BASH skills
#   ca-certificates — TLS roots so skills' HTTPS calls work (if the
#                    egress policy permits them)
#   wget           — used by compose's HEALTHCHECK (must be small;
#                    busybox alternative is fine if we ever switch)
#   libatomic1, libstdc++6 — what the node binary links besides libc
#
# `--no-install-recommends` keeps the image small. `rm -rf
# /var/lib/apt/lists/*` is mandatory for both layer size and to avoid
# leaking apt indexes that an attacker could grep for vulnerability data.
# Each interpreter's licence ships under /usr/share/licenses/.
# ------------------------------------------------------------------------------
FROM python:3.14-slim-bookworm@sha256:3fe1a0b6c2d6b2ebb572906cdabeca75aeb558c0c17db5ffefbcf8094871c32b

# Metadata (https://github.com/opencontainers/image-spec/blob/main/annotations.md).
# The image is `ghcr.io/brutor-ai/brutor-agent-control-skill-runner`, one
# build that both editions run; the name, title, licence and source are one
# list, `scripts/image-names.txt`, and `tests/image_names_guard.rs` holds
# this file to it. The version label (`org.opencontainers.image.version`) is
# given by the build that knows it.
LABEL org.opencontainers.image.title="Brutor Agent Control Skill Runner (Community Edition)"
LABEL org.opencontainers.image.description="Brutor Agent Control Skill Runner, Community Edition: the sandbox that runs Agent Skill scripts for the Core Gateway"
LABEL org.opencontainers.image.licenses="Apache-2.0"
LABEL org.opencontainers.image.source="https://github.com/brutor-ai/brutor-agent-control"
LABEL org.opencontainers.image.vendor="Brutor AI Ltd"
LABEL ai.brutor.edition="community"
# Where the third-party licences file is (and /app/THIRD_PARTY_LICENSES).
LABEL ai.brutor.third-party-licenses="/usr/share/licenses/brutor/THIRD_PARTY_LICENSES"

# Nothing installs software at run time: pip is uninstalled, and `ensurepip`
# goes too (it would bootstrap pip again from the wheel it bundles, with no
# network and no hash check). Each removal is asserted, as npm, npx and pip3
# are below (deploy/tests/test_skill_runner_isolation.py holds this file to it).

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        ca-certificates \
        wget \
        bash \
        libatomic1 \
        libstdc++6 \
    && rm -rf /var/lib/apt/lists/* \
    && python3 -m pip uninstall --yes --root-user-action=ignore pip \
    && ! python3 -c 'import pip' 2>/dev/null \
    && rm -rf /usr/local/lib/python3.14/ensurepip \
    && ! python3 -c 'import ensurepip' 2>/dev/null \
    && rm -rf /root/.cache \
    && mkdir -p /usr/share/licenses/python /usr/share/licenses/node \
    && cp /usr/local/lib/python3.14/LICENSE.txt /usr/share/licenses/python/LICENSE

COPY --from=node /usr/local/bin/node /usr/local/bin/node
COPY --from=node /usr/local/LICENSE /usr/share/licenses/node/LICENSE
COPY --from=node /opt/tsx /opt/tsx
# The scanners, read-only to the runner and its sandboxes (root-owned), and
# their licences.
COPY --from=scanners /opt/scanners /opt/scanners
COPY --from=scanners /opt/scanners/cisco-skill-scanner/THIRD_PARTY_LICENSES /usr/share/licenses/cisco-skill-scanner/THIRD_PARTY_LICENSES
COPY --from=scanners /opt/scanners/skillspector/THIRD_PARTY_LICENSES /usr/share/licenses/skillspector/THIRD_PARTY_LICENSES
# Each interpreter runs here, at the release it should be, or the build stops.
RUN ln -s /opt/tsx/node_modules/.bin/tsx /usr/local/bin/tsx \
    && test "$(node --version)" = "v26.13.1" \
    && tsx --version \
    && python3 -c 'import sys; assert sys.version_info[:2] == (3, 14), sys.version' \
    && bash --version | head -1 \
    && /opt/scanners/cisco-skill-scanner/venv/bin/python3 -I -B -m skill_scanner.cli.cli --version | grep -qE ' 2\.3\.2$' \
    && /opt/scanners/skillspector/venv/bin/python3 -I -B -m skillspector.cli --version | grep -qE ' v2\.13\.7$' \
    && /opt/scanners/skillspector/venv/bin/python3 -I -c 'import yara' \
    && ! command -v npm && ! command -v npx && ! command -v pip3

WORKDIR /app

COPY --from=builder /build/target/release/brutor-skill-runner /app/brutor-skill-runner
COPY --from=builder /build/THIRD_PARTY_LICENSES.generated /usr/share/licenses/brutor/THIRD_PARTY_LICENSES
COPY --from=builder /build/THIRD_PARTY_LICENSES.generated /app/THIRD_PARTY_LICENSES

# Non-root user. UID 10001 is conventional for non-system service
# accounts and won't collide with any host UID the user might mount.
# `--shell /usr/sbin/nologin` ensures even an interactive-style
# `docker exec` attack can't drop to a shell as this user.
RUN useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin runner && \
    chown -R runner:runner /app

USER runner

# Log filter; operators can override RUST_LOG in compose for verbose
# debug. BRUTOR_LOG_JSON_ENABLED=true switches the lines to JSON.
ENV RUST_LOG=brutor_skill_runner=info,tower_http=info

# The port we listen on. MUST match BRUTOR_SKILL_RUNNER_LISTEN_ADDR + the
# compose service definition. Picked to NOT collide with the internal
# ports of the other services (8200, 8201).
EXPOSE 8210

# Compose drives readiness via a separate HEALTHCHECK; the Dockerfile
# version is a backup for non-compose runs.
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=5 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8210/health || exit 1

ENTRYPOINT ["/app/brutor-skill-runner"]
