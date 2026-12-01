# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# The PKCS#11 test bench: SoftHSM2 and OpenSC's pkcs11-tool on the gateway's
# Rust toolchain (rust-toolchain.toml; the image every Rust Dockerfile builds
# on), with Python for the Control Plane's half of the cross-language test.
# A test tool only; never shipped.
FROM rust:1.100.0-slim-bookworm@sha256:bb875b0f8ce726053e259034848c471840e96bfe591fd52556178ae9a05e6126
RUN apt-get update \
 && apt-get install -y --no-install-recommends softhsm2 opensc python3 python3-venv python3-pip \
 && rm -rf /var/lib/apt/lists/*
