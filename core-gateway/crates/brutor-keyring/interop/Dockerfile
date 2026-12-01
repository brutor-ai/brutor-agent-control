# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0
#
# The PKCS#11 test bench: SoftHSM2 and OpenSC's pkcs11-tool on the gateway's
# Rust toolchain (rust-toolchain.toml; the image every Rust Dockerfile builds
# on), with Python for the Control Plane's half of the cross-language test.
# A test tool only; never shipped.
FROM rust:1.100.0-slim-bookworm@sha256:7c7d4eb4d05b7781187a327809466cfddf29753f6defdc3d19a0e291951b7a37
RUN apt-get update \
 && apt-get install -y --no-install-recommends softhsm2 opensc python3 python3-venv python3-pip \
 && rm -rf /var/lib/apt/lists/*
