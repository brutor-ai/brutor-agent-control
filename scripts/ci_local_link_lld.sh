#!/bin/sh
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# The linker scripts/ci-local.sh gives Cargo (CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER) in a
# job that GitHub runs on an x86-64 runner and this machine runs on arm64. On x86_64-unknown-
# linux-gnu rustc links with its own LLD (rust-lld, the default since Rust 1.90); on
# aarch64-unknown-linux-gnu it links with the system's GNU ld, which takes about 3 GB for each
# large debug test binary. Three such links next to the Enterprise suite's 7 GB test crate went
# past the job's 16 GB, and the kernel killed rustc. This links as the x86-64 runner does: the C
# compiler driver with the toolchain's own LLD (`gcc-ld/ld.lld`, as rustc's self-contained
# linking does).
set -eu

sysroot=$(rustc --print sysroot)
host=$(rustc -vV | sed -n 's/^host: //p')
dir="$sysroot/lib/rustlib/$host/bin/gcc-ld"
if [ ! -x "$dir/ld.lld" ]; then
  echo "ci-local: the toolchain at $sysroot has no rust-lld ($dir/ld.lld)" >&2
  exit 1
fi
exec cc -B "$dir" -fuse-ld=lld "$@"
