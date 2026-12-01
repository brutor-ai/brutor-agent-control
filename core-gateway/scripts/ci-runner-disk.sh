#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# =============================================================================
# The disk of a hosted CI runner, for the jobs that build and run the whole
# suite.
#
#   scripts/ci-runner-disk.sh free     remove the runner image's SDKs no job
#                                      here uses, then report
#   scripts/ci-runner-disk.sh report   what is free, and what the build holds
#   scripts/ci-runner-disk.sh swap N   give the runner N GiB of swap (on the
#                                      disk), then report memory and swap
#
# The suite's test binaries, with the build's dependencies, take more than ten
# gigabytes, and a job that also runs Clippy or builds the benchmarks takes
# more. The hosted ubuntu-24.04 image leaves less than that free once its
# preinstalled SDKs are counted: a run ran out of disk mid-suite. `free`
# removes what no job of the Core Gateway uses (the Android SDK, .NET, the
# Haskell, Swift, Java, Julia, Go, Ruby and Node toolchains, PyPy, conda,
# CodeQL's bundle, PowerShell, the Azure, AWS and Google Cloud command lines,
# the browsers, vcpkg, Boost) before the build starts. Every path is one the
# image installs; one that is not there is skipped. Nothing the job uses
# (Rust, Docker, the Python that actions/setup-python installs, the service
# containers) is touched. Every job that takes swap runs `free` first: the
# swap file is on the same disk (the runner has no separate /mnt disk), and
# 16 GiB of it on the image's ~15 GB free left the runner no disk at all.
#
# `report` runs after the suite whether it passed or not, so a run that fills
# the disk says what filled it.
#
# `swap`: one rustc compiling the core's library test target peaks near 8 GB
# (5.3 GB a release earlier), and cargo compiles it beside the
# library itself and the integration tests. On the hosted runner's memory
# (7.6 GiB on this repository's runners), with its small swap file, that ran
# the runner out of memory: the runner stopped
# answering mid-compile and the job ended with "The runner has received a
# shutdown signal" (exit 143), naming nothing. The swap file is replaced by
# one of N GiB, so the peak pages instead of losing the runner.
# =============================================================================

set -euo pipefail

UNUSED=(
    /usr/local/lib/android
    /usr/share/dotnet
    /opt/ghc
    /usr/local/.ghcup
    /opt/hostedtoolcache/CodeQL
    /usr/share/swift
    /usr/local/share/powershell
    /usr/local/share/chromium
    /usr/local/share/boost
    /usr/lib/jvm
    /usr/lib/google-cloud-sdk
    /usr/lib/firefox
    /usr/share/miniconda
    /usr/local/julia*
    /usr/local/share/vcpkg
    /usr/local/lib/node_modules
    /usr/local/aws-cli
    /usr/local/aws-sam-cli
    /opt/az
    /opt/microsoft
    /opt/google
    /opt/hostedtoolcache/go
    /opt/hostedtoolcache/PyPy
    /opt/hostedtoolcache/Ruby
    /opt/hostedtoolcache/node
)

report() {
    df -h /
    if command -v free >/dev/null; then free -h; fi
    for dir in target enterprise/target "$HOME/.cargo" "$HOME/.rustup"; do
        [ -d "$dir" ] && du -sh "$dir"
    done
    return 0
}

case "${1:-}" in
    free)
        df -h /
        for dir in "${UNUSED[@]}"; do
            if [ -e "$dir" ]; then
                sudo rm -rf -- "$dir"
                echo "removed $dir"
            fi
        done
        report
        ;;
    report)
        report
        ;;
    swap)
        size="${2:-}"
        case "$size" in ''|*[!0-9]*) echo "usage: $0 swap <GiB>" >&2; exit 2 ;; esac
        file=/mnt/swapfile
        sudo swapoff -a
        sudo rm -f -- "$file"
        sudo fallocate -l "${size}G" "$file"
        sudo chmod 600 "$file"
        sudo mkswap "$file" >/dev/null
        sudo swapon "$file"
        free -h
        swapon --show
        ;;
    *)
        echo "usage: $0 free|report|swap <GiB>" >&2
        exit 2
        ;;
esac
