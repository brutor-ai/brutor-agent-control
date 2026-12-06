#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# Brutor Agent Control Community Edition - cleanup.
#
# Removes this installation from this machine: its containers, its volumes
# (ALL ITS DATA: the database, the keys, the uploaded media), its networks and
# the images its Compose files name, each by its exact name:tag. It lists
# everything first, then asks. It removes nothing else: no prune, no image of
# another project (scripts/cleanup.sh, the same file in the Enterprise
# package).
#
#   ./docker-cleanup.sh            lists, then asks "Are you sure?"
#   ./docker-cleanup.sh --force    does not ask (scripts, CI)
#
# Without a terminal and without --force it removes nothing: a confirmation
# that nobody gave is not a yes.
set -euo pipefail
cd "$(dirname "$0")"

CLEANUP_SCRIPT=./docker-cleanup.sh
# shellcheck source=scripts/cleanup.sh
. scripts/cleanup.sh
cleanup_main "$@"
