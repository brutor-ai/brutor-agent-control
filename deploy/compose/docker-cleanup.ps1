# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# Brutor Agent Control Community Edition - cleanup (Windows PowerShell).
#
# Removes this installation from this machine: its containers, its volumes
# (ALL ITS DATA: the database, the keys, the uploaded media), its networks and
# the images its Compose files name, each by its exact name:tag. It lists
# everything first, then asks. It removes nothing else: no prune, no image of
# another project (scripts\cleanup.ps1, the same file in the Enterprise
# package).
#
#   .\docker-cleanup.ps1            lists, then asks "Are you sure?"
#   .\docker-cleanup.ps1 -Force     does not ask (scripts, CI)
#
# Without a terminal and without -Force it removes nothing: a confirmation
# that nobody gave is not a yes.

[CmdletBinding()]
param(
    [switch]$Force
)

$ErrorActionPreference = 'Continue'
Set-Location -Path $PSScriptRoot

$CleanupScript = '.\docker-cleanup.ps1'
$CleanupForce = [bool]$Force
. (Join-Path $PSScriptRoot 'scripts\cleanup.ps1')
Invoke-Cleanup
