@echo off
REM Copyright 2026 Brutor AI Ltd.
REM SPDX-License-Identifier: Apache-2.0

REM ============================================================================
REM Brutor Agent Control Community Edition - cleanup (Windows wrapper)
REM
REM Batch wrapper around docker-cleanup.ps1. See docker-start.bat for the
REM reason: PowerShell's default execution policy refuses unsigned .ps1
REM files, and this wrapper bypasses that for its own process only.
REM
REM   Usage:
REM     docker-cleanup.bat            lists what it removes, then asks
REM     docker-cleanup.bat -Force     does not ask
REM ============================================================================

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0docker-cleanup.ps1" %*
exit /b %ERRORLEVEL%
