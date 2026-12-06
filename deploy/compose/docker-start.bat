@echo off
REM Copyright 2026 Brutor AI Ltd.
REM SPDX-License-Identifier: Apache-2.0

REM ============================================================================
REM Brutor Agent Control Community Edition - start (Windows wrapper)
REM
REM Batch wrapper around docker-start.ps1 so Windows users can start the
REM package by double-clicking or running `.\docker-start.bat` without first
REM changing PowerShell's execution policy. The script is unsigned, so a
REM direct `.\docker-start.ps1` call is refused on stock Windows 10/11.
REM
REM This wrapper runs PowerShell with -ExecutionPolicy Bypass (this process
REM only: the machine-wide policy is not changed) and passes every argument
REM on to the script.
REM
REM   Usage:
REM     docker-start.bat
REM     docker-start.bat -NoCloudRanges                (no download of the cloud IP ranges)
REM     docker-start.bat -RefreshCloudRanges           (only download them again)
REM     docker-start.bat -AzureFile C:\path\ServiceTags_Public_20261117.json
REM     docker-start.bat -WithSpire                    (workload identity with SPIRE)
REM     docker-start.bat -WithSpire -WithMtls          (and the gateway's mTLS listener on 8443)
REM     docker-start.bat -WithSpire -PrintBundle       (SPIRE's trust bundle, starts nothing)
REM ============================================================================

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0docker-start.ps1" %*
exit /b %ERRORLEVEL%
