# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# Brutor Agent Control Community Edition - start (Windows PowerShell).
#
# Fills in any generated value that is still empty in .env (so a clone of the
# source repository works too), checks this machine (one list of what is
# missing or must be upgraded: Docker, Compose, CPUs, memory, disk, ports and
# the skill sandbox, scripts\preflight.ps1), downloads the IP ranges the
# cloud providers publish (after naming them), starts the stack and waits
# until it is healthy. It asks no questions. `docker compose up -d` is the
# manual way to start a downloaded package, without the checks.
#
#   .\docker-start.ps1                    the seven services, after downloading
#                                         the cloud IP ranges into cloud-ip-ranges\
#   .\docker-start.ps1 -NoCloudRanges     the same without the download
#   .\docker-start.ps1 -AzureFile <path>  and the Azure Service Tags file you
#                                         downloaded from Microsoft
#   .\docker-start.ps1 -RefreshCloudRanges
#                                         only the download (the running gateway
#                                         reads the new files within ten minutes)
#   .\docker-start.ps1 -WithSpire         and workload identity with SPIRE
#                                         (the spire profile): see README.md
#   .\docker-start.ps1 -WithSpire -WithMtls
#                                         and the gateway's mTLS listener on
#                                         8443 (docker-compose.mtls.yml)
#   .\docker-start.ps1 -WithSpire -PrintBundle
#                                         prints SPIRE's current trust bundle
#                                         (PEM, for curl) and starts nothing
#   .\docker-start.ps1 -UpgradeFrom <folder>
#                                         upgrades the installation started from
#                                         that package's folder to this release,
#                                         with its data: checks, a backup in that
#                                         folder, its .env's secrets carried here
#   .\docker-start.ps1 -RestoreFrom <backup>
#                                         the way back from such an upgrade: the
#                                         data and .env as they were; starts nothing
# Before it starts anything it checks that the data on this machine is this
# installation's (scripts\installation.ps1): data another installation left
# stops it, with the choices.
# README.md says more about each. .\docker-cleanup.ps1 removes the installation.
$ErrorActionPreference = 'Stop'
# Where a relative -AzureFile is read from: the folder the script was started in.
$InvokedFrom = (Get-Location).ProviderPath
Set-Location -Path $PSScriptRoot

$EnvFile = Join-Path $PSScriptRoot '.env'

function Fail($message) { Write-Host "ERROR: $message" -ForegroundColor Red; exit 1 }

# The cloud IP ranges: the same file in the Enterprise package.
$CloudRangesScript = '.\docker-start.ps1'
$CloudRangesBinary = '/app/brutor-gateway-core'
$CloudRanges = $true
$CloudRangesRefreshOnly = $false
$CloudRangesAzureFile = ''
$CloudRangesInvokedFrom = $InvokedFrom
. (Join-Path $PSScriptRoot 'scripts\cloud-ip-ranges.ps1')
# Workload identity with SPIRE and the mTLS listener: the same file in the
# Enterprise package.
$SpireScript = '.\docker-start.ps1'
$SpireComposeFlags = @()
. (Join-Path $PSScriptRoot 'scripts\spire.ps1')
# The preflight and the wait for the stack: the same file in the Enterprise
# package. The free disk the package needs: its images (3.8 GB, measured for
# 0.11.33), and with the database, logs and the media store's default limit of
# 10 GB (BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES), 20 GB.
$PreflightScript = '.\docker-start.ps1'
$PreflightDiskGbMin = 5
$PreflightDiskGbWant = 20
$PreflightCompose = @()
. (Join-Path $PSScriptRoot 'scripts\preflight.ps1')
# Which installation the data on this machine is, the upgrade and the way
# back: the same file in the Enterprise package.
$InstallationScript = '.\docker-start.ps1'
$InstallationThisEdition = 'community'
. (Join-Path $PSScriptRoot 'scripts\installation.ps1')
$UpgradeFrom = ''
$RestoreFrom = ''

$WithSpire = $false
$WithMtls = $false
$PrintBundle = $false
for ($i = 0; $i -lt $args.Count; $i++) {
    $argument = $args[$i]
    if ($argument -eq '-WithSpire') { $WithSpire = $true }
    elseif ($argument -eq '-WithMtls') { $WithMtls = $true }
    elseif ($argument -eq '-PrintBundle') { $PrintBundle = $true }
    elseif ($argument -eq '-NoCloudRanges') { $CloudRanges = $false }
    elseif ($argument -eq '-RefreshCloudRanges') { $CloudRangesRefreshOnly = $true }
    elseif ($argument -eq '-AzureFile') {
        if ($i + 1 -ge $args.Count -or -not "$($args[$i + 1])") { Fail '-AzureFile needs the path of the Azure Service Tags file you downloaded' }
        $i++
        $CloudRangesAzureFile = "$($args[$i])"
    }
    elseif ($argument -eq '-UpgradeFrom') {
        if ($i + 1 -ge $args.Count -or -not "$($args[$i + 1])") { Fail '-UpgradeFrom needs the folder of the package the installation was started from' }
        $i++
        $UpgradeFrom = "$($args[$i])"
    }
    elseif ($argument -eq '-RestoreFrom') {
        if ($i + 1 -ge $args.Count -or -not "$($args[$i + 1])") { Fail '-RestoreFrom needs a backup folder (<old folder>\upgrade-backups\<time>)' }
        $i++
        $RestoreFrom = "$($args[$i])"
    }
    elseif ($argument -eq '-Help') {
        # The comment at the top of this file, from its title to its last line.
        $lines = @(Get-Content -Path $PSCommandPath)
        for ($j = 3; $j -lt $lines.Count -and $lines[$j] -match '^#'; $j++) { Write-Host ($lines[$j] -replace '^# ?', '') }
        exit 0
    }
    else { Fail "unknown option '$argument': the options are -NoCloudRanges, -AzureFile <path>, -RefreshCloudRanges, -WithSpire, -WithMtls, -PrintBundle, -UpgradeFrom <folder> and -RestoreFrom <backup> (.\docker-start.ps1 -Help)" }
}
if ($UpgradeFrom -and $RestoreFrom) { Fail '-UpgradeFrom and -RestoreFrom exclude each other' }
if ($CloudRangesRefreshOnly -and ($UpgradeFrom -or $RestoreFrom)) { Fail '-RefreshCloudRanges cannot be combined with -UpgradeFrom or -RestoreFrom: the refresh starts nothing' }
if ($RestoreFrom -and $WithSpire) { Fail '-RestoreFrom and -WithSpire cannot be combined: the way back starts nothing' }
Test-CloudRangesOptions
# The mTLS override needs SPIRE (scripts\spire.ps1); with it, Compose reads
# it after COMPOSE_FILE's files.
Test-SpireOptions
Use-SpireOverride

if (-not (Test-Path $EnvFile)) { Fail '.env is missing. Run this from the package folder.' }
# Docker itself first: nothing below works without it. The rest of the
# preflight (versions, resources, ports, the skill sandbox) runs once .env is
# filled in, before anything is started.
if (-not (Test-PreflightDocker)) {
    [void](Write-PreflightReport)
    exit 1
}

# -PrintBundle prints the running SPIRE Server's bundle and starts nothing.
Invoke-SpirePrintBundle

# -RestoreFrom puts back the installation an upgrade started from and starts
# nothing.
if ($RestoreFrom) {
    Restore-Installation $RestoreFrom
    exit 0
}

function RandHex([int]$bytes) {
    $buffer = New-Object byte[] $bytes
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($buffer) } finally { $rng.Dispose() }
    return -join ($buffer | ForEach-Object { $_.ToString('x2') })
}

# Fill in KEY=<value> when the line is `KEY=` with nothing after it. A value
# that is already there is never touched.
$script:lines = [System.Collections.Generic.List[string]](Get-Content -Path $EnvFile)
$script:changed = $false
function Mint([string]$key, [string]$value) {
    $script:InstallationGenerated.Add($key)
    for ($i = 0; $i -lt $script:lines.Count; $i++) {
        if ($script:lines[$i] -match "^$key=\s*$") {
            $script:lines[$i] = "$key=$value"
            $script:changed = $true
            Write-Host "  generated $key"
            return
        }
    }
}

Write-Host 'Checking .env'
Mint 'DB_PASSWORD'                    (RandHex 24)
Mint 'ENCRYPTION_KEY'                 (RandHex 32)
Mint 'BRUTOR_GATEWAY_SERVICE_API_KEY' ('sk_brutor_api_' + (RandHex 24))
Mint 'BRUTOR_SKILL_RUNNER_JWT_SECRET' (RandHex 32)
Mint 'BRUTOR_EVIDENCE_SIGNING_KEY'    (RandHex 32)
Mint 'BRUTOR_AUDIT_SIGNING_KEY'       (RandHex 32)
Mint 'BRUTOR_WITNESS_SIGNING_KEY'     (RandHex 32)
Mint 'BRUTOR_DEPLOYMENT_ID'           ('brutor-' + (RandHex 8))
Mint 'BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD'  (RandHex 12)
Mint 'REDIS_CORE_PASSWORD'            (RandHex 24)
Mint 'REDIS_CONTROL_PLANE_PASSWORD'   (RandHex 24)
if ($script:changed) {
    # UTF-8 without a byte-order mark and LF line ends: Docker Compose reads
    # a BOM as part of the first variable's name.
    [System.IO.File]::WriteAllText($EnvFile, (($script:lines -join "`n") + "`n"), (New-Object System.Text.UTF8Encoding $false))
}
Invoke-InstallationFill

# -UpgradeFrom: the installation in that folder, checked and backed up there,
# and its .env's generated values and data settings carried into this one
# (scripts\installation.ps1).
if ($UpgradeFrom) {
    Invoke-InstallationUpgradePrepare $UpgradeFrom
    Invoke-InstallationUpgradeCarry
}
$script:lines = [System.Collections.Generic.List[string]](Get-Content -Path $EnvFile)

function ValueOf([string]$key, [string]$default) {
    foreach ($line in $script:lines) {
        if ($line -match "^$key=(.+)$") { return $Matches[1].Trim() }
    }
    return $default
}

# A value that is there is never replaced, so one that a component would
# refuse has to stop the start here, with its name: the compose file only
# notices an empty line. The value itself is not printed. Same rules as
# the bash script.
$script:badValues = 0
function Require([string]$key, [string]$pattern, [string]$rule) {
    $value = ValueOf $key ''
    if ($value -cnotmatch ('^(?:' + $pattern + ')$')) {
        Write-Host ('X ' + $key + ' in .env is not usable: it must be ' + $rule + '.') -ForegroundColor Red
        $script:badValues++
    }
}
# The core and the control plane refuse these, in any case.
function NoPlaceholder([string]$key) {
    $value = ValueOf $key ''
    if ($value -match 'your-|change-this|changeme|example') {
        Write-Host ('X ' + $key + ' in .env is not usable: it contains your-, change-this, changeme or example,') -ForegroundColor Red
        Write-Host '  which the services take for the value of an example file.' -ForegroundColor Red
        $script:badValues++
    }
}
Require 'DB_PASSWORD'                    '[A-Za-z0-9._~-]{8,}' 'at least 8 letters, digits, ., _, ~ or - (it is written into a database URL)'
Require 'ENCRYPTION_KEY'                 '.{32,}' 'at least 32 characters'
Require 'BRUTOR_GATEWAY_SERVICE_API_KEY' 'sk_brutor_api_[A-Za-z0-9_-]{32,}' 'sk_brutor_api_ followed by at least 32 letters, digits, - or _'
Require 'BRUTOR_SKILL_RUNNER_JWT_SECRET' '.{32,}' 'at least 32 characters'
Require 'BRUTOR_EVIDENCE_SIGNING_KEY'    '[0-9a-fA-F]{64}' 'exactly 64 hex characters'
Require 'BRUTOR_AUDIT_SIGNING_KEY'       '[0-9a-fA-F]{64}' 'exactly 64 hex characters'
Require 'BRUTOR_WITNESS_SIGNING_KEY'     '[0-9a-fA-F]{64}' 'exactly 64 hex characters'
Require 'BRUTOR_DEPLOYMENT_ID'           '.+' 'not empty'
Require 'BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD'  '.{8,}' 'at least 8 characters'
Require 'REDIS_CORE_PASSWORD'            '[0-9a-fA-F]{32,}' 'at least 32 hex characters (it is written into a URL)'
Require 'REDIS_CONTROL_PLANE_PASSWORD'   '[0-9a-fA-F]{32,}' 'at least 32 hex characters (it is written into a URL)'
NoPlaceholder 'ENCRYPTION_KEY'
if ($script:badValues -gt 0) {
    Write-Host ''
    Write-Host 'Nothing was started. For each line named above:'
    Write-Host '  - before the first start, empty it (NAME= with nothing after the equals'
    Write-Host '    sign) and run this script again to have a value generated, or set a'
    Write-Host '    value that fits the rule;'
    Write-Host '  - on an installation that has already run, put back the value it was'
    Write-Host '    started with: a new secret does not open data stored under the old one.'
    exit 1
}
# The data on this machine must be this installation's (an upgrade first
# gives the volumes from before the labels theirs); then the fingerprint line
# follows the secrets in .env. Not for -RefreshCloudRanges, which starts
# nothing.
if ($UpgradeFrom) { Invoke-InstallationUpgradeRelabel }
if (-not $CloudRangesRefreshOnly) {
    Test-Installation
    Write-InstallationRecord
    $script:lines = [System.Collections.Generic.List[string]](Get-Content -Path $EnvFile)
    Write-InstallationWayBack
}

# What Compose substitutes for ${NAME:-default} in docker-compose.yml: the
# shell's variable when it is set, else the line in .env, else the compose
# file's default.
function SettingOf([string]$key, [string]$default) {
    $fromShell = [Environment]::GetEnvironmentVariable($key)
    if ($fromShell) { return $fromShell }
    $value = (ValueOf $key '').Trim('"').Trim("'")
    if ($value) { return $value }
    return $default
}
$adminConsolePort = SettingOf 'BRUTOR_ADMIN_CONSOLE_PORT' '3002'
$controlPlanePort = SettingOf 'BRUTOR_CONTROL_PLANE_PORT' '5050'
$gatewayPort      = SettingOf 'BRUTOR_GATEWAY_PORT' '8100'
$mtlsPort         = SettingOf 'BRUTOR_GATEWAY_MTLS_PORT' '8443'
$adminUser   = SettingOf 'BRUTOR_DEFAULT_TENANT_ADMIN_USERNAME' 'admin'
$dbUser = SettingOf 'DB_USER' 'brutor'
$dbName = SettingOf 'DB_NAME' 'brutor'
# The three user-facing ports listen on BIND_ADDRESS (loopback by default);
# 0.0.0.0 or :: is every address of this machine, localhost among them.
$publicHost = SettingOf 'BIND_ADDRESS' '127.0.0.1'
if (@('127.0.0.1', '0.0.0.0', '::', '[::]', 'localhost') -contains $publicHost) { $publicHost = 'localhost' }
elseif ($publicHost.Contains(':')) { $publicHost = "[$publicHost]" }

# --- Preflight (scripts\preflight.ps1) ---
# One list of what is missing or must be upgraded; a blocker stops here, before
# anything is started (not for -RefreshCloudRanges, which starts nothing).
# With the mTLS override Compose refuses a call without the spire profile.
if (-not $CloudRangesRefreshOnly) {
    $PreflightCompose = @()
    if ($WithMtls) { $PreflightCompose = @('--profile', 'spire') }
    Test-PreflightResources
    Test-PreflightPorts
    Test-PreflightSandbox
    if (-not (Write-PreflightReport)) { exit 1 }
}

# --- Cloud IP ranges (scripts\cloud-ip-ranges.ps1) ---
# Downloaded before the stack starts, after naming the sources; with
# -RefreshCloudRanges this is the whole run.
Invoke-CloudRangesStep

Write-Host 'Starting (the first start pulls the images and sets up the database; allow a few minutes)'
# --- Workload identity with SPIRE (-WithSpire, scripts\spire.ps1) ---
# With the mTLS override SPIRE starts first and the stack with the profile,
# every service but the sample agent; the rest of SPIRE, the registration and
# the sample agent's run once the stack is healthy.
Invoke-SpireBeforeStack
$spireStack = Get-SpireStack
$spireStackProfile = @($spireStack.Profile)
$spireStackServices = @($spireStack.Services)
# No --wait: it waits for the skill runner too, which stays unhealthy where its
# sandbox cannot work (and the rest of the stack serves all the same).
docker compose @spireStackProfile up -d @spireStackServices
if ($LASTEXITCODE -ne 0) { Fail 'The stack did not start. See: docker compose ps, docker compose logs' }
$PreflightCompose = $spireStackProfile
$stackServices = $spireStackServices
if ($stackServices.Count -eq 0) { $stackServices = @(docker compose @spireStackProfile config --services) }
if (-not (Wait-Stack 300 $stackServices)) { exit 1 }
Invoke-SpireAfterStack

# --- The summary (scripts\preflight.ps1, the same in the Enterprise package) ---
$controlPlaneUrl = "http://${publicHost}:$controlPlanePort"
$access = [ordered]@{
    'Admin Console' = "http://${publicHost}:$adminConsolePort"
    'Core Gateway'  = "http://${publicHost}:$gatewayPort"
    'Control Plane' = $controlPlaneUrl
    'API docs'      = "$controlPlaneUrl/docs"
}
if ($WithMtls) { $access['mTLS listener'] = "https://localhost:$mtlsPort  (agents present their X.509-SVID)" }
$signIn = @(
    ''
    '  Admin Console, tenant administrator:'
    "    User name: $adminUser"
    '    Password:  BRUTOR_DEFAULT_TENANT_ADMIN_PASSWORD in .env'
    '    The first sign-in sets up a second factor: a passkey, or an authenticator app'
)
# -UpgradeFrom: the old folder retired, and what was done.
if ($UpgradeFrom) { Complete-InstallationUpgrade }
Write-StackSummary -Title 'Brutor Agent Control Community Edition' -Access $access -SignIn $signIn -Sections $null -DbUser $dbUser -DbName $dbName
