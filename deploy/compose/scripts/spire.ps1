# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# Workload identity with SPIRE (the spire profile) and the gateway's mTLS
# listener (docker-compose.mtls.yml), for the start script of a package
# (dot-sourced, not run): the same steps as scripts/spire.sh. The Community
# and the Enterprise package carry this same file, but for its licence lines:
# each download is one folder. It works from the package folder; its caller
# sets
#   $SpireScript        how a reader runs the start script, as its usage says
#   $SpireComposeFlags  the -f flags the start script gives Compose (@():
#                       COMPOSE_FILE, else docker-compose.yml)
#   $WithSpire, $WithMtls, $PrintBundle   the three switches
#
# Each step is one the spire profile cannot do on its own; every one is safe
# to run again. The join token is handed over in a file, for the agent's first
# start alone, and never printed.

$MtlsOverride = 'docker-compose.mtls.yml'
$SpireNode = 'spiffe://brutor.local/node/package'
$SpireWorkload = 'spiffe://brutor.local/sample-agent'
$SpireWorkloadUid = '10201'
# The gateway's own identity (the mTLS override): its server certificate.
$SpireCore = 'spiffe://brutor.local/brutor-core'
$SpireCoreUid = '10202'
# The SPIRE Agent's join token (docker-compose.yml, spire-join-token).
$SpireTokenFile = 'spire\runtime\join-token'

function SpireFail([string]$message) { Write-Host "ERROR: $message" -ForegroundColor Red; exit 1 }

# The files of COMPOSE_FILE, by Compose's own separator.
function Get-SpireComposeFileList {
    $separator = [IO.Path]::PathSeparator
    if ($env:COMPOSE_PATH_SEPARATOR) { $separator = $env:COMPOSE_PATH_SEPARATOR }
    $files = @()
    if ($env:COMPOSE_FILE) { $files = @($env:COMPOSE_FILE -split [regex]::Escape($separator)) }
    return , $files
}

# Refuses a combination that cannot be meant, before anything starts. The
# mTLS override, named by -WithMtls or already in COMPOSE_FILE, needs the
# SPIRE Agent: without the spire profile Compose refuses it, so this refuses
# it first, with the reason.
function Test-SpireOptions {
    $composeFiles = Get-SpireComposeFileList
    if ($composeFiles -contains $MtlsOverride) { $script:WithMtls = $true }
    if ($script:WithMtls -and -not $script:WithSpire) { SpireFail "the mTLS listener ($MtlsOverride) needs SPIRE: run $SpireScript -WithSpire -WithMtls" }
    if ($script:PrintBundle -and -not $script:WithSpire) { SpireFail "-PrintBundle prints the bundle of the spire profile: run $SpireScript -WithSpire -PrintBundle" }
    if ($script:CloudRangesRefreshOnly -and $script:WithSpire) { SpireFail '-RefreshCloudRanges and -WithSpire cannot be combined: the refresh starts nothing' }
}

# With the mTLS override: Compose reads it after the files the start script
# gives it ($SpireComposeFlags), or after those of COMPOSE_FILE when it gives
# none (a build override there is kept).
function Use-SpireOverride {
    if (-not $script:WithMtls) { return }
    if (@($script:SpireComposeFlags).Count -gt 0) {
        $script:SpireComposeFlags = @($script:SpireComposeFlags) + @('-f', $MtlsOverride)
        return
    }
    $composeFiles = Get-SpireComposeFileList
    if ($composeFiles -contains $MtlsOverride) { return }
    $separator = [IO.Path]::PathSeparator
    if ($env:COMPOSE_PATH_SEPARATOR) { $separator = $env:COMPOSE_PATH_SEPARATOR }
    if (-not $composeFiles) { $composeFiles = @('docker-compose.yml') }
    $env:COMPOSE_FILE = (@($composeFiles) + $MtlsOverride) -join $separator
}

# docker compose with the start script's files.
function SpireCompose {
    $flags = @($script:SpireComposeFlags)
    & docker compose @flags @args
}

# -PrintBundle: the trust domain's current X.509 authorities, on the output
# and nothing else there, from the running SPIRE Server. For curl against the
# mTLS listener; valid until SPIRE's next CA rotation (SPIRE publishes the
# next CA in the bundle before it signs with it: print it again then).
function Invoke-SpirePrintBundle {
    if (-not $script:PrintBundle) { return }
    SpireCompose --profile spire exec -T spire-server /opt/spire/bin/spire-server bundle show -format pem
    if ($LASTEXITCODE -ne 0) { SpireFail "the SPIRE Server is not running: start it with $SpireScript -WithSpire" }
    exit 0
}

function SpireServer {
    SpireCompose --profile spire exec -T spire-server /opt/spire/bin/spire-server @args
}
# An entry only when none exists for the SPIFFE ID.
function EntryOnce([string]$id, [string]$uid, [string[]]$extra) {
    if (-not ((SpireServer entry show -spiffeID $id) -match 'Entry ID')) {
        SpireServer entry create -parentID $SpireNode -spiffeID $id -selector "unix:uid:$uid" @extra | Out-Null
        if ($LASTEXITCODE -ne 0) { SpireFail "The SPIRE Server did not create the registration entry of $id." }
        Write-Host "  registration entry: $id for uid $uid"
    }
}
# A SPIRE Agent whose identity expired starts afresh: its container and its
# data volume (its old SVID and the bundle it trusted, which a new SPIRE CA
# no longer matches) go; it attests again with the new join token and the
# bundle written above. Nothing else is kept there.
function ResetSpireAgent {
    $server = SpireCompose --profile spire ps -q spire-server
    if (-not $server) { return }
    $project = docker inspect -f '{{ index .Config.Labels "com.docker.compose.project" }}' $server
    SpireCompose --profile spire rm -sf spire-agent | Out-Null
    $volume = docker volume ls -q --filter "label=com.docker.compose.project=$project" --filter 'label=com.docker.compose.volume=spire-agent-data'
    if ($volume) {
        docker volume rm $volume | Out-Null
        if ($LASTEXITCODE -ne 0) { SpireFail "Could not remove the SPIRE Agent's expired identity (volume $volume)." }
        Write-Host "  the SPIRE Agent's identity had expired: it attests again"
    }
}
# SpireJoinToken <word>: into the file the SPIRE Agent reads at its start,
# which must not be empty. Written in place: a running container has it mounted.
function SpireJoinToken([string]$word) {
    $file = Join-Path (Get-Location).ProviderPath $SpireTokenFile
    [System.IO.File]::WriteAllText($file, "$word`n", (New-Object System.Text.UTF8Encoding $false))
}
# The gateway's certificate is renewed by spire-tls-helper, which stops with
# the SPIRE Agent's container. Started here, before the gateway: a gateway
# whose health check found the certificate not renewed is given the time to
# find it renewed, and is no failed start.
function StartSpireTlsHelper {
    $id = SpireCompose --profile spire ps -a -q spire-tls-helper
    if ($id -and (docker inspect -f '{{.State.Running}}' $id) -eq 'false') {
        Write-Host "  spire-tls-helper had stopped, so nobody renewed the gateway's certificate: it starts again"
    }
    SpireCompose --profile spire up -d --wait spire-tls-helper
    if ($LASTEXITCODE -ne 0) { SpireFail 'spire-tls-helper did not become healthy, so the gateway has no certificate. See: docker compose --profile spire logs spire-tls-helper' }
    $id = SpireCompose --profile spire ps -q core
    if (-not $id) { return }
    for ($i = 0; $i -lt 90; $i++) {
        if ((docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' $id) -ne 'unhealthy') { return }
        if ($i -eq 0) { Write-Host '  waiting for the gateway to find its certificate renewed' }
        Start-Sleep -Seconds 1
    }
}
function StartSpireIdentity {
    # https only, under the installation's CA (docker-compose.yml, install-ca).
    Write-Host 'Starting SPIRE (trust domain brutor.local, issuer https://spire-oidc:8443, bundle https://spire-server:8444)'
    $runtime = Join-Path (Get-Location).ProviderPath 'spire\runtime'
    $bundleFile = Join-Path $runtime 'bundle.pem'
    New-Item -ItemType Directory -Force -Path $runtime | Out-Null
    $utf8 = New-Object System.Text.UTF8Encoding $false
    if (-not (Test-Path $bundleFile)) { [System.IO.File]::WriteAllText($bundleFile, '', $utf8) }
    if (-not (Test-Path $SpireTokenFile)) { SpireJoinToken 'used' }
    SpireCompose --profile spire up -d --wait spire-server spire-oidc
    if ($LASTEXITCODE -ne 0) { SpireFail 'The SPIRE Server did not become healthy. See: docker compose --profile spire logs spire-server' }
    $bundle = SpireServer bundle show
    if ($LASTEXITCODE -ne 0) { SpireFail 'The SPIRE Server did not show its bundle.' }
    [System.IO.File]::WriteAllText($bundleFile, (($bundle -join "`n") + "`n"), $utf8)
    # A join token only when no agent holds an identity that is still valid:
    # the first start, or a stack stopped for longer than the agent's identity
    # lives (server.conf, agent_ttl). Otherwise the agent renews its own.
    $token = ''
    $now = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' +0000 +00'
    $agents = @((SpireServer agent list) -match 'SPIFFE ID').Count
    $expired = @((SpireServer agent list -expiresBefore $now) -match 'SPIFFE ID').Count
    if ($agents -le $expired) {
        ResetSpireAgent
        $generated = SpireServer token generate -spiffeID $SpireNode -ttl 600
        foreach ($line in $generated) { if ($line -match '^Token: *(.+)$') { $token = $Matches[1].Trim() } }
        if (-not $token) { SpireFail 'The SPIRE Server generated no join token.' }
    }
    EntryOnce $SpireWorkload $SpireWorkloadUid @()
    if ($script:WithMtls) {
        # The names agents reach the gateway by (no IP address: SPIRE issues
        # none), an hour's life, renewed at half of it.
        EntryOnce $SpireCore $SpireCoreUid @('-dns', 'core', '-dns', 'localhost', '-x509SVIDTTL', '3600')
    }
    if ($token) { SpireJoinToken $token }
    SpireCompose --profile spire up -d --wait spire-agent
    $started = $LASTEXITCODE
    SpireJoinToken 'used'
    if ($started -ne 0) { SpireFail 'The SPIRE Agent did not become healthy. See: docker compose --profile spire logs spire-agent' }
    if ($script:WithMtls) { StartSpireTlsHelper }
}
# The sample agent's exit 3 (sample_agent.py): the gateway accepted its
# JWT-SVID, exchanged it, and lists no model for it. The state of every first
# start, whose seeded models have no API key (register.sh assigns none
# without one): the identity is proven, and the next step is a model's key.
function SpireNoModelYet {
    $again = "$SpireScript -WithSpire"
    if ($script:WithMtls) { $again = "$again -WithMtls" }
    Write-Host "The identity works: the gateway accepted the sample agent's JWT-SVID, and no model has its API key yet (as on a first start)."
    Write-Host 'Next step: give a model its API key in the Admin Console (Resources > AI Models > Configuration, Edit),'
    Write-Host "then run $again again: it assigns the model to the AI System `"Sample workload agent`" and the sample agent calls it."
    Write-Host 'How: https://docs.brutor.ai/getting-started/first-llm-call/#1-add-your-provider-api-key'
}
function StartSpire {
    Write-Host 'Registering the issuer, its trust bundle source, the AI System and the agent identity with the control plane'
    # The profile in every call: with the mTLS override the gateway depends on
    # spire-tls-helper, and a call without the profile is an invalid project.
    SpireCompose --profile spire cp spire/register.sh control-plane:/tmp/register.sh
    if ($LASTEXITCODE -ne 0) { SpireFail 'Could not copy spire/register.sh into the control-plane container.' }
    SpireCompose --profile spire exec -T control-plane sh /tmp/register.sh register
    if ($LASTEXITCODE -ne 0) { SpireFail 'The registration with the control plane failed (above).' }
    Write-Host 'Running the sample agent (it builds once)'
    # --no-deps: what it needs runs and is healthy (above). With its dependencies
    # the run would reconcile the stack and recreate a service whose image its
    # --build made anew, the control plane among them, mid-start.
    $runOutput = SpireCompose --profile spire run --rm --no-deps --build spire-sample-agent
    $ran = $LASTEXITCODE
    $runOutput | ForEach-Object { Write-Host $_ }
    if ($ran -eq 3) { SpireNoModelYet; return }
    if ($ran -ne 0) { SpireFail "the sample agent's call did not succeed (above). The rest of the stack is running." }
    $runId = ''
    foreach ($line in $runOutput) { if ($line -match '^run: *(.+)$') { $runId = $Matches[1].Trim() } }
    if (-not $runId) { SpireFail 'the sample agent named no run.' }
    SpireCompose --profile spire exec -T control-plane sh /tmp/register.sh level $runId
    if ($script:WithMtls) {
        $mtls_run_id = ''
        foreach ($line in $runOutput) { if ($line -match '^mtls run: *(.+)$') { $mtls_run_id = $Matches[1].Trim() } }
        if (-not $mtls_run_id) { SpireFail 'the sample agent named no run for its mTLS call.' }
        SpireCompose --profile spire exec -T control-plane sh /tmp/register.sh level $mtls_run_id
    }
}

# Before the stack starts. With the mTLS override the gateway waits for its
# server certificate, which SPIRE issues: SPIRE first.
function Invoke-SpireBeforeStack {
    if ($script:WithMtls) { StartSpireIdentity }
}
# Get-SpireStack [the start script's --profile flags]: with the mTLS override
# the stack starts with the profile and every service of it but the sample
# agent (it runs once, in Invoke-SpireAfterStack). Returns @{ Profile =
# flags before the command; Services = names after it }, both empty without
# the override.
function Get-SpireStack {
    if (-not $script:WithMtls) { return @{ Profile = @(); Services = @() } }
    $services = @($(SpireCompose @args --profile spire config --services) | Where-Object { $_ -ne 'spire-sample-agent' })
    if ($LASTEXITCODE -ne 0 -or $services.Count -eq 0) { SpireFail 'docker compose could not read the files (above).' }
    return @{ Profile = @('--profile', 'spire'); Services = $services }
}
# Once the stack is healthy: SPIRE (unless it started first), the
# registration with the control plane and the sample agent's run.
function Invoke-SpireAfterStack {
    if (-not $script:WithSpire) { return }
    if (-not $script:WithMtls) { StartSpireIdentity }
    StartSpire
}

# What the start script prints last: how to use what started.
function Write-SpireSummary {
    if (-not $script:WithSpire) { return }
    Write-Host ''
    Write-Host 'SPIRE runs too (profile spire). The sample agent again:'
    Write-Host "  $(Get-TypedCompose) run --rm spire-sample-agent"
    Write-Host "Stop it with the rest:  $(Get-TypedCompose) down"
    if (-not $script:WithMtls) { return }
    Write-Host ''
    Write-Host "The mTLS listener's certificate is the gateway's X.509-SVID, renewed by"
    Write-Host "SPIRE. SPIRE's trust bundle, to verify it with curl:"
    Write-Host "  $SpireScript -WithSpire -PrintBundle    (save what it prints as bundle.pem)"
    Write-Host 'Every other docker compose command that is to reach SPIRE starts the same way:'
    Write-Host "  $(Get-TypedCompose) ..."
}
