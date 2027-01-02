# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# The preflight of docker-start.ps1, its wait for the stack and the summary it
# ends with: the same file in both packages (scripts\preflight.ps1), the twin
# of scripts/preflight.sh.
# Dot-sourced, never run.
#
# Invoke-Preflight checks what this machine gives Docker against what the
# package needs and prints ONE list: each blocker (the start stops before
# anything is started) and each warning (the start goes on), with what to do.
#
#   Docker        installed, running; Docker Engine 23.0.0 or later; the
#                 Compose v2 plugin (`docker compose`) 2.24.0 or later.
#   Resources     the CPUs and the memory Docker has, against the limits of
#                 the package's services (read from `docker compose config`);
#                 the free disk Docker writes to.
#   Ports         each port the package publishes, free on this machine.
#   Skill sandbox the skill runner's own sandbox self-test, run once in a
#                 throwaway container with the options Compose gives the
#                 service (`docker compose run skill-runner`), read from its
#                 /health: 200 is ok (with an info line for a file-system
#                 layer the runner does without), 503 a warning with the
#                 runner's own cause; everything starts, and Agent Skill
#                 scripts are refused until it is fixed.
#
# Where the minimum versions come from: scripts/preflight.sh says it, with
# Docker's release notes (Engine 23.0.0: DefaultErrnoRet and ErrnoRet in
# seccomp profiles, which the skill runner's profile needs; Compose 2.24.0:
# start_interval in the health checks, docker/compose#10939; before it, 2.7.0:
# build secrets from the environment, docker/compose#9615).
#
# The caller sets, before Invoke-Preflight:
#   $PreflightCompose      the flags of every `docker compose` call (files,
#                          profiles); @() for the plain package
#   $PreflightDiskGbMin    free GB below which nothing starts (the images)
#   $PreflightDiskGbWant   free GB below which it warns
#   $PreflightScript       the script's name, for the messages

$PreflightEngineMin = '23.0.0'
$PreflightComposeMin = '2.24.0'
$PreflightSandboxSeconds = 120
$script:PreflightBlockers = New-Object System.Collections.Generic.List[string]
$script:PreflightWarnings = New-Object System.Collections.Generic.List[string]
$script:PreflightPassed = New-Object System.Collections.Generic.List[string]
$script:PreflightInfo = New-Object System.Collections.Generic.List[string]
if (-not (Test-Path variable:PreflightCompose)) { $PreflightCompose = @() }

function Add-PreflightBlocker([string]$text) { $script:PreflightBlockers.Add($text) }
function Add-PreflightWarning([string]$text) { $script:PreflightWarnings.Add($text) }
function Add-PreflightOk([string]$text) { $script:PreflightPassed.Add($text) }
function Add-PreflightInfo([string]$text) { $script:PreflightInfo.Add($text) }

# docker compose with the start's files and profiles; its output as lines.
function Invoke-PreflightCompose {
    $flags = @($PreflightCompose)
    & docker compose @flags @args 2>$null
}

# The `docker compose ...` a person types to reach everything this start
# started: its files (those of COMPOSE_FILE too, which a new terminal does not
# have) and its profiles. Compose stops only what it is told about.
function Get-TypedCompose {
    $flags = @($PreflightCompose)
    if ($flags -notcontains '-f' -and $env:COMPOSE_FILE) {
        $separator = [IO.Path]::PathSeparator
        if ($env:COMPOSE_PATH_SEPARATOR) { $separator = $env:COMPOSE_PATH_SEPARATOR }
        $flags = @($env:COMPOSE_FILE -split [regex]::Escape($separator) | ForEach-Object { '-f'; $_ }) + $flags
    }
    if ($WithSpire -and $flags -notcontains 'spire') { $flags += @('--profile', 'spire') }
    return (@('docker', 'compose') + $flags) -join ' '
}

# Dotted numbers, compared part by part (a suffix such as -desktop.1 is
# ignored).
function Test-VersionAtLeast([string]$have, [string]$need) {
    $h = @(($have -replace '^v', '') -split '\.'); $n = @(($need -replace '^v', '') -split '\.')
    for ($i = 0; $i -lt 3; $i++) {
        $a = 0; $b = 0
        if ($i -lt $h.Count -and $h[$i] -match '^(\d+)') { $a = [int]$Matches[1] }
        if ($i -lt $n.Count -and $n[$i] -match '^(\d+)') { $b = [int]$Matches[1] }
        if ($a -gt $b) { return $true }
        if ($a -lt $b) { return $false }
    }
    return $true
}

function Format-Gib([double]$bytes) { return ('{0:N1}' -f ($bytes / 1GB)) }

# --- Docker ------------------------------------------------------------------

# $false when Docker cannot be asked anything (the rest is not checked).
function Test-PreflightDocker {
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        Add-PreflightBlocker 'Docker is not installed. Install Docker Desktop: https://docs.docker.com/get-docker/'
        return $false
    }
    docker info *> $null
    if ($LASTEXITCODE -ne 0) {
        Add-PreflightBlocker 'Docker is installed but not running. Start Docker Desktop and run this again.'
        return $false
    }
    $engine = "$(docker version --format '{{.Server.Version}}' 2>$null)".Trim()
    if (-not $engine) {
        Add-PreflightBlocker "Docker Engine did not say its version (docker version). Update Docker Desktop to Engine $PreflightEngineMin or later."
    } elseif (Test-VersionAtLeast $engine $PreflightEngineMin) {
        Add-PreflightOk "Docker Engine $engine ($PreflightEngineMin or later)"
    } else {
        Add-PreflightBlocker "Docker Engine $engine is older than $PreflightEngineMin, the first that honours the skill runner's seccomp profile. Update Docker Desktop."
    }
    $compose = ''
    $said = "$(docker compose version 2>$null)"
    if ($said -match '[Vv]ersion v?(\d[\d.]*)') { $compose = $Matches[1] }
    if (-not $compose) {
        Add-PreflightBlocker "Docker Compose v2 (the 'docker compose' command) is missing. Docker Desktop has it: https://docs.docker.com/compose/install/"
        return $false
    } elseif (Test-VersionAtLeast $compose $PreflightComposeMin) {
        Add-PreflightOk "Docker Compose $compose ($PreflightComposeMin or later)"
    } else {
        Add-PreflightBlocker "Docker Compose $compose is older than $PreflightComposeMin. Update Docker Desktop."
        return $false
    }
    return $true
}

# --- Resources ---------------------------------------------------------------

# The services' limits, from `docker compose config`: the largest CPU limit,
# the sum of the memory limits and the largest one, in bytes.
function Get-PreflightNeeds {
    $maxCpu = 0.0; $sum = 0.0; $maxMem = 0.0; $inLimits = $false
    foreach ($line in @(Invoke-PreflightCompose config)) {
        if ($line -match '^  [A-Za-z0-9_.-]+:$') { $inLimits = $false; continue }
        if ($line -match '^        limits:$') { $inLimits = $true; continue }
        if (-not $inLimits) { continue }
        if ($line -match '^          cpus:\s*"?([\d.]+)"?') {
            $v = [double]$Matches[1]; if ($v -gt $maxCpu) { $maxCpu = $v }; continue
        }
        if ($line -match '^          memory:\s*"?(\d+)"?') {
            $v = [double]$Matches[1]; $sum += $v; if ($v -gt $maxMem) { $maxMem = $v }; continue
        }
        if ($line -notmatch '^           ') { $inLimits = $false }
    }
    return @{ Cpus = $maxCpu; Memory = $sum; MaxMemory = $maxMem }
}

function Test-PreflightResources {
    Write-Host "  checking the CPUs and memory Docker has..."
    $cpus = [double]"$(docker info --format '{{.NCPU}}' 2>$null)".Trim()
    $mem = [double]"$(docker info --format '{{.MemTotal}}' 2>$null)".Trim()
    $needs = Get-PreflightNeeds
    if ($cpus -ge $needs.Cpus) {
        Add-PreflightOk "CPUs: Docker has $cpus (a service is limited to $($needs.Cpus) at most)"
    } else {
        Add-PreflightBlocker "CPUs: Docker has $cpus, and a service of the package is limited to $($needs.Cpus): Docker refuses to start it. Give Docker more CPUs (Docker Desktop: Settings > Resources)."
    }
    if ($mem -lt $needs.MaxMemory) {
        Add-PreflightBlocker "Memory: Docker has $(Format-Gib $mem) GiB, less than one service's limit ($(Format-Gib $needs.MaxMemory) GiB). Give Docker more memory (Docker Desktop: Settings > Resources)."
    } elseif ($mem -lt $needs.Memory) {
        Add-PreflightWarning "Memory: Docker has $(Format-Gib $mem) GiB and the services' limits add up to $(Format-Gib $needs.Memory) GiB: under load a service can be stopped for want of memory. Give Docker more memory (Docker Desktop: Settings > Resources)."
    } else {
        Add-PreflightOk "Memory: Docker has $(Format-Gib $mem) GiB (the services' limits add up to $(Format-Gib $needs.Memory) GiB)"
    }
}

# The free disk where Docker keeps images and volumes, seen from a container
# (on Docker Desktop: its virtual machine's disk). $freeKb: given by the
# caller (from the sandbox check's runner); '' when it could not be read.
function Test-PreflightDisk([string]$freeKb) {
    if (-not $freeKb) {
        Add-PreflightWarning "Disk: the free space Docker has could not be read. The package needs $PreflightDiskGbMin GB for its images and should have $PreflightDiskGbWant GB."
        return
    }
    $gb = [math]::Floor([double]$freeKb / 1048576)
    if ($gb -lt $PreflightDiskGbMin) {
        Add-PreflightBlocker "Disk: Docker has $gb GB free; the package's images alone take about $PreflightDiskGbMin GB. Free space, or give Docker a larger disk (Docker Desktop: Settings > Resources)."
    } elseif ($gb -lt $PreflightDiskGbWant) {
        Add-PreflightWarning "Disk: Docker has $gb GB free; $PreflightDiskGbWant GB leaves room for the database, logs and uploaded media (10 GB by default, BRUTOR_MEDIA_FILESYSTEM_MAX_BYTES)."
    } else {
        Add-PreflightOk "Disk: Docker has $gb GB free ($PreflightDiskGbWant GB wanted)"
    }
}

# --- Ports -------------------------------------------------------------------

# Each port the package publishes: @{ Address; Port }.
function Get-PreflightPublished {
    $ip = ''
    foreach ($line in @(Invoke-PreflightCompose config)) {
        if ($line -match 'host_ip:\s*"?([^"\s]+)"?') { $ip = $Matches[1] }
        elseif ($line -match 'published:\s*"?(\d+)"?') {
            $address = '0.0.0.0'
            if ($ip) { $address = $ip }
            @{ Address = $address; Port = [int]$Matches[1] }
            $ip = ''
        }
    }
}

# Whether something listens on $port of $address.
function Test-PreflightListening([string]$address, [int]$port) {
    if ($address -eq '0.0.0.0' -or $address -eq '::' -or -not $address) { $address = '127.0.0.1' }
    $client = New-Object System.Net.Sockets.TcpClient
    try {
        $attempt = $client.BeginConnect($address, $port, $null, $null)
        if (-not $attempt.AsyncWaitHandle.WaitOne(1000)) { return $false }
        $client.EndConnect($attempt)
        return $true
    } catch {
        return $false
    } finally {
        $client.Close()
    }
}

function Test-PreflightPorts {
    Write-Host "  checking the ports the package publishes..."
    if (@(Invoke-PreflightCompose ps -q | Where-Object { $_ }).Count -gt 0) {
        Add-PreflightOk 'Ports: this installation is running, and its ports are its own'
        return
    }
    $busy = $false
    foreach ($p in @(Get-PreflightPublished)) {
        if (Test-PreflightListening $p.Address $p.Port) {
            $busy = $true
            Add-PreflightBlocker "Port $($p.Port) ($($p.Address)) is in use by another program. Stop it, or move the package's port in .env (BRUTOR_ADMIN_CONSOLE_PORT, BRUTOR_CONTROL_PLANE_PORT, BRUTOR_GATEWAY_PORT, DB_PORT, WITNESS_PORT and the other *_PORT lines)."
        }
    }
    if (-not $busy) { Add-PreflightOk 'Ports: every port the package publishes is free' }
}

# --- The skill sandbox ---------------------------------------------------------

# Run in the runner's container: its /health, as lines (scripts/preflight.sh
# says what each line is). The same program as the bash script's.
$PreflightHealthPy = @'
import json, sys, urllib.error, urllib.request
try:
    r = urllib.request.urlopen("http://127.0.0.1:8210/health", timeout=5)
    code, body = r.status, r.read()
except urllib.error.HTTPError as e:
    code, body = e.code, e.read()
except Exception:
    sys.exit(2)
try:
    v = json.loads(body)
except ValueError:
    v = {}
sb = (v.get("sandbox") if isinstance(v, dict) else None) or {}
checks = sb.get("checks") or {}
print({200: "ready", 503: "unavailable"}.get(code, "http %d" % code))
print("backend", sb.get("backend", "unknown"))
groups = {}
for check, verdict in sorted(checks.items()):
    verdict = str(verdict)
    if verdict.startswith("pass (absent: ") and verdict.endswith(")"):
        print("info %s: %s" % (check, verdict[len("pass ("):-1]))
    elif not verdict.startswith("pass"):
        groups.setdefault(verdict.replace("fail: ", "", 1), []).append(check)
if len(groups) == 1 and len(checks) > 1 and len(next(iter(groups.values()))) == len(checks):
    print("cause every check failed for one reason: " + next(iter(groups)))
else:
    for why, names in groups.items():
        print("cause " + ", ".join(names) + ": " + why)
'@

# Where to read more about a sandbox that does not work: the runner's cause
# names what to do; its log and the docs say the rest.
$PreflightSandboxMore = 'docker compose logs skill-runner, and https://docs.brutor.ai/agent-skills/sandbox/'

# What to do when the throwaway runner could not be started at all ($why:
# what Docker said): there is no answer of the runner's to read.
function Get-PreflightSandboxStartRemedy([string]$why) {
    if ($why -match 'runsc') {
        return 'The gVisor overlay needs the runsc runtime in Docker (https://gvisor.dev/docs/user_guide/install/); without it, start without docker-compose.gvisor.yml.'
    }
    return "What Docker said above; more: $PreflightSandboxMore."
}

# The lines of a /health answer that start with "$kind ", without it.
function Get-HealthLines($answer, [string]$kind) {
    $prefix = "$kind "
    return @(@($answer) | Where-Object { $_.StartsWith($prefix) } | ForEach-Object { $_.Substring($prefix.Length) })
}

# Read the runner's /health in $container until it answers (bounded): its
# lines, or $null when it never answered.
function Read-PreflightHealth([string]$container) {
    for ($i = 0; $i -lt $PreflightSandboxSeconds; $i++) {
        $out = @(docker exec $container python3 -c $PreflightHealthPy 2>$null)
        if ($LASTEXITCODE -eq 0 -and $out.Count -gt 0) { return $out }
        if ("$(docker inspect -f '{{.State.Running}}' $container 2>$null)".Trim() -ne 'true') { return $null }
        Start-Sleep -Seconds 1
    }
    return $null
}

function Add-PreflightSandboxVerdict($answer) {
    $lines = @($answer)
    $backend = (Get-HealthLines $lines 'backend') -join ' '
    if ($lines[0] -eq 'ready') {
        Add-PreflightOk "Skill sandbox: every check of the skill runner's self-test passes ($backend backend)"
        foreach ($line in (Get-HealthLines $lines 'info')) { Add-PreflightInfo "Skill sandbox: $line" }
        return
    }
    if ($lines[0] -eq 'unavailable') {
        $causes = (Get-HealthLines $lines 'cause') -join '; '
        Add-PreflightWarning ("Skill sandbox: the skill runner's self-test fails on this Docker, so Agent Skill scripts will be refused (sandbox_unavailable); everything else (LLM, MCP, A2A) runs. Cause ($backend backend): $causes`n           More: $PreflightSandboxMore")
        return
    }
    $code = $lines[0] -replace '^http ', ''
    Add-PreflightWarning "Skill sandbox: the skill runner's /health answered $code instead of 200 or 503, so Agent Skill scripts may be refused. More: $PreflightSandboxMore"
}

# The run made the runner's network when the stack had none: each network
# that is here now and was not in $before goes.
function Remove-PreflightNewNetworks($before) {
    foreach ($net in @(docker network ls -q 2>$null)) {
        if (@($before) -notcontains $net) { docker network rm $net *> $null }
    }
}

# The skill runner's image, when it is not on this machine yet: pulled here,
# with Docker's own progress on the terminal, because the throwaway container's
# start says nothing while it waits for it. A pull that fails is told there.
# (An image that is built from source is not pulled.)
function Save-PreflightRunnerImage {
    $image = @(Invoke-PreflightCompose config --images skill-runner | Where-Object { $_ }) | Select-Object -First 1
    if (-not $image) { return }
    docker image inspect $image *> $null
    if ($LASTEXITCODE -eq 0) { return }
    Write-Host "  pulling the skill runner's image, the largest one (a few minutes on a slow line)..."
    $flags = @($PreflightCompose)
    & docker compose @flags pull --ignore-buildable skill-runner | Out-Host
}

# The skill runner's self-test, in a throwaway container with the service's
# options (seccomp profile, read-only root, tmpfs, no capabilities, limits,
# runtime), removed after. Also reads the free disk from inside it. A runner
# of this installation that is running already is asked instead.
function Test-PreflightSandbox {
    $running = @(Invoke-PreflightCompose ps -q skill-runner | Where-Object { $_ }) | Select-Object -First 1
    if ($running) {
        $answer = Read-PreflightHealth $running
        if ($answer) { Add-PreflightSandboxVerdict $answer }
        else { Add-PreflightWarning "Skill sandbox: the running skill runner did not answer its /health. docker compose logs skill-runner says why." }
        $free = (@(docker exec $running df -Pk / 2>$null) | Select-Object -Skip 1 | Select-Object -First 1)
        Test-PreflightDisk $(if ($free) { ($free -split '\s+')[3] } else { '' })
        return
    }
    $name = "brutor-sandbox-check-$PID"
    $before = @(docker network ls -q 2>$null)
    Write-Host "  checking the skill sandbox (pulls the skill runner's image the first time)..."
    Save-PreflightRunnerImage
    $flags = @($PreflightCompose)
    $started = @(& docker compose @flags run -d --rm --no-deps --name $name skill-runner 2>&1)
    if ($LASTEXITCODE -ne 0) {
        $why = (@($started) | Select-Object -Last 3) -join ' '
        Add-PreflightWarning ("Skill sandbox: the skill runner could not be started to check it ($why). Agent Skill scripts may be refused.`n           What to do: " + (Get-PreflightSandboxStartRemedy $why))
        docker rm -f $name *> $null
        Remove-PreflightNewNetworks $before
        Test-PreflightDisk ''
        return
    }
    $answer = Read-PreflightHealth $name
    if ($answer) { Add-PreflightSandboxVerdict $answer }
    else { Add-PreflightWarning ("Skill sandbox: the skill runner did not answer within $PreflightSandboxSeconds seconds: " + ((@(docker logs --tail 3 $name 2>&1)) -join ' ')) }
    $free = (@(docker exec $name df -Pk / 2>$null) | Select-Object -Skip 1 | Select-Object -First 1)
    docker rm -f $name *> $null
    Remove-PreflightNewNetworks $before
    Test-PreflightDisk $(if ($free) { ($free -split '\s+')[3] } else { '' })
}

# --- The list ------------------------------------------------------------------

# Prints the one list; $false when anything blocks the start.
function Write-PreflightReport {
    Write-Host ''
    Write-Host 'Preflight'
    foreach ($item in $script:PreflightPassed) { Write-Host "  ok       $item" }
    foreach ($item in $script:PreflightInfo) { Write-Host "  info     $item" }
    foreach ($item in $script:PreflightWarnings) { Write-Host "  WARNING  $item" -ForegroundColor Yellow }
    foreach ($item in $script:PreflightBlockers) { Write-Host "  MISSING  $item" -ForegroundColor Red }
    Write-Host ''
    if ($script:PreflightBlockers.Count -gt 0) {
        $name = '.\docker-start.ps1'
        if (Test-Path variable:PreflightScript) { $name = $PreflightScript }
        Write-Host "Nothing was started: fix each MISSING line above and run $name again." -ForegroundColor Red
        return $false
    }
    if ($script:PreflightWarnings.Count -gt 0) { Write-Host 'Starting despite the warnings above.' }
    return $true
}

# Docker, then (when Docker answers) resources, ports and the skill sandbox,
# then the list. $false on a blocker.
function Invoke-Preflight {
    if (Test-PreflightDocker) {
        Test-PreflightResources
        Test-PreflightPorts
        Test-PreflightSandbox
    }
    return (Write-PreflightReport)
}

# --- After the start -----------------------------------------------------------

# The state of $service's container: healthy, done (a one-shot that ended
# well), running (no health check), starting, failed, or missing.
function Get-ServiceState([string]$service) {
    $id = @(Invoke-PreflightCompose ps -a -q $service | Where-Object { $_ }) | Select-Object -First 1
    if (-not $id) { return 'missing' }
    $state = "$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}} {{if .State.Health}}{{.State.Health.Status}}{{end}}' $id 2>$null)".Trim()
    if ($state -match '^running \d+ healthy$') { return 'healthy' }
    if ($state -match '^running \d+ unhealthy$') { return 'failed' }
    if ($state -match '^running \d+ starting$') { return 'starting' }
    if ($state -match '^running') { return 'running' }
    if ($state -match '^exited 0') { return 'done' }
    if ($state -match '^(exited|dead)') { return 'failed' }
    return 'starting'
}

# Until each service is healthy, running without a health check, or (a
# one-shot) done; $false when one failed or the time is up, after naming it.
# The skill runner is never waited for: see Write-SkillRunnerState.
function Wait-Stack([int]$seconds, [string[]]$services) {
    Write-Host -NoNewline 'Waiting for the services'
    $pending = @()
    for ($i = 0; $i -lt $seconds; $i++) {
        $pending = @()
        foreach ($service in $services) {
            if ($service -eq 'skill-runner') { continue }
            $state = Get-ServiceState $service
            if ($state -eq 'failed') {
                Write-Host ''
                Write-Host "ERROR: the service '$service' stopped or is unhealthy. What it says:" -ForegroundColor Red
                Write-Host "  docker compose ps $service"
                Write-Host "  docker compose logs $service"
                return $false
            }
            if (@('healthy', 'running', 'done') -notcontains $state) { $pending += $service }
        }
        if ($pending.Count -eq 0) { Write-Host ' ready.'; return $true }
        Write-Host -NoNewline '.'
        Start-Sleep -Seconds 1
    }
    Write-Host ''
    Write-Host "ERROR: not ready after $seconds seconds: $($pending -join ' '). What they say: docker compose logs $($pending -join ' ')" -ForegroundColor Red
    return $false
}

# Whether the running Control Plane serves the skill runner's state
# (GET /v1/admin/agent-skills/runner-status, which the Admin Console's card
# and banner read): the module that answers it is in its image.
function Test-ConsoleShowsRunner {
    Invoke-PreflightCompose exec -T control-plane python -c 'import importlib.util, sys; sys.exit(0 if importlib.util.find_spec(''app.services.skill_runner_status'') else 1)' *> $null
    return ($LASTEXITCODE -eq 0)
}

# The skill runner's state once the stack is up: ready (with each layer it
# does without, and why), or why Agent Skill scripts are refused, in the
# runner's own words, which name what to do (the rest of the stack runs
# either way).
function Write-SkillRunnerState {
    $id = @(Invoke-PreflightCompose ps -q skill-runner | Where-Object { $_ }) | Select-Object -First 1
    if (-not $id) {
        Write-Host 'Skill runner: not running. Agent Skill scripts fail until it runs: docker compose logs skill-runner'
        return
    }
    $answer = Read-PreflightHealth $id
    if (-not $answer) {
        Write-Host 'Skill runner: no answer from its /health. Agent Skill scripts fail until it answers: docker compose logs skill-runner'
        return
    }
    $lines = @($answer)
    if ($lines[0] -eq 'ready') {
        Write-Host 'Skill runner: ready (Agent Skill scripts run).'
        foreach ($line in (Get-HealthLines $lines 'info')) { Write-Host "  $line" }
        return
    }
    if ($lines[0] -ne 'unavailable') {
        $code = $lines[0] -replace '^http ', ''
        Write-Host "Skill runner: its /health answered $code instead of 200 or 503. Agent Skill scripts may be refused: docker compose logs skill-runner"
        return
    }
    Write-Host ''
    Write-Host "WARNING: the skill runner's sandbox self-test fails, so Agent Skill scripts are refused" -ForegroundColor Yellow
    Write-Host '(sandbox_unavailable). LLM, MCP and A2A traffic is governed as usual.' -ForegroundColor Yellow
    foreach ($line in (Get-HealthLines $lines 'cause')) { Write-Host "  Cause: $line" }
    Write-Host "  More: $PreflightSandboxMore"
    if (Test-ConsoleShowsRunner) {
        Write-Host '  The Admin Console shows it too: System Operations > Overview, and Agent Skills.'
    }
}

# --- The summary ---------------------------------------------------------------

# The end of a start, the same in both packages (scripts/preflight.sh's
# stack_summary says what it prints, in that order).
#   $Title     the product as it is running
#   $Access    ordered dictionary: label -> address
#   $SignIn    the accounts, one line each (printed as given)
#   $Sections  a script block that prints the edition's own sections before
#              the first sign-in, or $null
#   $DbUser, $DbName   the database, for the backup command
function Write-StackSummary([string]$Title, $Access, [string[]]$SignIn, [scriptblock]$Sections, [string]$DbUser, [string]$DbName) {
    $rule = '======================================================================'
    Write-Host ''
    Write-Host $rule
    Write-Host "$Title is ready!" -ForegroundColor Green
    Write-Host $rule
    Write-Host ''
    Invoke-PreflightCompose ps | Out-Host
    Write-Host ''
    Write-Host 'Access Points:'
    foreach ($label in $Access.Keys) { Write-Host ('  {0,-19} {1}' -f "${label}:", $Access[$label]) }
    Write-Host ''
    if ($Sections) { & $Sections }
    Write-Host 'First sign-in:'
    Write-Host '  Each password is the value of the named variable in the .env file in'
    Write-Host '  this folder. It was generated for this installation; there is no stock'
    Write-Host '  password.'
    foreach ($line in $SignIn) { Write-Host $line }
    Write-Host ''
    Write-Host 'Useful Commands:'
    Write-Host '  View all logs:       docker compose logs -f'
    Write-Host '  Core Gateway logs:   docker compose logs -f core'
    Write-Host '  Control Plane logs:  docker compose logs -f control-plane'
    Write-Host '  Skill runner logs:   docker compose logs -f skill-runner'
    Write-Host "  Stop services:       $(Get-TypedCompose) down"
    Write-Host '  Restart:             docker compose restart'
    Write-Host "  Database backup:     docker compose exec -T postgres pg_dump -U $DbUser $DbName > backup.sql"
    Write-Host "  Remove everything:   .\docker-cleanup.ps1  (asks first; the containers, all data, the networks and the package's images)"
    if (Get-Command Write-SpireSummary -ErrorAction SilentlyContinue) { Write-SpireSummary }
    Write-Host ''
    Write-SkillRunnerState
}
