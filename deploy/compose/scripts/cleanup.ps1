# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# The removal of an installation, for docker-cleanup.ps1: the same file in
# both packages (scripts\cleanup.ps1), the twin of scripts/cleanup.sh, which
# says what is removed and why. Dot-sourced, never run.
#
# It lists the installation's containers, volumes (all its data), networks
# and the images its Compose files name (each by its exact name:tag, and
# name@digest when a file pins one), asks, and removes them. Nothing else:
# no prune, no image of another project. An image another container still
# uses is not removed; the report says so, and the rest goes on.
#
# The caller sets $CleanupScript (its name, for the messages), $CleanupForce
# (-Force) and may set $CleanupExtraFilters: more filters whose containers,
# volumes and networks are this installation's too.

if (-not (Test-Path variable:CleanupExtraFilters)) { $CleanupExtraFilters = @() }

# The files the installation was started with: COMPOSE_FILE's (; or :
# between them), else docker-compose.yml.
function Get-CleanupBaseFiles {
    if ($env:COMPOSE_FILE) {
        $separator = ';'
        if ($env:COMPOSE_PATH_SEPARATOR) { $separator = $env:COMPOSE_PATH_SEPARATOR }
        return @($env:COMPOSE_FILE -split [regex]::Escape($separator) | Where-Object { $_ })
    }
    return @('docker-compose.yml')
}

# The base files alone, then with each overlay beside them (not the
# source-build file).
function Get-CleanupFileSets {
    $base = @(Get-CleanupBaseFiles)
    , $base
    foreach ($f in @(Get-ChildItem -Name -Filter 'docker-compose.*.yml')) {
        if ($f -eq 'docker-compose.build.yml' -or $base -contains $f) { continue }
        , ($base + @($f))
    }
}

# Every profile a Compose file of the package names.
function Get-CleanupProfiles {
    $found = New-Object System.Collections.Generic.HashSet[string]
    foreach ($file in @(Get-ChildItem -Name -Filter 'docker-compose*.yml')) {
        $inList = $false
        foreach ($line in @(Get-Content -Path $file)) {
            if ($line -match '^\s+profiles:\s*\[(.*)\]') {
                foreach ($p in ($Matches[1] -split ',')) { $v = ($p -replace '[\s"'']', ''); if ($v) { [void]$found.Add($v) } }
                $inList = $false
            } elseif ($line -match '^\s+profiles:\s*$') {
                $inList = $true
            } elseif ($inList -and $line -match '^\s*(#.*)?$') {
                # A comment or a blank line inside the list does not end it.
                continue
            } elseif ($inList -and $line -match '^\s+-\s+(.+)$') {
                [void]$found.Add(($Matches[1] -replace '[\s"'']', ''))
            } else {
                $inList = $false
            }
        }
    }
    return @($found | Sort-Object)
}

# docker compose with the files $files and every profile, for reading the
# configuration. A required secret still empty in .env would stop Compose
# before it says anything: each one gets a stand-in for this read alone (it
# names no image, volume or network).
function Invoke-CleanupCompose([string[]]$files) {
    $flags = @()
    foreach ($f in $files) { $flags += @('-f', $f) }
    foreach ($p in @(Get-CleanupProfiles)) { $flags += @('--profile', $p) }
    $standIns = @()
    $envText = ''
    if (Test-Path .env) { $envText = [System.IO.File]::ReadAllText((Join-Path (Get-Location).Path '.env')) }
    foreach ($file in @(Get-ChildItem -Name -Filter 'docker-compose*.yml')) {
        foreach ($m in [regex]::Matches((Get-Content -Raw -Path $file), '\$\{([A-Z0-9_]+):\?')) {
            $var = $m.Groups[1].Value
            if ($standIns -contains $var) { continue }
            if ([Environment]::GetEnvironmentVariable($var)) { continue }
            if ($envText -match "(?m)^$var=.+") { continue }
            $standIns += $var
        }
    }
    foreach ($var in $standIns) { [Environment]::SetEnvironmentVariable($var, 'cleanup-read-only') }
    try {
        & docker compose @flags @args 2>$null
    } finally {
        foreach ($var in $standIns) { [Environment]::SetEnvironmentVariable($var, $null) }
    }
}

# The `name:` of each entry of the top-level section $section.
function Get-CleanupSectionNames([string[]]$config, [string]$section) {
    $inSection = $false
    foreach ($line in $config) {
        if ($line -match '^[A-Za-z_]+:') { $inSection = ($line -match "^${section}:"); continue }
        if ($inSection -and $line -match '^    name:\s*"?([^"\s]+)"?') { $Matches[1] }
    }
}

function Get-CleanupInventory {
    $base = @(Get-CleanupBaseFiles)
    $project = (@(Invoke-CleanupCompose $base config) | Where-Object { $_ -match '^name:\s*(.+)$' } | Select-Object -First 1) -replace '^name:\s*', ''
    if (-not $project) { $project = $env:COMPOSE_PROJECT_NAME }
    if (-not $project) {
        Write-Host 'ERROR: the Compose project of this folder could not be read (docker compose config). Run this from the package folder.' -ForegroundColor Red
        exit 1
    }
    $images = @(); $volumes = @(); $networks = @()
    foreach ($set in @(Get-CleanupFileSets)) {
        $config = @(Invoke-CleanupCompose $set config)
        if ($config.Count -eq 0) { continue }
        $images += @(Invoke-CleanupCompose $set config --images)
        $volumes += @(Get-CleanupSectionNames $config 'volumes')
        $networks += @(Get-CleanupSectionNames $config 'networks')
    }
    $label = "label=com.docker.compose.project=$project"
    $volumes += @(docker volume ls -q --filter $label 2>$null)
    $networks += @(docker network ls --format '{{.Name}}' --filter $label 2>$null)
    $containers = @(docker ps -a --format '{{.Names}}' --filter $label 2>$null)
    foreach ($f in $CleanupExtraFilters) {
        $containers += @(docker ps -a --format '{{.Names}}' --filter $f 2>$null)
        $volumes += @(docker volume ls -q --filter $f 2>$null)
        $networks += @(docker network ls --format '{{.Name}}' --filter $f 2>$null)
    }
    $inv = @{ Project = $project; Containers = @(); Volumes = @(); Networks = @(); Images = @() }
    $inv.Containers = @($containers | Where-Object { $_ } | Sort-Object -Unique)
    $inv.Volumes = @($volumes | Where-Object { $_ } | Sort-Object -Unique | Where-Object { docker volume inspect $_ *> $null; $LASTEXITCODE -eq 0 })
    $inv.Networks = @($networks | Where-Object { $_ } | Sort-Object -Unique | Where-Object { docker network inspect $_ *> $null; $LASTEXITCODE -eq 0 })
    $refs = @()
    foreach ($i in @($images | Where-Object { $_ } | Sort-Object -Unique)) {
        if ($i -match '^(.+)@(sha256:[0-9a-f]+)$') {
            $named = $Matches[1]; $digest = $Matches[2]
            $refs += $named
            $refs += (($named -replace ':[^:/]+$', '') + '@' + $digest)
        } else {
            $refs += $i
        }
    }
    $inv.Images = @($refs | Sort-Object -Unique | Where-Object { docker image inspect $_ *> $null; $LASTEXITCODE -eq 0 })
    return $inv
}

function Invoke-Cleanup {
    $name = '.\docker-cleanup.ps1'
    if (Test-Path variable:CleanupScript) { $name = $CleanupScript }
    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) { Write-Host 'Docker is not installed: there is nothing to remove.'; exit 1 }
    docker info *> $null
    if ($LASTEXITCODE -ne 0) { Write-Host 'Docker is not running. Start it and run this again.'; exit 1 }
    if (-not (Test-Path docker-compose.yml)) { Write-Host 'Run this from the package folder (no docker-compose.yml here).'; exit 1 }
    $inv = Get-CleanupInventory

    # The installation is this folder's: containers of the project another
    # folder started are another package's installation on the same volumes.
    $here = (Get-Location).Path
    $other = @(docker ps -a --filter "label=com.docker.compose.project=$($inv.Project)" `
        --format '{{.Label "com.docker.compose.project.working_dir"}}' 2>$null) |
        Where-Object { $_ -and $_ -ne $here } | Select-Object -First 1
    if ($other) {
        Write-Host "The installation on this machine runs from ${other}: its data is that package's."
        Write-Host "Nothing was removed. Remove it there ($name in that folder)."
        exit 1
    }
    $total = $inv.Containers.Count + $inv.Volumes.Count + $inv.Networks.Count + $inv.Images.Count
    if ($total -eq 0) {
        Write-Host 'Nothing of this installation is on this machine. Nothing was removed.'
        exit 0
    }
    Write-Host 'This removes, from this machine:'
    foreach ($part in @(
            @('Containers', $inv.Containers),
            @("Volumes (all the installation's data)", $inv.Volumes),
            @('Networks', $inv.Networks),
            @('Images', $inv.Images))) {
        Write-Host "  $($part[0]):"
        if (@($part[1]).Count -eq 0) { Write-Host '    (none)' }
        foreach ($item in @($part[1])) { Write-Host "    $item" }
    }
    Write-Host ''
    if (-not $CleanupForce) {
        if ([Console]::IsInputRedirected) {
            $reply = [Console]::In.ReadLine()
            if ($null -eq $reply) {
                Write-Host 'No answer on standard input. Nothing was removed.'
                Write-Host "Run $name -Force to remove all of it without being asked."
                exit 1
            }
        } else {
            $reply = Read-Host 'Are you sure? This cannot be undone. (y/N)'
        }
        if ($reply -notmatch '^[Yy]') { Write-Host 'Cancelled. Nothing was removed.'; exit 0 }
    }
    Write-Host 'Stopping the installation...'
    Invoke-CleanupCompose (Get-CleanupBaseFiles) down --remove-orphans *> $null
    $removed = New-Object System.Collections.Generic.List[string]
    $kept = New-Object System.Collections.Generic.List[string]
    $steps = @()
    foreach ($c in $inv.Containers) { $steps += , @('container', $c, @('rm', '-f', $c)) }
    foreach ($v in $inv.Volumes) { $steps += , @('volume', $v, @('volume', 'rm', $v)) }
    foreach ($n in $inv.Networks) { $steps += , @('network', $n, @('network', 'rm', $n)) }
    foreach ($i in $inv.Images) { $steps += , @('image', $i, @('image', 'rm', $i)) }
    foreach ($step in $steps) {
        # What is already gone is removed: `docker compose down` removes the
        # containers and networks it started, and removing an image's
        # name:tag can take its name@digest with it.
        & docker $step[0] inspect $step[1] *> $null
        if ($LASTEXITCODE -ne 0) { $removed.Add("$($step[0]) $($step[1])"); continue }
        $dockerArgs = $step[2]
        $out = @(& docker @dockerArgs 2>&1)
        if ($LASTEXITCODE -eq 0) { $removed.Add("$($step[0]) $($step[1])") }
        else { $kept.Add("$($step[0]) $($step[1]): $(@($out) | Where-Object { "$_" -notmatch '^exit status' } | Select-Object -Last 1)") }
    }
    Write-Host ''
    Write-Host 'Removed:'
    if ($removed.Count -eq 0) { Write-Host '  (nothing)' }
    foreach ($r in $removed) { Write-Host "  $r" }
    if ($kept.Count -gt 0) {
        Write-Host ''
        Write-Host 'Not removed (the rest went on):'
        foreach ($k in $kept) { Write-Host "  $k" }
    }
    Write-Host ''
    Write-Host 'Cleanup complete.'
}
