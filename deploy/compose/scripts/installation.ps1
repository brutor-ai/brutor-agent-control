# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# =============================================================================
# Which installation the data on this machine is, for docker-start.ps1 (which
# dot-sources this file). The twin of installation.sh, step for step and
# message for message; the same file in the Enterprise package.
#
#   Invoke-InstallationFill      fills in INSTALLATION_EDITION and _VERSION
#   Test-Installation            before anything starts: every volume of the
#                                package on this machine is this
#                                installation's, or nothing starts and the
#                                choices are printed
#   Write-InstallationRecord     the fingerprint line follows the secrets
#   Invoke-InstallationUpgrade*  .\docker-start.ps1 -UpgradeFrom <old folder>
#   Restore-Installation         .\docker-start.ps1 -RestoreFrom <backup>
#
# installation.sh describes the labels and the steps. The containers run the
# same commands (tar, pg_dump, the digest), so a backup made by one script is
# restored by the other. The sourcing script sets $EnvFile,
# $InstallationScript and $InstallationThisEdition, and Mint records each
# generated name in $script:InstallationGenerated. No value of a secret is
# ever printed.
# =============================================================================

$script:InstallationGenerated = [System.Collections.Generic.List[string]]::new()
$script:InstallationDataSettings = @(
    'DB_USER', 'DB_NAME', 'WITNESS_DB_NAME',
    'BRUTOR_AUDIT_TRUSTED_KEYS', 'BRUTOR_EVIDENCE_RETIRED_KEYS', 'BRUTOR_LOCAL_WITNESS_PINNED_KEY',
    'INSTALLATION_EDITION', 'INSTALLATION_VERSION'
)
$script:InstallationFirstLabelled = '0.11.36'
$script:InstallationUpgradeFrom = ''
$script:InstallationUpgradeFromVersion = ''
$script:InstallationUpgradeBackup = ''
$script:InstallationUpgradeVolumes = @()
$script:InstallationRelabel = @()
# installation.sh's digest, with single quotes inside: Windows PowerShell 5.1
# does not pass a double quote inside an argument to a program as it is.
$script:InstallationDigest = 'cd /v && { find . -print0 | sort -z | xargs -0 stat -c ''%N %F %a %u %g''; find . -type f -print0 | sort -z | xargs -0 -r sha256sum; } | sha256sum | cut -c1-64'
$script:Utf8NoBom = New-Object System.Text.UTF8Encoding $false

function Stop-Installation([string[]]$lines) {
    Write-Host ('ERROR: ' + $lines[0]) -ForegroundColor Red
    foreach ($line in ($lines | Select-Object -Skip 1)) { Write-Host ('  ' + $line) }
    exit 1
}
function Write-InstallationStep([string]$msg) { Write-Host ''; Write-Host ('Upgrade: ' + $msg) }
function Write-InstallationOK([string]$msg) { Write-Host ('  ok: ' + $msg) }

# The active line's value of KEY in an .env file, quotes removed.
function Get-InstallationValue([string]$path, [string]$key) {
    if (-not (Test-Path -LiteralPath $path)) { return '' }
    foreach ($line in [System.IO.File]::ReadAllLines($path)) {
        if ($line -match ('^' + [regex]::Escape($key) + '=(.*)$')) {
            $value = $Matches[1]
            if ($value -match '^"(.*)"$' -or $value -match "^'(.*)'$") { $value = $Matches[1] }
            return $value
        }
    }
    return ''
}
# KEY=value on the first active line of KEY, or a new line at the end. UTF-8
# without a byte-order mark and LF line ends.
function Set-InstallationValue([string]$path, [string]$key, [string]$value) {
    $lines = [System.Collections.Generic.List[string]]([System.IO.File]::ReadAllLines($path))
    $done = $false
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i].StartsWith($key + '=')) { $lines[$i] = $key + '=' + $value; $done = $true; break }
    }
    if (-not $done) { $lines.Add($key + '=' + $value) }
    [System.IO.File]::WriteAllText($path, (($lines -join "`n") + "`n"), $script:Utf8NoBom)
}

# The fingerprint of an .env's secrets: SHA-256 over the same text as
# installation.sh.
function Get-InstallationFingerprint([string]$path) {
    $text = "brutor-installation-secrets-v1`nDB_PASSWORD=$(Get-InstallationValue $path 'DB_PASSWORD')`nENCRYPTION_KEY=$(Get-InstallationValue $path 'ENCRYPTION_KEY')`n"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($text)) } finally { $sha.Dispose() }
    return -join ($hash | ForEach-Object { $_.ToString('x2') })
}

function Get-InstallationVersionOf([string]$folder) {
    $v = Get-InstallationValue (Join-Path $folder '.env') 'BRUTOR_VERSION'
    if ($v) { return $v }
    $compose = Join-Path $folder 'docker-compose.yml'
    if (Test-Path -LiteralPath $compose) {
        foreach ($line in [System.IO.File]::ReadAllLines($compose)) {
            if ($line -match '\$\{BRUTOR_VERSION:-([0-9][0-9A-Za-z.+-]*)\}') { return $Matches[1] }
        }
    }
    return ''
}
function Get-InstallationEditionOf([string]$folder) {
    $compose = Join-Path $folder 'docker-compose.yml'
    if (-not (Test-Path -LiteralPath $compose)) { return '' }
    $text = [System.IO.File]::ReadAllText($compose)
    if ($text.Contains('brutor-agent-control-enterprise-')) { return 'enterprise' }
    if ($text.Contains('Community Edition')) { return 'community' }
    return ''
}
function Get-InstallationEditionName([string]$edition) {
    switch ($edition) {
        'community' { return 'Community Edition' }
        'enterprise' { return 'Enterprise Edition' }
        default { return 'edition unknown' }
    }
}
# -1, 0 or 1, comparing the dotted numbers; what follows a number is ignored.
function Compare-InstallationVersion([string]$a, [string]$b) {
    $x = @($a -split '\.'); $y = @($b -split '\.')
    for ($i = 0; $i -lt [Math]::Max($x.Count, $y.Count); $i++) {
        $p = 0; $q = 0
        if ($i -lt $x.Count -and $x[$i] -match '^(\d+)') { $p = [int64]$Matches[1] }
        if ($i -lt $y.Count -and $y[$i] -match '^(\d+)') { $q = [int64]$Matches[1] }
        if ($p -lt $q) { return -1 }
        if ($p -gt $q) { return 1 }
    }
    return 0
}

function Get-InstallationProject {
    if (-not (Test-Path (Join-Path (Get-Location) 'docker-compose.yml'))) { return '' }
    foreach ($line in [System.IO.File]::ReadAllLines((Join-Path (Get-Location) 'docker-compose.yml'))) {
        if ($line -match '^name:\s*(\S+)') { return $Matches[1] }
    }
    return ''
}
# The Compose configuration of this folder, every profile included, with the
# fingerprint of the secrets now in .env.
function Get-InstallationConfig {
    $saved = [Environment]::GetEnvironmentVariable('INSTALLATION_SECRETS_FINGERPRINT')
    [Environment]::SetEnvironmentVariable('INSTALLATION_SECRETS_FINGERPRINT', (Get-InstallationFingerprint $EnvFile))
    try {
        $files = @()
        foreach ($file in @('docker-compose.yml', 'docker-compose.mtls.yml')) { if (Test-Path $file) { $files += @('-f', $file) } }
        $config = & docker compose @files --profile '*' config 2>$null
        if ($LASTEXITCODE -ne 0) { Stop-Installation @('docker compose config failed in this folder: it says why.', 'Nothing was started.') }
        return @($config)
    } finally { [Environment]::SetEnvironmentVariable('INSTALLATION_SECRETS_FINGERPRINT', $saved) }
}
# The volumes of this package: objects with Key and Name, read from the
# package's Compose files themselves (installation.sh, installation_volumes).
function Get-InstallationVolumes {
    $project = Get-InstallationProject
    $seen = @{}
    foreach ($file in @('docker-compose.yml', 'docker-compose.mtls.yml')) {
        $path = Join-Path (Get-Location) $file
        if (-not (Test-Path $path)) { continue }
        $entries = New-Object System.Collections.Generic.List[object]
        $inSection = $false; $current = $null
        foreach ($line in [System.IO.File]::ReadAllLines($path)) {
            if ($line -match '^[A-Za-z_][A-Za-z0-9_-]*:') { $inSection = ($line -match '^volumes:'); $current = $null; continue }
            if (-not $inSection) { continue }
            if ($line -match '^  ([^ #][^:]*):') { $current = [pscustomobject]@{ Key = $Matches[1]; Name = '' }; $entries.Add($current); continue }
            if ($null -ne $current -and $line -match '^    name:\s*(\S+)') { $current.Name = $Matches[1].Trim('"').Trim("'") }
        }
        foreach ($entry in $entries) {
            if (-not $entry.Name) { $entry.Name = $project + '_' + $entry.Key }
            if (-not $seen.ContainsKey($entry.Name)) { $seen[$entry.Name] = $true; $entry }
        }
    }
}
# A volume's labels (Id, Edition, Version, Fingerprint, Created), or $null when
# it is not on this machine.
function Get-InstallationLabels([string]$name) {
    # Go's raw strings (backquotes): no double quote inside the argument.
    $format = '{{with .Labels}}{{index . `ai.brutor.installation`}}|{{index . `ai.brutor.edition`}}|{{index . `ai.brutor.version`}}|{{index . `ai.brutor.secrets-fingerprint`}}{{else}}|||{{end}}|{{.CreatedAt}}'
    $out = & docker volume inspect -f $format $name 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $out) { return $null }
    $f = "$out" -split '\|'
    return [pscustomobject]@{ Id = $f[0]; Edition = $f[1]; Version = $f[2]; Fingerprint = $f[3]; Created = ($f[4] -split 'T')[0] }
}

# --- .env ---------------------------------------------------------------------

function Invoke-InstallationFill {
    if (-not (Get-InstallationValue $EnvFile 'INSTALLATION_EDITION')) {
        Set-InstallationValue $EnvFile 'INSTALLATION_EDITION' $InstallationThisEdition
        Write-Host '  generated INSTALLATION_EDITION'
    }
    if (-not (Get-InstallationValue $EnvFile 'INSTALLATION_VERSION')) {
        $version = Get-InstallationVersionOf (Get-Location).Path
        if (-not $version) { Stop-Installation @('The release of this package could not be read (BRUTOR_VERSION).') }
        Set-InstallationValue $EnvFile 'INSTALLATION_VERSION' $version
        Write-Host '  generated INSTALLATION_VERSION'
    }
    $edition = Get-InstallationValue $EnvFile 'INSTALLATION_EDITION'
    if (@('community', 'enterprise') -notcontains $edition) {
        Stop-Installation @("INSTALLATION_EDITION in .env is '$edition': it must be community or enterprise.")
    }
    if ($InstallationThisEdition -eq 'community' -and $edition -eq 'enterprise') {
        Stop-Installation @("This .env is an Enterprise Edition installation's (INSTALLATION_EDITION=enterprise).",
            "The Community Edition does not run the Enterprise Edition's data. Use this .env with the",
            "Enterprise Edition's package, or this package with its own .env. Nothing was started.")
    }
}
function Write-InstallationRecord {
    $fingerprint = Get-InstallationFingerprint $EnvFile
    if ((Get-InstallationValue $EnvFile 'INSTALLATION_SECRETS_FINGERPRINT') -ne $fingerprint) {
        Set-InstallationValue $EnvFile 'INSTALLATION_SECRETS_FINGERPRINT' $fingerprint
        Write-Host '  generated INSTALLATION_SECRETS_FINGERPRINT'
    }
}

# Folders that may hold the installation of the data found (installation.sh,
# installation_folders_of).
function Find-InstallationFolders([string]$id, [string]$fingerprint) {
    $here = (Get-Location).Path
    $found = New-Object System.Collections.Generic.List[string]
    $project = Get-InstallationProject
    foreach ($dir in @(& docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.Label "com.docker.compose.project.working_dir"}}' 2>$null)) {
        if ($dir -and $dir -ne $here -and -not $found.Contains($dir)) { $found.Add($dir) }
    }
    foreach ($dir in @(Get-ChildItem -Directory -LiteralPath (Split-Path -Parent $here) -ErrorAction SilentlyContinue)) {
        $path = $dir.FullName
        $envPath = Join-Path $path '.env'
        if ($path -eq $here -or -not (Test-Path (Join-Path $path 'docker-compose.yml')) -or -not (Test-Path $envPath)) { continue }
        if ($id) {
            if ((Get-InstallationValue $envPath 'BRUTOR_DEPLOYMENT_ID') -ne $id) { continue }
            if ((Get-InstallationFingerprint $envPath) -ne $fingerprint) { continue }
        } else {
            if (Get-InstallationValue $envPath 'INSTALLATION_SECRETS_FINGERPRINT') { continue }
            if (-not (Get-InstallationValue $envPath 'DB_PASSWORD')) { continue }
        }
        if (-not $found.Contains($path)) { $found.Add($path) }
    }
    return @($found | Select-Object -First 3)
}

# --- the check before the start -------------------------------------------------

function Test-Installation {
    $id = Get-InstallationValue $EnvFile 'BRUTOR_DEPLOYMENT_ID'
    $fp = Get-InstallationFingerprint $EnvFile
    $edition = Get-InstallationValue $EnvFile 'INSTALLATION_EDITION'
    $version = Get-InstallationValue $EnvFile 'INSTALLATION_VERSION'
    $foreign = @(); $unlabelled = @(); $rekeyed = @(); $relabel = @(); $enterpriseData = @()
    $found = $null; $unlabelledDate = ''; $rekeyedDate = ''
    foreach ($volume in @(Get-InstallationVolumes)) {
        $labels = Get-InstallationLabels $volume.Name
        if ($null -eq $labels) { continue }
        if (-not $labels.Id) {
            $unlabelled += $volume.Name
            if (-not $unlabelledDate -or $labels.Created -lt $unlabelledDate) { $unlabelledDate = $labels.Created }
        } elseif ($labels.Id -ne $id) {
            $foreign += $volume.Name
            if ($null -eq $found) { $found = $labels } elseif ($labels.Created -lt $found.Created) { $found.Created = $labels.Created }
        } elseif ($labels.Fingerprint -ne $fp) {
            $rekeyed += $volume.Name; $rekeyedDate = $labels.Created
        } elseif ($labels.Edition -ne $edition -or $labels.Version -ne $version) {
            $relabel += $volume.Name; $found = $labels
        }
        if ($InstallationThisEdition -eq 'community' -and $labels.Edition -eq 'enterprise' -and $labels.Id -eq $id) { $enterpriseData += $volume.Name }
    }
    if (($foreign.Count + $unlabelled.Count + $rekeyed.Count + $relabel.Count + $enterpriseData.Count) -eq 0) { return }
    Write-Host ''
    if ($enterpriseData.Count -gt 0) {
        Stop-Installation @("The data on this machine is an Enterprise Edition installation's:", ($enterpriseData -join ' '),
            'The Community Edition does not run it. Start it with the Enterprise Edition''s package.', 'Nothing was started.')
    }
    if ($rekeyed.Count -gt 0) {
        Stop-Installation @("The data on this machine is this installation's ($id, created $rekeyedDate),",
            'but DB_PASSWORD or ENCRYPTION_KEY in .env is not the one it was written with:',
            ('its database would not open. Volumes: ' + ($rekeyed -join ' ')),
            '',
            'Nothing was started and .env was not changed. Choose one:',
            '  - keep the data: put back the .env this installation was started with (or the two',
            '    values; an upgrade''s backup has a copy, upgrade-backups\<time>\old.env), then run',
            "    $InstallationScript again;",
            '  - start fresh: .\docker-cleanup.ps1 DELETES this data for good (the database, the keys,',
            "    the media), then run $InstallationScript again.")
    }
    if ($relabel.Count -gt 0) {
        Stop-Installation @('INSTALLATION_EDITION or INSTALLATION_VERSION in .env is not what this installation''s',
            "volumes say (INSTALLATION_EDITION=$($found.Edition), INSTALLATION_VERSION=$($found.Version): the edition and release it",
            "was first started with, which never change). Put those two lines back and run $InstallationScript again.",
            ('Volumes: ' + ($relabel -join ' ')), 'Nothing was started.')
    }
    $lines = New-Object System.Collections.Generic.List[string]
    $folders = @()
    if ($foreign.Count -gt 0) {
        $folders = @(Find-InstallationFolders $found.Id $found.Fingerprint)
        $lines.Add('The Docker volumes this package uses hold the data of another installation:')
        $foundVersion = $found.Version; if (-not $foundVersion) { $foundVersion = '?' }
        $lines.Add("  $(Get-InstallationEditionName $found.Edition) $foundVersion, installation $($found.Id), created $($found.Created)")
        $lines.Add('  volumes: ' + ($foreign -join ' '))
    }
    if ($unlabelled.Count -gt 0) {
        if ($folders.Count -eq 0) { $folders = @(Find-InstallationFolders '' '') }
        if ($foreign.Count -gt 0) { $lines.Add(''); $lines.Add('and data no installation is named on:') }
        else { $lines.Add("The Docker volumes this package uses hold data no installation is named on, created ${unlabelledDate}:") }
        $lines.Add('  volumes: ' + ($unlabelled -join ' '))
        $lines.Add("  A release before $($script:InstallationFirstLabelled) made them (or they were made by hand): they are")
        $lines.Add('  taken for another installation''s, and this .env''s secrets do not open them.')
    }
    $lines.Add('')
    $lines.Add("This folder's .env is installation $id. Nothing was started; the data was not touched.")
    $lines.Add('Choose one:')
    if ($InstallationThisEdition -eq 'enterprise' -and $null -ne $found -and $found.Edition -eq 'community') {
        $lines.Add('  1. Keep that data and move that Community installation to this Enterprise Edition (the')
        $lines.Add('     same release only; checks and a backup first; README, Community Edition to Enterprise Edition):')
    } else {
        $lines.Add('  1. Keep that data and upgrade it to this release (a backup of it is made first):')
    }
    if ($folders.Count -gt 0) {
        foreach ($f in $folders) { $lines.Add("       $InstallationScript -UpgradeFrom $f") }
        $lines.Add('     (the folder of the package that installation was started from: found on this machine,')
        $lines.Add('     and checked again by the upgrade before it changes anything)')
    } else {
        $lines.Add("       $InstallationScript -UpgradeFrom <the folder of the package it was started from>")
        $lines.Add("     That folder's .env holds the secrets the data was written with.")
    }
    $lines.Add('  2. Start fresh, DELETING that data for good (its database, keys and media):')
    $lines.Add("       .\docker-cleanup.ps1        then $InstallationScript again")
    $lines.Add('  Or leave it as it is: start that installation from its own folder, not this one.')
    Stop-Installation $lines.ToArray()
}

# --- the upgrade: .\docker-start.ps1 -UpgradeFrom <old folder> -----------------

function Get-InstallationVolumeOf([string]$key) {
    foreach ($volume in @(Get-InstallationVolumes)) { if ($volume.Key -eq $key) { return $volume.Name } }
    return ''
}
function Get-InstallationUtilityImage([string]$folder) {
    $compose = Join-Path $folder 'docker-compose.yml'
    if (-not (Test-Path -LiteralPath $compose)) { return '' }
    foreach ($line in [System.IO.File]::ReadAllLines($compose)) {
        if ($line -match '^    image: (postgres:\S+)$') { return $Matches[1] }
    }
    return ''
}
function Get-InstallationDigest([string]$name, [string]$image) {
    return ("$(& docker run --rm --network none -v "${name}:/v:ro" $image sh -c $script:InstallationDigest)").Trim()
}
# psql or pg_dump in the throwaway database's container, as the old .env's
# user with its password, to the container's own address on its network (the
# image trusts loopback; installation.sh says why). The password goes through
# the environment of docker exec, never its arguments.
function Invoke-InstallationPg([string]$container, [string[]]$command) {
    $address = ("$(& docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' $container)").Trim()
    $saved = [Environment]::GetEnvironmentVariable('PGPASSWORD')
    [Environment]::SetEnvironmentVariable('PGPASSWORD', $script:InstallationDbPassword)
    try {
        $out = & docker exec -e PGPASSWORD $container @command -h $address -U $script:InstallationDbUser 2>$null
        return [pscustomobject]@{ Status = $LASTEXITCODE; Out = @($out) }
    } finally { [Environment]::SetEnvironmentVariable('PGPASSWORD', $saved) }
}
function Stop-InstallationDb([string]$container) {
    & docker rm -f $container 2>$null | Out-Null
    & docker network rm $container 2>$null | Out-Null
}
function Write-InstallationSha256Sums([string]$folder) {
    $sums = Get-ChildItem -File $folder | Where-Object { $_.Name -ne 'SHA256SUMS' } | Sort-Object Name |
        ForEach-Object { (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower() + '  ./' + $_.Name }
    [System.IO.File]::WriteAllText((Join-Path $folder 'SHA256SUMS'), (($sums -join "`n") + "`n"), $script:Utf8NoBom)
}
function Test-InstallationSha256Sums([string]$folder) {
    $file = Join-Path $folder 'SHA256SUMS'
    if (-not (Test-Path $file)) { return $false }
    foreach ($line in [System.IO.File]::ReadAllLines($file)) {
        if ($line -notmatch '^([0-9a-f]{64})  \./(.+)$') { continue }
        $path = Join-Path $folder $Matches[2]
        if (-not (Test-Path $path)) { return $false }
        if ((Get-FileHash -Algorithm SHA256 $path).Hash.ToLower() -ne $Matches[1]) { return $false }
    }
    return $true
}

function Invoke-InstallationUpgradePrepare([string]$from) {
    if (-not (Test-Path -PathType Container $from)) { Stop-Installation @("-UpgradeFrom: $from is not a folder.") }
    $script:InstallationUpgradeFrom = (Resolve-Path $from).Path
    $old = $script:InstallationUpgradeFrom
    if ($old -eq (Get-Location).Path) { Stop-Installation @('-UpgradeFrom names this folder: name the folder of the package the installation was started from.') }
    $oldEnv = Join-Path $old '.env'
    if (-not (Test-Path (Join-Path $old 'docker-compose.yml'))) {
        Stop-Installation @("$old has no docker-compose.yml: it is not a package's folder.",
            'A folder upgraded before has docker-compose.yml.upgraded (UPGRADED.txt there says to where).')
    }
    if (-not (Test-Path $oldEnv)) { Stop-Installation @("$oldEnv is missing: the installation's secrets are in it. Nothing was changed.") }

    Write-InstallationStep 'checks'
    $oldEdition = Get-InstallationEditionOf $old
    if ($oldEdition -ne $InstallationThisEdition) {
        $why = 'A Community installation moves here with -UpgradeFrom from the Enterprise package of its own release.'
        if ($InstallationThisEdition -eq 'community') { $why = "The Enterprise Edition's data does not move to the Community Edition." }
        Stop-Installation @("$old is the $(Get-InstallationEditionName $oldEdition)'s package; this one is the $(Get-InstallationEditionName $InstallationThisEdition)'s.",
            "An upgrade keeps the edition. $why", 'Nothing was changed.')
    }
    $script:InstallationUpgradeFromVersion = Get-InstallationVersionOf $old
    $fromVersion = $script:InstallationUpgradeFromVersion
    $newVersion = Get-InstallationVersionOf (Get-Location).Path
    if (-not $fromVersion -or -not $newVersion) { Stop-Installation @("The release of $old or of this package could not be read (BRUTOR_VERSION).") }
    if ((Compare-InstallationVersion $fromVersion $newVersion) -eq 1) {
        Stop-Installation @("The installation in $old runs $fromVersion, a newer release than this package ($newVersion).",
            'A release does not run data a newer one has written, so this is refused. Upgrade it with a',
            "package of $fromVersion or newer. Nothing was changed.")
    }
    Write-InstallationOK "$(Get-InstallationEditionName $oldEdition) $fromVersion -> $newVersion"
    foreach ($name in @('DB_PASSWORD', 'ENCRYPTION_KEY', 'BRUTOR_DEPLOYMENT_ID')) {
        if (-not (Get-InstallationValue $oldEnv $name)) {
            Stop-Installation @("$name is empty in ${oldEnv}: it is a value the installation's data needs. Nothing was changed.")
        }
    }
    $oldId = Get-InstallationValue $oldEnv 'BRUTOR_DEPLOYMENT_ID'
    $oldFp = Get-InstallationFingerprint $oldEnv

    $volumes = @(); $relabel = @(); $labelled = 0
    foreach ($volume in @(Get-InstallationVolumes)) {
        $labels = Get-InstallationLabels $volume.Name
        if ($null -eq $labels) { continue }
        $volumes += $volume.Name
        if (-not $labels.Id) { $relabel += $volume.Key }
        elseif ($labels.Id -ne $oldId -or $labels.Fingerprint -ne $oldFp) {
            $other = ''; if ($labels.Id -eq $oldId) { $other = ', with other secrets' }
            $labelVersion = $labels.Version; if (-not $labelVersion) { $labelVersion = '?' }
            Stop-Installation @("The volume $($volume.Name) is not the data of the installation in ${old}:",
                "it is $(Get-InstallationEditionName $labels.Edition) $labelVersion, installation $($labels.Id), created $($labels.Created)$other.",
                'Name the folder of the package that installation was started from, or start fresh with',
                '.\docker-cleanup.ps1 (it DELETES that data). Nothing was changed.')
        } else { $labelled++ }
    }
    $script:InstallationUpgradeVolumes = $volumes
    $script:InstallationRelabel = $relabel
    $pgVolume = Get-InstallationVolumeOf 'postgres_data'
    & docker volume inspect $pgVolume 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Stop-Installation @("No database is on this machine (the volume $pgVolume): there is nothing to upgrade.",
            "Run $InstallationScript without -UpgradeFrom to start a new installation.")
    }
    if ($relabel.Count -gt 0 -and $labelled -eq 0 -and (Get-InstallationValue $oldEnv 'INSTALLATION_SECRETS_FINGERPRINT')) {
        Stop-Installation @("The data on this machine carries no installation labels, but $old is a release",
            "that labels its volumes: it is not that installation's data. Nothing was changed.")
    }
    Write-InstallationOK "the data on this machine: $($volumes.Count) volumes ($labelled labelled as that installation's, $($relabel.Count) from before the labels)"

    # Nothing may run on the data while it is backed up.
    $project = Get-InstallationProject
    $running = @(& docker ps -a --filter "label=com.docker.compose.project=$project" --format '{{.Label "com.docker.compose.project.working_dir"}}' 2>$null | Where-Object { $_ } | Select-Object -Unique)
    $here = (Get-Location).Path
    $other = $running | Where-Object { $_ -ne $old -and $_ -ne $here } | Select-Object -First 1
    if ($other) {
        Stop-Installation @("Containers of this installation were started from $other, not $old.",
            'Stop them there (docker compose down, without -v) or name that folder. Nothing was changed.')
    }
    if ($running -contains $old) {
        $saved = @{}
        foreach ($name in 'COMPOSE_FILE', 'COMPOSE_PROFILES', 'COMPOSE_PROJECT_NAME') {
            $saved[$name] = [Environment]::GetEnvironmentVariable($name); [Environment]::SetEnvironmentVariable($name, $null)
        }
        Push-Location $old
        try {
            if (Test-Path (Join-Path $old 'spire\runtime\bundle.pem')) { & docker compose --profile spire down --remove-orphans -t 120 2>$null | Out-Null }
            else { & docker compose down --remove-orphans -t 120 2>$null | Out-Null }
        } finally {
            Pop-Location
            foreach ($name in $saved.Keys) { [Environment]::SetEnvironmentVariable($name, $saved[$name]) }
        }
        Write-InstallationOK "the installation in $old is stopped (its data stays)"
    }
    if ($running -contains $here) { & docker compose --profile '*' down --remove-orphans 2>$null | Out-Null }
    foreach ($name in $volumes) {
        $c = @(& docker ps -q --filter "volume=$name") | Select-Object -First 1
        if ($c) { Stop-Installation @("The volume $name is in use by the container $c.", 'Stop it, then run this again. Nothing was changed.') }
    }

    # The backup, in the old folder.
    $util = Get-InstallationUtilityImage $old
    if (-not $util) { $util = Get-InstallationUtilityImage (Get-Location).Path }
    $backup = Join-Path (Join-Path $old 'upgrade-backups') ([DateTime]::UtcNow.ToString('yyyyMMddTHHmmssZ'))
    $script:InstallationUpgradeBackup = $backup
    New-Item -ItemType Directory -Force -Path $backup | Out-Null
    $size = 0
    foreach ($name in $volumes) {
        $du = ("$(& docker run --rm --network none -v "${name}:/v:ro" $util du -sk /v)") -split "\s+"
        $size += [int64]$du[0]
    }
    $drive = (Get-Item $backup).PSDrive
    $free = [int64]((Get-PSDrive $drive.Name).Free / 1024)
    if ($free -le ($size * 2 + 1048576)) {
        Remove-Item -ErrorAction SilentlyContinue $backup
        Stop-Installation @("The backup needs about $([int64]($size * 2 / 1024 + 1024)) MB in $old\upgrade-backups; $([int64]($free / 1024)) MB are free.",
            'Free space there, then run this again. Nothing was changed.')
    }

    Write-InstallationStep "the database opens with $oldEnv, and its backup ($backup)"
    $script:InstallationDbUser = Get-InstallationValue $oldEnv 'DB_USER'; if (-not $script:InstallationDbUser) { $script:InstallationDbUser = 'brutor' }
    $script:InstallationDbPassword = Get-InstallationValue $oldEnv 'DB_PASSWORD'
    $c = "$project-upgrade-$PID"
    & docker network create --internal $c 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-Installation @("A network for the backup's database could not be made. Nothing was changed.") }
    & docker run -d --name $c --network $c -v "${pgVolume}:/var/lib/postgresql/data" $util | Out-Null
    if ($LASTEXITCODE -ne 0) { Stop-InstallationDb $c; Stop-Installation @("The database could not be started for the backup (docker run $util). Nothing was changed.") }
    $tries = 0
    while ($true) {
        & docker exec $c pg_isready -q -h 127.0.0.1 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { break }
        $tries++
        if ($tries -gt 60) { Stop-InstallationDb $c; Stop-Installation @('The database did not start in 60 seconds for the backup. Nothing was changed.') }
        Start-Sleep -Seconds 1
    }
    $check = Invoke-InstallationPg $c @('psql', '-d', 'postgres', '-Atc', 'select 1')
    if ($check.Status -ne 0 -or ("$($check.Out)").Trim() -ne '1') {
        Stop-InstallationDb $c
        Remove-Item -ErrorAction SilentlyContinue $backup
        Stop-Installation @("The database on this machine does not open with DB_USER and DB_PASSWORD of ${oldEnv}:",
            "it is not the data of the installation in $old. Name the folder of the package it",
            'was started from, or start fresh with .\docker-cleanup.ps1 (it DELETES that data). Nothing was changed.')
    }
    Write-InstallationOK "the database opens with that installation's secrets"
    $list = Invoke-InstallationPg $c @('psql', '-d', 'postgres', '-Atc', "select datname from pg_database where datallowconn and not datistemplate and datname <> 'postgres' order by 1")
    $dbs = @($list.Out | Where-Object { $_ })
    foreach ($db in $dbs) {
        # Written inside the container, then copied out: PowerShell 5.1 would
        # re-encode binary standard output.
        $dump = Invoke-InstallationPg $c @('pg_dump', '-Fc', '-f', "/tmp/upgrade-$db.dump", '-d', $db)
        if ($dump.Status -eq 0) { & docker cp "${c}:/tmp/upgrade-$db.dump" (Join-Path $backup "postgres-$db.dump") | Out-Null }
        if ($dump.Status -ne 0 -or $LASTEXITCODE -ne 0) {
            Stop-InstallationDb $c
            Stop-Installation @("pg_dump of the database $db failed. Nothing was changed (the backup so far: $backup).")
        }
    }
    & docker stop $c 2>$null | Out-Null
    Stop-InstallationDb $c
    Write-InstallationOK ('pg_dump of ' + ($dbs -join ', '))
    foreach ($name in $volumes) {
        & docker run --rm --network none -v "${name}:/v:ro" -v "${backup}:/backup" $util tar czf "/backup/volume-$name.tar.gz" -C /v .
        if ($LASTEXITCODE -ne 0) { Stop-Installation @("The archive of the volume $name failed. Nothing was changed (the backup so far: $backup).") }
        $labelLines = @(& docker volume inspect -f '{{range $k, $v := .Labels}}{{$k}}={{$v}}{{println}}{{end}}' $name | Where-Object { $_ })
        [System.IO.File]::WriteAllText((Join-Path $backup "labels-$name.txt"), (($labelLines -join "`n") + "`n"), $script:Utf8NoBom)
        [System.IO.File]::WriteAllText((Join-Path $backup "digest-$name.txt"), ((Get-InstallationDigest $name $util) + "`n"), $script:Utf8NoBom)
    }
    Copy-Item $oldEnv (Join-Path $backup 'old.env')
    Copy-Item $EnvFile (Join-Path $backup 'new.env')
    $manifest = @('kind=upgrade', "edition=$InstallationThisEdition", "from_folder=$old", "from_version=$fromVersion",
        "to_folder=$((Get-Location).Path)", "to_version=$newVersion", "image=$util", ('volumes=' + ($volumes -join ' ')))
    [System.IO.File]::WriteAllText((Join-Path $backup 'manifest.txt'), (($manifest -join "`n") + "`n"), $script:Utf8NoBom)
    Write-InstallationSha256Sums $backup
    Write-InstallationOK 'every volume, both .env files and the database dumps (SHA256SUMS)'
}

function Invoke-InstallationUpgradeCarry {
    $oldEnv = Join-Path $script:InstallationUpgradeFrom '.env'
    Write-InstallationStep "the installation's .env carried here"
    $names = @($script:InstallationGenerated) + $script:InstallationDataSettings + @('BRUTOR_DEPLOYMENT_ID')
    $carried = 0
    foreach ($name in $names) {
        $value = Get-InstallationValue $oldEnv $name
        if (-not $value) { continue }
        Set-InstallationValue $EnvFile $name $value
        $carried++
    }
    if (-not (Get-InstallationValue $oldEnv 'INSTALLATION_EDITION')) { Set-InstallationValue $EnvFile 'INSTALLATION_EDITION' $InstallationThisEdition }
    if (-not (Get-InstallationValue $oldEnv 'INSTALLATION_VERSION')) { Set-InstallationValue $EnvFile 'INSTALLATION_VERSION' $script:InstallationUpgradeFromVersion }
    Set-InstallationValue $EnvFile 'INSTALLATION_SECRETS_FINGERPRINT' (Get-InstallationFingerprint $EnvFile)
    Write-InstallationOK "$carried values (this .env before: $($script:InstallationUpgradeBackup)\new.env)"
    $skip = @($names) + @('BRUTOR_VERSION', 'INSTALLATION_SECRETS_FINGERPRINT')
    $skipped = @()
    foreach ($line in [System.IO.File]::ReadAllLines($oldEnv)) {
        if ($line -notmatch '^([A-Z][A-Z0-9_]*)=') { continue }
        $name = $Matches[1]
        if ($skip -contains $name) { continue }
        if ((Get-InstallationValue $oldEnv $name) -ne (Get-InstallationValue $EnvFile $name)) { $skipped += $name }
    }
    if ($skipped.Count -gt 0) {
        Write-Host '  Not carried, as the old .env sets them otherwise (this package''s values are used; set'
        Write-Host ('  them again here if you changed them there): ' + ($skipped -join ' '))
    }
}

# The volumes from before the labels get them (installation.sh,
# installation_upgrade_relabel).
function Invoke-InstallationUpgradeRelabel {
    if ($script:InstallationRelabel.Count -eq 0) { return }
    $backup = $script:InstallationUpgradeBackup
    Write-InstallationStep "the installation's labels on its volumes"
    $util = (([System.IO.File]::ReadAllLines((Join-Path $backup 'manifest.txt')) | Where-Object { $_.StartsWith('image=') } | Select-Object -First 1)).Substring(6)
    $project = Get-InstallationProject
    $config = Get-InstallationConfig
    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("brutor-relabel-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    $file = Join-Path $tmp 'relabel.yml'
    $text = New-Object System.Collections.Generic.List[string]
    $text.Add("name: $project"); $text.Add('services:'); $text.Add('  relabel:'); $text.Add("    image: $util")
    $text.Add('    network_mode: none'); $text.Add('    volumes:')
    $text.Add('      - type: bind'); $text.Add("        source: '$($backup.Replace("'", "''"))'"); $text.Add('        target: /backup'); $text.Add('        read_only: true')
    foreach ($key in $script:InstallationRelabel) { $text.Add("      - ${key}:/relabel/$key") }
    $inSection = $false
    foreach ($line in $config) {
        if ($line -match '^volumes:') { $inSection = $true; $text.Add($line); continue }
        if ($line -match '^[A-Za-z_]+:') { $inSection = $false }
        if ($inSection) { $text.Add($line) }
    }
    [System.IO.File]::WriteAllText($file, (($text -join "`n") + "`n"), $script:Utf8NoBom)
    $restoreScript = ''
    foreach ($key in $script:InstallationRelabel) {
        $name = Get-InstallationVolumeOf $key
        & docker volume rm $name 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) {
            Stop-Installation @("The volume $name could not be removed to be made again with its labels.",
                "Nothing was lost: its data is in $backup. Run this again.")
        }
        $restoreScript += " tar xzf /backup/volume-$name.tar.gz -C /relabel/$key || exit 1;"
    }
    & docker compose -f $file --project-directory $tmp run --rm --no-deps -T --entrypoint sh relabel -c $restoreScript | Out-Null
    $status = $LASTEXITCODE
    Remove-Item -Recurse -Force $tmp
    if ($status -ne 0) {
        Stop-Installation @('The volumes could not be filled again from the backup.',
            "Put the installation back as it was: $InstallationScript -RestoreFrom $backup")
    }
    foreach ($key in $script:InstallationRelabel) {
        $name = Get-InstallationVolumeOf $key
        $want = ([System.IO.File]::ReadAllText((Join-Path $backup "digest-$name.txt"))).Trim()
        if ((Get-InstallationDigest $name $util) -ne $want) {
            Stop-Installation @("The volume $name is not what its archive holds after it was made again.",
                "Put the installation back as it was: $InstallationScript -RestoreFrom $backup")
        }
    }
    Write-InstallationOK "$($script:InstallationRelabel.Count) volumes labelled, each the same as before (compared file by file)"
}

# Before the start: where the way back is, should the start not finish.
function Write-InstallationWayBack {
    if (-not $script:InstallationUpgradeBackup) { return }
    Write-Host ''
    Write-Host "Should the start not finish, the installation as it was before the upgrade is in $($script:InstallationUpgradeBackup):"
    Write-Host "  $InstallationScript -RestoreFrom $($script:InstallationUpgradeBackup)"
    Write-Host "puts it back (its volumes, this .env, the old folder), then start it in $($script:InstallationUpgradeFrom)."
}

function Complete-InstallationUpgrade {
    $old = $script:InstallationUpgradeFrom
    $backup = $script:InstallationUpgradeBackup
    $newVersion = Get-InstallationVersionOf (Get-Location).Path
    Move-Item (Join-Path $old 'docker-compose.yml') (Join-Path $old 'docker-compose.yml.upgraded')
    $note = @(
        "This installation was upgraded from $($script:InstallationUpgradeFromVersion) to $newVersion on $([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')).",
        "It now runs from $((Get-Location).Path), on the same Docker volumes: a Compose command in this",
        'folder would act on its data, so docker-compose.yml is renamed docker-compose.yml.upgraded.',
        '',
        'The backup made before the upgrade, and the way back:',
        "  $backup",
        "  cd $((Get-Location).Path); $InstallationScript -RestoreFrom $backup"
    )
    [System.IO.File]::WriteAllText((Join-Path $old 'UPGRADED.txt'), (($note -join "`n") + "`n"), $script:Utf8NoBom)
    Write-Host ''
    Write-Host "Upgraded: $(Get-InstallationEditionName $InstallationThisEdition) $($script:InstallationUpgradeFromVersion) -> $newVersion"
    Write-Host "  The backup made before it: $backup"
    Write-Host '    (pg_dump of each database, an archive of every volume, both .env files)'
    Write-Host "  The way back:              $InstallationScript -RestoreFrom $backup"
    Write-Host "  The old folder is retired: $old\UPGRADED.txt"
}

# --- the way back: .\docker-start.ps1 -RestoreFrom <backup> --------------------

function Restore-InstallationVolume([string]$backup, [string]$name, [string]$util) {
    $arguments = @()
    $labelsFile = Join-Path $backup "labels-$name.txt"
    if (Test-Path $labelsFile) {
        foreach ($line in [System.IO.File]::ReadAllLines($labelsFile)) { if ($line) { $arguments += @('--label', $line) } }
    }
    & docker volume inspect $name 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) {
        & docker volume rm $name 2>$null | Out-Null
        if ($LASTEXITCODE -ne 0) { Stop-Installation @("The volume $name could not be removed (in use?): it is not restored.") }
    }
    & docker volume create @arguments $name | Out-Null
    & docker run --rm --network none -v "${name}:/v" -v "${backup}:/backup:ro" $util sh -c "tar xzf /backup/volume-$name.tar.gz -C /v"
    if ($LASTEXITCODE -ne 0) { Stop-Installation @("The volume $name was not restored.") }
    $digestFile = Join-Path $backup "digest-$name.txt"
    if ((Test-Path $digestFile) -and (Get-InstallationDigest $name $util) -ne ([System.IO.File]::ReadAllText($digestFile)).Trim()) {
        Stop-Installation @("The volume $name is not what its archive holds after the restore.")
    }
}

function Restore-Installation([string]$backup) {
    if (-not (Test-Path (Join-Path $backup 'manifest.txt'))) { Stop-Installation @("$backup is not a backup of an upgrade (no manifest.txt).") }
    $backup = (Resolve-Path $backup).Path
    if (-not (Test-InstallationSha256Sums $backup)) { Stop-Installation @("The backup in $backup does not match its SHA256SUMS: it is not restored.") }
    $manifest = [System.IO.File]::ReadAllLines((Join-Path $backup 'manifest.txt'))
    $field = { param($name) ($manifest | Where-Object { $_.StartsWith("$name=") } | Select-Object -First 1).Substring($name.Length + 1) }
    $from = & $field 'from_folder'
    $to = & $field 'to_folder'
    $util = & $field 'image'
    if ($to -ne (Get-Location).Path) { Stop-Installation @("The upgrade of $backup was to ${to}: run this there.") }
    Write-InstallationStep "back to the installation of $from, as it was before the upgrade ($backup)"
    & docker compose --profile '*' down --remove-orphans 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { & docker compose down --remove-orphans 2>$null | Out-Null }
    foreach ($name in ((& $field 'volumes') -split ' ')) {
        if ($name) { Restore-InstallationVolume $backup $name $util }
    }
    Write-InstallationOK 'every volume is as it was before the upgrade (compared file by file)'
    Copy-Item -Force (Join-Path $backup 'new.env') $EnvFile
    Write-InstallationOK 'this .env is as it was before the upgrade'
    $upgraded = Join-Path $from 'docker-compose.yml.upgraded'
    if (Test-Path $upgraded) {
        Move-Item $upgraded (Join-Path $from 'docker-compose.yml')
        Remove-Item -ErrorAction SilentlyContinue (Join-Path $from 'UPGRADED.txt')
    }
    Write-InstallationOK "the old folder is in use again: $from"
    Write-Host ''
    Write-Host "Start the installation there:  cd $from; docker compose up -d"
}
