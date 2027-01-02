# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# The cloud IP ranges, for the start script of a package (dot-sourced, not
# run): the same steps as scripts/cloud-ip-ranges.sh. The Community and the
# Enterprise package carry this same file, but for its licence lines: each
# download is one folder. It works from the package folder; its caller sets
#   $CloudRangesScript   how a reader runs the start script (.\docker-start.ps1)
#   $CloudRangesBinary   the gateway's binary in its image
#   $CloudRanges         $false with -NoCloudRanges
#   $CloudRangesRefreshOnly  $true with -RefreshCloudRanges
#   $CloudRangesAzureFile    the path given to -AzureFile, or ''
#   $CloudRangesInvokedFrom  where a relative -AzureFile is read from
#
# The gateway labels a client address "cloud" when it is inside a range a
# cloud provider publishes (identity findings only; never used to allow or
# refuse a call). No range file is shipped: each is downloaded here, under
# its provider's terms, by the gateway's own fetch (the cloud-ip-ranges
# service of docker-compose.yml), which keeps a file already there when its
# new one cannot be fetched or does not check. Docker Desktop gives the
# files to the folder's owner.
#
# The service has a read-only root, and Compose gives a read-only service no
# secret but a file of the host. So the egress proxy's credentials, when
# there are any, reach the download as a file of their own: made for the one
# run (readable by you only), mounted read-only where the gateway reads them,
# and removed when the run ends. A run that fails leaves the project as it
# found it: the one-shot containers, volumes and networks it created are
# removed.

$CloudRangesDir = 'cloud-ip-ranges'
# Where the gateway reads the proxy's credentials (BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE
# of the service in docker-compose.yml).
$CloudRangesCredentialsInContainer = '/run/secrets/brutor-proxy-credentials'

function CloudRangesFail([string]$message) { Write-Host "ERROR: $message" -ForegroundColor Red; exit 1 }

# Refuses a combination that cannot be meant, and finds the Azure file.
function Test-CloudRangesOptions {
    if (-not $script:CloudRanges -and $script:CloudRangesRefreshOnly) { CloudRangesFail '-NoCloudRanges and -RefreshCloudRanges cannot be combined' }
    if (-not $script:CloudRanges -and $script:CloudRangesAzureFile) { CloudRangesFail '-NoCloudRanges and -AzureFile cannot be combined: the Azure file is read by the download' }
    if (-not $script:CloudRangesAzureFile) { return }
    $file = $script:CloudRangesAzureFile
    if (-not [System.IO.Path]::IsPathRooted($file)) { $file = Join-Path $script:CloudRangesInvokedFrom $file }
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { CloudRangesFail "-AzureFile: $file is not a file" }
    $script:CloudRangesAzureFile = (Resolve-Path -LiteralPath $file).ProviderPath
}

function Write-CloudRangesSources {
    $azure = 'only a Service Tags file you downloaded yourself (-AzureFile <path>)'
    if ($script:CloudRangesAzureFile) { $azure = "the Service Tags file you gave: $($script:CloudRangesAzureFile)" }
    Write-Host 'Cloud IP ranges: downloading the IP ranges the cloud providers publish into'
    Write-Host "$CloudRangesDir\, so that the gateway can label a client address `"cloud`" (identity"
    Write-Host 'findings only; never used to allow or refuse a call):'
    Write-Host '  AWS     https://ip-ranges.amazonaws.com/ip-ranges.json'
    Write-Host '  Google  https://www.gstatic.com/ipranges/cloud.json'
    Write-Host "  Azure   $azure"
    Write-Host "Each file is published by its provider under the provider's own terms, which"
    Write-Host "apply to this download. $($script:CloudRangesScript) -NoCloudRanges starts without it."
}

# docker compose for the steps below. With the mTLS override in COMPOSE_FILE
# the project is whole only with the spire profile (the gateway depends on a
# service of it): without it Compose refuses every command.
function Invoke-CloudRangesCompose {
    $flags = @()
    if ("$env:COMPOSE_FILE" -match '(^|[;:])docker-compose\.mtls\.yml([;:]|$)') { $flags = @('--profile', 'spire') }
    & docker compose @flags @args
}

# The egress proxy's credentials as a file for the run, when there are any:
# its path, '' when there are none, $null when Compose cannot say. The value
# is the one Compose substitutes (the shell's variable, else the line in
# .env), read from Compose itself and never printed. The file is in the
# package folder, which Docker can always mount (the stack mounts
# cloud-ip-ranges\ from it), and only you can read it.
function New-CloudRangesCredentialsFile {
    $environment = @(Invoke-CloudRangesCompose config --environment)
    if ($LASTEXITCODE -ne 0) {
        Write-Host 'ERROR: Docker Compose could not say whether the egress proxy has credentials (above).' -ForegroundColor Red
        return $null
    }
    $name = 'BRUTOR_OUTBOUND_PROXY_CREDENTIALS='
    $line = $environment | Where-Object { $_.StartsWith($name) } | Select-Object -First 1
    if (-not $line -or $line.Length -eq $name.Length) { return '' }
    $file = Join-Path (Get-Location).ProviderPath ('.cloud-ip-ranges-proxy-credentials.' + [System.Guid]::NewGuid().ToString('N'))
    New-Item -ItemType File -Path $file | Out-Null
    if ($env:OS -eq 'Windows_NT') {
        # Yours alone: no inherited access, full control for you.
        $acl = New-Object System.Security.AccessControl.FileSecurity
        $acl.SetAccessRuleProtection($true, $false)
        $you = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($you, 'FullControl', 'Allow')))
        Set-Acl -LiteralPath $file -AclObject $acl
    }
    else {
        & chmod 600 $file
    }
    [System.IO.File]::WriteAllText($file, $line.Substring($name.Length), (New-Object System.Text.UTF8Encoding $false))
    return $file
}

# What the project has: 'container <id>', 'volume <name>' and 'network <name>'
# lines, or $null when Docker cannot say (and then nothing is removed).
function Get-CloudRangesProjectState {
    $config = @(Invoke-CloudRangesCompose config --no-interpolate)
    if ($LASTEXITCODE -ne 0) { return $null }
    $project = $config | Where-Object { $_.StartsWith('name: ') } | Select-Object -First 1
    if (-not $project -or $project.Length -eq 6) { return $null }
    $project = $project.Substring(6)
    $containers = @(Invoke-CloudRangesCompose --profile cloud-ip-ranges ps -a -q)
    if ($LASTEXITCODE -ne 0) { return $null }
    $volumes = @(docker volume ls -q --filter "label=com.docker.compose.project=$project")
    if ($LASTEXITCODE -ne 0) { return $null }
    $networks = @(docker network ls --format '{{.Name}}' --filter "label=com.docker.compose.project=$project")
    if ($LASTEXITCODE -ne 0) { return $null }
    $state = @()
    $state += @($containers | Where-Object { $_ } | ForEach-Object { "container $_" })
    $state += @($volumes | Where-Object { $_ } | ForEach-Object { "volume $_" })
    $state += @($networks | Where-Object { $_ } | ForEach-Object { "network $_" })
    return ,$state
}

# After a failed run: removes what it created, what the project has now and
# did not have before ($before).
function Remove-CloudRangesLeftovers($before) {
    $after = Get-CloudRangesProjectState
    if ($null -eq $after) { return }
    $removed = 0
    foreach ($kind in 'container', 'volume', 'network') {
        foreach ($line in $after) {
            if ($before -contains $line -or -not $line.StartsWith("$kind ")) { continue }
            $name = $line.Substring($kind.Length + 1)
            switch ($kind) {
                'container' { docker rm -f $name | Out-Null }
                'volume' { docker volume rm $name | Out-Null }
                'network' { docker network rm $name | Out-Null }
            }
            if ($LASTEXITCODE -eq 0) { $removed++ }
        }
    }
    if ($removed -gt 0) { Write-Host "  removed what the failed download had created ($removed containers, volumes and networks)" -ForegroundColor Yellow }
}

function Invoke-CloudRangesFetch {
    New-Item -ItemType Directory -Force -Path $CloudRangesDir | Out-Null
    $mount = @()
    $command = @()
    if ($script:CloudRangesAzureFile) {
        $mount = @('-v', "$($script:CloudRangesAzureFile):/run/brutor/azure-service-tags.json:ro")
        $command = @($script:CloudRangesBinary, '--fetch-cloud-ip-ranges', '/etc/brutor/cloud-ip-ranges', '--azure-file', '/run/brutor/azure-service-tags.json')
    }
    $credentials = New-CloudRangesCredentialsFile
    if ($null -eq $credentials) { return $false }
    if ($credentials) { $mount += @('-v', "$($credentials):$($CloudRangesCredentialsInContainer):ro") }
    $before = Get-CloudRangesProjectState
    $ok = $false
    try {
        # Out-Host: what the download prints is shown, not returned with the result.
        Invoke-CloudRangesCompose --profile cloud-ip-ranges run --rm @mount cloud-ip-ranges @command | Out-Host
        $ok = ($LASTEXITCODE -eq 0)
    }
    finally {
        # However the run ends, Ctrl+C included.
        if ($credentials) { Remove-Item -LiteralPath $credentials -Force -ErrorAction SilentlyContinue }
    }
    if (-not $ok -and $null -ne $before) { Remove-CloudRangesLeftovers $before }
    return $ok
}

# The gateway reports ranges older than 30 days as stale; so does this.
function Write-CloudRangesStaleness {
    $provenance = Join-Path $CloudRangesDir 'PROVENANCE.json'
    if ((Test-Path -LiteralPath $provenance) -and ((Get-Item -LiteralPath $provenance).LastWriteTime -lt (Get-Date).AddDays(-30))) {
        Write-Host "WARNING: the cloud IP ranges are more than 30 days old ($CloudRangesDir\PROVENANCE.json)." -ForegroundColor Yellow
        Write-Host "         Download them again: $($script:CloudRangesScript) -RefreshCloudRanges" -ForegroundColor Yellow
    }
}

# The step, before the stack starts. With -RefreshCloudRanges it is the
# whole run: it ends the script, with 1 when the download failed.
function Invoke-CloudRangesStep {
    if ($script:CloudRanges) {
        Write-CloudRangesSources
        if (Invoke-CloudRangesFetch) { Write-Host "  the cloud IP ranges are in $CloudRangesDir\" }
        elseif ($script:CloudRangesRefreshOnly) {
            Write-CloudRangesStaleness
            CloudRangesFail "the cloud IP ranges were not downloaded (above); the files already in $CloudRangesDir\ stay as they were."
        }
        else {
            Write-Host 'WARNING: the cloud IP ranges were not downloaded (above). The gateway starts with the' -ForegroundColor Yellow
            Write-Host "         files already in $CloudRangesDir\, or without the cloud label when there are none." -ForegroundColor Yellow
            Write-Host "         Try again once it is running: $($script:CloudRangesScript) -RefreshCloudRanges" -ForegroundColor Yellow
        }
    }
    else {
        Write-Host 'Cloud IP ranges: not downloaded (-NoCloudRanges); no address is labelled cloud unless'
        Write-Host "$CloudRangesDir\ holds the files of an earlier download."
    }
    Write-CloudRangesStaleness
    if ($script:CloudRangesRefreshOnly) {
        Write-Host 'Done. The running gateway reads the new files within ten minutes; nothing else was started.'
        exit 0
    }
}
