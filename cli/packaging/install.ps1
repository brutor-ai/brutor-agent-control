# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

<#
.SYNOPSIS
    The Brutor CLI installer for Windows (x64 and ARM64).

.DESCRIPTION
    irm https://github.com/brutor-ai/brutor-agent-control/releases/latest/download/install.ps1 | iex
    .\install.ps1                      beside a release's files (the download package's cli\)
    .\install.ps1 -Version 0.11.32     a given release from GitHub

    Nothing is installed that was not verified first, in this order:

      1. The signature. SHA256SUMS and the archive each carry a Sigstore
         bundle (<file>.sigstore.json). cosign verifies both against ONE
         identity: the release workflow of the public repository at the tag
         of the version being installed,
           https://github.com/brutor-ai/brutor-agent-control/.github/workflows/cli-publish.yml@refs/tags/v<version>
         (the Enterprise build: cli-enterprise-publish.yml of the Enterprise
         repository), issued by GitHub's OIDC issuer. Without cosign on PATH
         the installer fetches the cosign release it pins and checks it
         against the sha256 written below before it runs it.
      2. The checksum. The archive's SHA-256 is the one line SHA256SUMS has
         for it.
      3. The archive. Exactly the entries a release archive has, none that
         leaves its folder; brutor.exe must report the version being
         installed. An Authenticode signature on brutor.exe must be valid: a
         release that is not platform-signed carries none, and the installer
         says so (its bytes are the ones the Sigstore signature and the
         checksum above verified); any other signature state is refused.

    -Verify provenance also requires the archive's SLSA build provenance:
    the Community build's GitHub attestation (gh attestation verify, gh
    signed in), the Enterprise build's cosign attestation
    (<archive>.provenance.sigstore.json, cosign verify-blob-attestation
    against the same identity; its private repository cannot use GitHub's
    artifact attestations). -Verify checksum skips the
    signature on request and says so. There is no mode that installs
    unverified bytes. The verified copy in a private temporary folder is the
    one installed.

.PARAMETER Version
    The release to install (0.11.32 or v0.11.32). Default: the release beside
    this script, else the latest.
.PARAMETER From
    A folder holding a release's files. Default: this script's folder when
    SHA256SUMS is there.
.PARAMETER Dir
    Where to put brutor.exe. Default: %LOCALAPPDATA%\Programs\Brutor (no
    elevation), added to the user PATH.
.PARAMETER Edition
    community (default) or enterprise.
.PARAMETER Verify
    signature (default), provenance or checksum.
.PARAMETER Cosign
    The cosign to verify with. Default: cosign on PATH, else the pinned
    release, fetched and checked by SHA-256.
.PARAMETER TrustedRoot
    A Sigstore trusted root (cosign --trusted-root), for a host that cannot
    reach Sigstore's TUF repository.
#>
[CmdletBinding()]
param(
    [string]$Version = '',
    [string]$From = '',
    [string]$Dir = $(if ($env:BRUTOR_INSTALL_DIR) { $env:BRUTOR_INSTALL_DIR } else { '' }),
    [ValidateSet('community', 'enterprise')]
    [string]$Edition = 'community',
    [string]$Verify = $(if ($env:BRUTOR_INSTALL_VERIFY) { $env:BRUTOR_INSTALL_VERIFY } else { 'signature' }),
    [string]$Cosign = $(if ($env:BRUTOR_INSTALL_COSIGN) { $env:BRUTOR_INSTALL_COSIGN } else { '' }),
    [string]$TrustedRoot = ''
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12 -bor [Net.ServicePointManager]::SecurityProtocol

$OidcIssuer = 'https://token.actions.githubusercontent.com'
$CosignVersion = 'v3.1.4'
# cosign-windows-amd64.exe of that release (cosign_checksums.txt); ARM64
# Windows runs it under x64 emulation.
$CosignSha256 = 'cbe953787074611f1334cbf37dc1cf953995bb8c45398eb4fc7bb781d29c1f2a'

# Run as a file, a refusal exits with its code; piped into iex, it throws, so
# the refusal does not close the caller's shell.
function Stop-Install([string]$Message, [int]$Code = 1) {
    [Console]::Error.WriteLine("ERROR: $Message")
    if ($PSCommandPath) { exit $Code }
    throw 'Brutor CLI installation refused'
}
function Write-Note([string]$Message) { [Console]::Error.WriteLine($Message) }

if ($Verify -notin 'signature', 'provenance', 'checksum') {
    Stop-Install "-Verify must be signature, provenance or checksum (got '$Verify')" 2
}
if ($Edition -eq 'community') {
    $Repo = 'brutor-ai/brutor-agent-control'; $Workflow = 'cli-publish.yml'; $Prefix = 'brutor'
} else {
    $Repo = 'brutor-ai/brutor-agent-control-enterprise'; $Workflow = 'cli-enterprise-publish.yml'; $Prefix = 'brutor-enterprise'
}
$Semver = '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'
$Version = $Version -replace '^v', ''
if ($Version -and $Version -ne 'latest' -and $Version -notmatch $Semver) {
    Stop-Install "-Version must be a release version such as 0.11.32 (got '$Version')" 2
}
if ($TrustedRoot -and -not (Test-Path -LiteralPath $TrustedRoot -PathType Leaf)) {
    Stop-Install "-TrustedRoot: no file $TrustedRoot" 2
}

# ── The machine ─────────────────────────────────────────────────────────────
$machine = if ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
switch ($machine) {
    'AMD64' { $Target = 'windows-x64' }
    'ARM64' { $Target = 'windows-arm64' }
    default { Stop-Install "unsupported architecture '$machine'" }
}

function Get-Sha256([string]$Path) { (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant() }

# Run a native tool, capturing its exit code and output. Windows PowerShell 5.1
# turns a native tool's stderr into an error under 'Stop'; relax it for the call.
function Invoke-Native([string]$Exe, [string[]]$Arguments) {
    $saved = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $Exe @Arguments 2>&1 | ForEach-Object { "$_" }
        return [pscustomobject]@{ Code = $LASTEXITCODE; Output = @($output) }
    } finally {
        $ErrorActionPreference = $saved
    }
}

function Get-Remote([string]$Url, [string]$Path) {
    if ($Url -notmatch '^https://') { Stop-Install "refusing a download that is not HTTPS: $Url" }
    try {
        $ProgressPreference = 'SilentlyContinue'
        Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Path
    } catch {
        Stop-Install "download failed: $Url ($($_.Exception.Message))"
    }
}

$work = Join-Path ([IO.Path]::GetTempPath()) ('brutor-install-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
try {
    # ── Where the release comes from ────────────────────────────────────────
    $scriptDir = if ($PSCommandPath) { Split-Path -Parent $PSCommandPath } else { '' }
    if (-not $From -and -not $Version -and $scriptDir -and (Test-Path -LiteralPath (Join-Path $scriptDir 'SHA256SUMS'))) {
        $From = $scriptDir
    }
    $sums = Join-Path $work 'SHA256SUMS'

    function Get-ReleaseFile([string]$Name) {
        $dest = Join-Path $work $Name
        if ($From) {
            $src = Join-Path $From $Name
            if (-not (Test-Path -LiteralPath $src -PathType Leaf)) { return $false }
            Copy-Item -LiteralPath $src -Destination $dest
        } else {
            Get-Remote "$script:Base/$Name" $dest
        }
        return $true
    }

    # One line is "<64 hex>  <name>" and nothing else: a malformed line refuses the list.
    function Read-Sums {
        $lines = @([IO.File]::ReadAllText($sums) -split "`n" | Where-Object { $_ -ne '' })
        if ($lines.Count -eq 0) { Stop-Install 'SHA256SUMS is empty: refusing' }
        foreach ($l in $lines) {
            if ($l -cnotmatch '^[0-9a-f]{64}  [A-Za-z0-9][A-Za-z0-9._+-]*$') {
                Stop-Install "SHA256SUMS is not a checksum list (line '$l'): refusing"
            }
        }
        return , $lines
    }

    if ($From) {
        if (-not (Test-Path -LiteralPath $From -PathType Container)) { Stop-Install "-From: no folder $From" }
        if (-not (Get-ReleaseFile 'SHA256SUMS')) { Stop-Install "no SHA256SUMS in ${From}: every release has one, refusing to install" }
        $lines = Read-Sums
        if (-not $Version -or $Version -eq 'latest') {
            $pre = "$Prefix-"; $suf = "-$Target.zip"
            $versions = @($lines | ForEach-Object { $_.Substring(66) } |
                Where-Object { $_.StartsWith($pre, 'Ordinal') -and $_.EndsWith($suf, 'Ordinal') } |
                ForEach-Object { $_.Substring($pre.Length, $_.Length - $pre.Length - $suf.Length) } |
                Where-Object { $_ -cmatch $Semver } | Sort-Object -Unique)
            # (brutor-<version>-…: a name of the other edition, brutor-enterprise-…, is no version)
            if ($versions.Count -ne 1) { Stop-Install "$From holds $($versions.Count) $Edition releases for $Target (pass -Version): refusing" }
            $Version = $versions[0]
        }
    } else {
        $script:Base = "https://github.com/$Repo/releases"
        if (-not $Version -or $Version -eq 'latest') {
            try {
                $r = Invoke-WebRequest -UseBasicParsing -Uri "$script:Base/latest" -Method Head
                $final = if ($r.BaseResponse.ResponseUri) { $r.BaseResponse.ResponseUri.AbsoluteUri } else { $r.BaseResponse.RequestMessage.RequestUri.AbsoluteUri }
            } catch { Stop-Install "cannot resolve the latest release of $Repo" }
            $Version = ($final -replace '^.*/tag/v', '')
            if ($Version -notmatch $Semver) { Stop-Install "the latest release of $Repo is not a version tag ($final)" }
        }
        $script:Base = "$script:Base/download/v$Version"
        [void](Get-ReleaseFile 'SHA256SUMS')
        $lines = Read-Sums
    }

    $archive = "$Prefix-$Version-$Target.zip"
    $top = "$Prefix-$Version-$Target"
    $identity = "https://github.com/$Repo/.github/workflows/$Workflow@refs/tags/v$Version"
    if (-not (Get-ReleaseFile $archive)) { Stop-Install "no $archive in $From (this machine is $Target): refusing" }
    Write-Note "Brutor CLI $Version ($Edition, $Target)"

    # ── 1. The signature ────────────────────────────────────────────────────
    if ($Verify -eq 'checksum') {
        Write-Note ''
        Write-Note '  WARNING: -Verify checksum: the signature is NOT verified, on request.'
        Write-Note '  The checksum proves the download is whole, not who built it: whoever can'
        Write-Note '  replace the archive can replace SHA256SUMS too.'
        Write-Note ''
    } else {
        foreach ($f in 'SHA256SUMS', $archive) {
            if (-not (Get-ReleaseFile "$f.sigstore.json")) { Stop-Install "$f.sigstore.json is missing: every release signs every file, refusing" }
        }
        if ($Cosign) {
            if (-not (Test-Path -LiteralPath $Cosign -PathType Leaf)) { Stop-Install "-Cosign: no file $Cosign" }
        } elseif (Get-Command cosign -ErrorAction SilentlyContinue) {
            $Cosign = (Get-Command cosign).Source
        } else {
            Write-Note "cosign is not installed: fetching cosign $CosignVersion (windows-amd64), checked by its sha256"
            $Cosign = Join-Path $work 'cosign.exe'
            Get-Remote "https://github.com/sigstore/cosign/releases/download/$CosignVersion/cosign-windows-amd64.exe" $Cosign
            if ((Get-Sha256 $Cosign) -ne $CosignSha256) { Stop-Install "the downloaded cosign is not cosign $CosignVersion (sha256 mismatch): refusing" }
        }
        foreach ($f in 'SHA256SUMS', $archive) {
            $a = @('verify-blob', '--bundle', (Join-Path $work "$f.sigstore.json"),
                '--certificate-identity', $identity, '--certificate-oidc-issuer', $OidcIssuer)
            if ($TrustedRoot) { $a += @('--trusted-root', $TrustedRoot) }
            $r = Invoke-Native $Cosign ($a + @((Join-Path $work $f)))
            if ($r.Code -ne 0) {
                $r.Output | ForEach-Object { Write-Note "    $_" }
                Stop-Install "SIGNATURE VERIFICATION FAILED for ${f}: it was not signed by $identity. Refusing to install."
            }
        }
        Write-Note "OK  signature: $identity"
    }

    if ($Verify -eq 'provenance' -and $Edition -eq 'enterprise') {
        if (-not (Get-ReleaseFile "$archive.provenance.sigstore.json")) {
            Stop-Install "$archive.provenance.sigstore.json is missing: the Enterprise release attests every file, refusing"
        }
        $a = @('verify-blob-attestation', '--bundle', (Join-Path $work "$archive.provenance.sigstore.json"),
            '--type', 'slsaprovenance1', '--certificate-identity', $identity, '--certificate-oidc-issuer', $OidcIssuer)
        if ($TrustedRoot) { $a += @('--trusted-root', $TrustedRoot) }
        $r = Invoke-Native $Cosign ($a + @((Join-Path $work $archive)))
        if ($r.Code -ne 0) {
            $r.Output | ForEach-Object { Write-Note "    $_" }
            Stop-Install "PROVENANCE VERIFICATION FAILED for ${archive}: it was not attested by $identity. Refusing to install."
        }
        Write-Note "OK  provenance: SLSA build provenance attested by $identity"
    } elseif ($Verify -eq 'provenance') {
        if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { Stop-Install '-Verify provenance needs gh (https://cli.github.com), signed in' }
        $r = Invoke-Native 'gh' @('attestation', 'verify', (Join-Path $work $archive), '--repo', $Repo,
            '--signer-workflow', "$Repo/.github/workflows/$Workflow", '--source-ref', "refs/tags/v$Version",
            '--cert-oidc-issuer', $OidcIssuer, '--deny-self-hosted-runners')
        if ($r.Code -ne 0) {
            $r.Output | ForEach-Object { Write-Note "    $_" }
            Stop-Install "PROVENANCE VERIFICATION FAILED for ${archive}: refusing to install."
        }
        Write-Note "OK  provenance: SLSA build provenance of $Repo's $Workflow at v$Version"
    }

    # ── 2. The checksum ─────────────────────────────────────────────────────
    $entries = @($lines | Where-Object { $_.Substring(66) -ceq $archive })
    if ($entries.Count -ne 1) { Stop-Install "SHA256SUMS has $($entries.Count) lines for $archive (expected 1): refusing" }
    $expected = $entries[0].Substring(0, 64)
    $actual = Get-Sha256 (Join-Path $work $archive)
    if ($actual -ne $expected) {
        Stop-Install "CHECKSUM MISMATCH for ${archive}: expected $expected, got $actual. The file is corrupt or was tampered with: refusing."
    }
    Write-Note "OK  checksum: $archive sha256 $actual"

    # ── 3. The archive ──────────────────────────────────────────────────────
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $allowed = @("$top/", "$top/brutor.exe", "$top/LICENSE", "$top/NOTICE", "$top/THIRD_PARTY_LICENSES")
    $candidate = Join-Path $work 'brutor.exe'
    $zip = [IO.Compression.ZipFile]::OpenRead((Join-Path $work $archive))
    try {
        foreach ($e in $zip.Entries) {
            if ($allowed -cnotcontains $e.FullName) { Stop-Install "$archive holds an unexpected entry '$($e.FullName)': refusing" }
        }
        $exe = @($zip.Entries | Where-Object { $_.FullName -ceq "$top/brutor.exe" })
        if ($exe.Count -ne 1) { Stop-Install "$archive holds no $top/brutor.exe: refusing" }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($exe[0], $candidate)
    } finally {
        $zip.Dispose()
    }
    # Authenticode is the platform signature, beside the Sigstore one: valid
    # when the release is platform-signed, absent when it is not.
    $sig = Get-AuthenticodeSignature -LiteralPath $candidate
    switch ($sig.Status) {
        'Valid' { Write-Note "OK  Authenticode: $($sig.SignerCertificate.Subject)" }
        'NotSigned' {
            Write-Note 'NOTE brutor.exe is not Authenticode-signed: this release is not platform-signed. The Sigstore signature and the checksum above are what verify it.'
        }
        default { Stop-Install "brutor.exe carries an Authenticode signature that is not valid ($($sig.Status)): refusing" }
    }
    $reported = (Invoke-Native $candidate @('--version')).Output -join ''
    if ($reported -ne "brutor $Version") { Stop-Install "the binary reports '$reported', not 'brutor $Version': refusing" }

    # ── Install ─────────────────────────────────────────────────────────────
    if (-not $Dir) { $Dir = Join-Path $env:LOCALAPPDATA 'Programs\Brutor' }
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
    $dest = Join-Path $Dir 'brutor.exe'
    $staged = "$dest.install"
    Copy-Item -LiteralPath $candidate -Destination $staged -Force
    Move-Item -LiteralPath $staged -Destination $dest -Force
    Write-Output "Installed $dest (brutor $Version)"

    $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (-not $userPath) { $userPath = '' }
    if (($userPath -split ';') -notcontains $Dir) {
        [Environment]::SetEnvironmentVariable('Path', (($userPath.TrimEnd(';'), $Dir) -join ';').TrimStart(';'), 'User')
        $env:Path = "$env:Path;$Dir"
        Write-Output "Added $Dir to your user PATH (a new terminal picks it up)."
    }
    Write-Output 'Next: brutor login'
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
