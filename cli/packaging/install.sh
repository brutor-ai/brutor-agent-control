#!/usr/bin/env bash
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

# =============================================================================
# The Brutor CLI installer for Linux and macOS.
#
#   curl -fsSL https://github.com/brutor-ai/brutor-agent-control/releases/latest/download/install.sh | bash
#   ./install.sh                       beside a release's files (the download package's cli/)
#   ./install.sh --version 0.11.32     a given release from GitHub
#   ./install.sh --help
#
# Nothing is installed that was not verified first, in this order:
#
#   1. The signature. SHA256SUMS and the archive each carry a Sigstore bundle
#      (<file>.sigstore.json). cosign verifies both against ONE identity: the
#      release workflow of the public repository at the tag of the version
#      being installed,
#        https://github.com/brutor-ai/brutor-agent-control/.github/workflows/cli-publish.yml@refs/tags/v<version>
#      (the Enterprise build: cli-enterprise-publish.yml of the Enterprise
#      repository), issued by GitHub's OIDC issuer. A bundle of any other
#      workflow, repository, tag or version does not verify. Without cosign on
#      PATH the installer fetches the cosign release it pins and checks it
#      against the sha256 written below before it runs it.
#   2. The checksum. The archive's sha256 is the one line SHA256SUMS has for it.
#   3. The archive. Exactly the members a release archive has, no path that
#      leaves its directory, the binary a regular file; then the binary must
#      report the version being installed. On macOS the verified binary is
#      cleared of the quarantine flag a browser download puts on it, so
#      Gatekeeper does not stop a release that is not platform-signed (no
#      Developer ID, not notarised), and the installer says which it is.
#
# --verify provenance also requires the archive's SLSA build provenance:
# the Community build's GitHub attestation (`gh attestation verify`, gh
# signed in), the Enterprise build's cosign attestation
# (<archive>.provenance.sigstore.json, `cosign verify-blob-attestation`
# against the same identity; its private repository cannot use GitHub's
# artifact attestations). --verify checksum skips the
# signature on request and says so: a checksum proves the download is whole,
# not who built it. There is no mode that installs unverified bytes.
#
# The verified copy in a private temporary directory is the one installed.
# =============================================================================
set -euo pipefail

OIDC_ISSUER="https://token.actions.githubusercontent.com"
COMMUNITY_REPO="brutor-ai/brutor-agent-control"
COMMUNITY_WORKFLOW="cli-publish.yml"
ENTERPRISE_REPO="brutor-ai/brutor-agent-control-enterprise"
ENTERPRISE_WORKFLOW="cli-enterprise-publish.yml"

# The cosign release fetched when none is installed: its binaries' sha256, from
# the release's cosign_checksums.txt. The release workflows run the same one.
COSIGN_VERSION="v3.1.4"
cosign_sha256() {
    case "$1" in
        linux-amd64)  echo 424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa ;;
        linux-arm64)  echo ade83b7aac62e131cacfe96d958948b2150cc9efec46a570a2649b8e27dedad2 ;;
        darwin-amd64) echo 9d1e4abe2b6be279ed0d2ff706fde1ccd738747c834e3e6d44039c238867334f ;;
        darwin-arm64) echo 9f9b8cd557cf2e5b3df3373a00baa005a86b02391e3e06dd0ce37b3a1533d3a4 ;;
        *) return 1 ;;
    esac
}

usage() {
    cat <<'EOF'
Brutor CLI installer (Linux, macOS)

  install.sh [options]

  --version V         the release to install (0.11.32 or v0.11.32; default:
                      the release beside this script, else the latest)
  --from DIR          install from a directory holding a release's files
                      (default: this script's directory when SHA256SUMS is there)
  --dir DIR           where to put `brutor` (default: /usr/local/bin when
                      writable or with sudo, else ~/.local/bin)
  --edition E         community (default) or enterprise
  --verify MODE       signature  (default) Sigstore signature, then checksum
                      provenance signature, checksum and the SLSA provenance
                                 (community: gh attestation verify, gh signed
                                 in; enterprise: its cosign attestation)
                      checksum   checksum only, signature skipped on request
  --cosign PATH       the cosign to verify with (default: cosign on PATH, else
                      the pinned release, fetched and checked by sha256)
  --trusted-root F    a Sigstore trusted root (cosign --trusted-root), for a
                      host that cannot reach Sigstore's TUF repository
  -h, --help          this text

  BRUTOR_INSTALL_VERIFY, BRUTOR_INSTALL_DIR and BRUTOR_INSTALL_COSIGN set the
  same as --verify, --dir and --cosign.
EOF
}

die() { echo "ERROR: $*" >&2; exit 1; }
note() { echo "$*" >&2; }
need_value() { [[ $# -ge 2 && -n "$2" ]] || { echo "ERROR: $1 needs a value" >&2; exit 2; }; }

VERSION=""
FROM=""
TARGET_DIR="${BRUTOR_INSTALL_DIR:-}"
EDITION="community"
VERIFY_MODE="${BRUTOR_INSTALL_VERIFY:-signature}"
COSIGN="${BRUTOR_INSTALL_COSIGN:-}"
TRUSTED_ROOT=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --version)      need_value "$@"; VERSION="$2"; shift 2 ;;
        --from)         need_value "$@"; FROM="$2"; shift 2 ;;
        --dir)          need_value "$@"; TARGET_DIR="$2"; shift 2 ;;
        --edition)      need_value "$@"; EDITION="$2"; shift 2 ;;
        --verify)       need_value "$@"; VERIFY_MODE="$2"; shift 2 ;;
        --cosign)       need_value "$@"; COSIGN="$2"; shift 2 ;;
        --trusted-root) need_value "$@"; TRUSTED_ROOT="$2"; shift 2 ;;
        -h|--help)      usage; exit 0 ;;
        *) echo "ERROR: unknown argument: $1 (see --help)" >&2; exit 2 ;;
    esac
done
case "$VERIFY_MODE" in
    signature|provenance|checksum) ;;
    *) echo "ERROR: --verify must be signature, provenance or checksum (got '$VERIFY_MODE')" >&2; exit 2 ;;
esac
case "$EDITION" in
    community)  REPO="$COMMUNITY_REPO"; WORKFLOW="$COMMUNITY_WORKFLOW"; PREFIX="brutor" ;;
    enterprise) REPO="$ENTERPRISE_REPO"; WORKFLOW="$ENTERPRISE_WORKFLOW"; PREFIX="brutor-enterprise" ;;
    *) echo "ERROR: --edition must be community or enterprise (got '$EDITION')" >&2; exit 2 ;;
esac
VERSION="${VERSION#v}"
SEMVER='^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'
if [[ -n "$VERSION" && "$VERSION" != "latest" && ! "$VERSION" =~ $SEMVER ]]; then
    echo "ERROR: --version must be a release version such as 0.11.32 (got '$VERSION')" >&2; exit 2
fi
if [[ -n "$TRUSTED_ROOT" && ! -f "$TRUSTED_ROOT" ]]; then
    echo "ERROR: --trusted-root: no file $TRUSTED_ROOT" >&2; exit 2
fi

# ── The machine ─────────────────────────────────────────────────────────────
case "$(uname -s)" in
    Linux)  OS=linux ;;
    Darwin) OS=darwin ;;
    *) die "unsupported system $(uname -s): on Windows run install.ps1" ;;
esac
case "$(uname -m)" in
    x86_64|amd64)  ARCH=x64;   GOARCH=amd64 ;;
    arm64|aarch64) ARCH=arm64; GOARCH=arm64 ;;
    *) die "unsupported architecture $(uname -m)" ;;
esac
# macOS gets one universal binary (arm64 and x86_64); Linux a static musl one.
if [[ "$OS" == darwin ]]; then TARGET="darwin-universal"; else TARGET="linux-$ARCH"; fi

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
    elif command -v openssl >/dev/null 2>&1; then openssl dgst -sha256 -r "$1" | awk '{print $1}'
    else die "no sha256 tool (sha256sum, shasum or openssl): cannot verify"
    fi
}

WORK="$(mktemp -d "${TMPDIR:-/tmp}/brutor-install.XXXXXXXX")"
cleanup() { [[ -n "${WORK:-}" && -d "$WORK" ]] && rm -rf -- "$WORK"; }
trap cleanup EXIT
umask 077

fetch() {   # fetch URL FILE: HTTPS only, failing on any HTTP error
    command -v curl >/dev/null 2>&1 || die "curl is needed to download a release (or pass --from DIR)"
    curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$2" "$1" || die "download failed: $1"
}

# ── Where the release comes from ───────────────────────────────────────────
SCRIPT_DIR=""
if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi
if [[ -z "$FROM" && -z "$VERSION" && -n "$SCRIPT_DIR" && -f "$SCRIPT_DIR/SHA256SUMS" ]]; then
    FROM="$SCRIPT_DIR"
fi
SUMS="$WORK/SHA256SUMS"

# A line of SHA256SUMS is "<64 hex>  <name>" and nothing else; one malformed line
# refuses the whole list rather than being skipped.
check_sums_format() {
    local bad
    [[ -s "$SUMS" ]] || die "SHA256SUMS is empty: refusing"
    bad="$(LC_ALL=C grep -Evn '^[0-9a-f]{64}  [A-Za-z0-9][A-Za-z0-9._+-]*$' "$SUMS" | head -n 1 || true)"
    [[ -z "$bad" ]] || die "SHA256SUMS is not a checksum list (line $bad): refusing"
}

if [[ -n "$FROM" ]]; then
    [[ -d "$FROM" ]] || die "--from: no directory $FROM"
    [[ -f "$FROM/SHA256SUMS" ]] || die "no SHA256SUMS in $FROM: every release has one, refusing to install"
    cp "$FROM/SHA256SUMS" "$SUMS"
    check_sums_format
    if [[ -z "$VERSION" || "$VERSION" == latest ]]; then
        # The version of the one archive for this machine the list names.
        versions="$(awk -v p="$PREFIX" -v t="$TARGET" '{
            n = $2; pre = p "-"; suf = "-" t ".tar.gz"
            if (index(n, pre) == 1 && substr(n, length(n) - length(suf) + 1) == suf)
                print substr(n, length(pre) + 1, length(n) - length(pre) - length(suf))
        }' "$SUMS" | LC_ALL=C grep -E "$SEMVER" | sort -u || true)"
        # (brutor-<version>-…: a name of the other edition, brutor-enterprise-…, is no version)
        count="$(printf '%s' "$versions" | grep -c . || true)"
        [[ "$count" -eq 1 ]] || die "$FROM holds $count $EDITION releases for $TARGET (pass --version): refusing"
        VERSION="$versions"
    fi
else
    BASE="https://github.com/$REPO/releases"
    if [[ -z "$VERSION" || "$VERSION" == latest ]]; then
        command -v curl >/dev/null 2>&1 || die "curl is needed to download a release (or pass --from DIR)"
        latest="$(curl --proto '=https' --tlsv1.2 -fsSLI -o /dev/null -w '%{url_effective}' "$BASE/latest")" \
            || die "cannot resolve the latest release of $REPO"
        VERSION="${latest##*/tag/v}"
        [[ "$VERSION" =~ $SEMVER ]] || die "the latest release of $REPO is not a version tag ($latest)"
    fi
    BASE="$BASE/download/v$VERSION"
fi

ARCHIVE="$PREFIX-$VERSION-$TARGET.tar.gz"
TOP="$PREFIX-$VERSION-$TARGET"
IDENTITY="https://github.com/$REPO/.github/workflows/$WORKFLOW@refs/tags/v$VERSION"

# The files: copied into the private directory (offline), or downloaded into it.
get() {
    if [[ -n "$FROM" ]]; then
        [[ -f "$FROM/$1" ]] || return 1
        cp "$FROM/$1" "$WORK/$1"
    else
        fetch "$BASE/$1" "$WORK/$1"
    fi
}
if [[ -z "$FROM" ]]; then
    get SHA256SUMS
    check_sums_format
fi
get "$ARCHIVE" || die "no $ARCHIVE in $FROM (this machine is $TARGET): refusing"
note "Brutor CLI $VERSION ($EDITION, $TARGET)"

# ── 1. The signature ────────────────────────────────────────────────────────
find_cosign() {
    if [[ -n "$COSIGN" ]]; then
        [[ -x "$COSIGN" ]] || die "--cosign: $COSIGN is not an executable"
        return
    fi
    if command -v cosign >/dev/null 2>&1; then COSIGN="$(command -v cosign)"; return; fi
    local slug="$OS-$GOARCH" want
    want="$(cosign_sha256 "$slug")" || die "no pinned cosign for $slug: install cosign and re-run"
    note "cosign is not installed: fetching cosign $COSIGN_VERSION ($slug), checked by its sha256"
    fetch "https://github.com/sigstore/cosign/releases/download/$COSIGN_VERSION/cosign-$slug" "$WORK/cosign"
    [[ "$(sha256_of "$WORK/cosign")" == "$want" ]] || die "the downloaded cosign is not cosign $COSIGN_VERSION (sha256 mismatch): refusing"
    chmod 700 "$WORK/cosign"
    COSIGN="$WORK/cosign"
}

verify_blob() {   # verify_blob FILE: FILE against FILE.sigstore.json and the release's identity
    local args=(verify-blob --bundle "$WORK/$1.sigstore.json"
                --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$OIDC_ISSUER")
    [[ -n "$TRUSTED_ROOT" ]] && args+=(--trusted-root "$TRUSTED_ROOT")
    if ! "$COSIGN" "${args[@]}" "$WORK/$1" >"$WORK/verify.log" 2>&1; then
        sed 's/^/    /' "$WORK/verify.log" >&2
        die "SIGNATURE VERIFICATION FAILED for $1: it was not signed by $IDENTITY. Refusing to install."
    fi
}

if [[ "$VERIFY_MODE" == checksum ]]; then
    {
        echo
        echo "  WARNING: --verify checksum: the signature is NOT verified, on request."
        echo "  The checksum proves the download is whole, not who built it: whoever can"
        echo "  replace the archive can replace SHA256SUMS too."
        echo
    } >&2
else
    for f in SHA256SUMS "$ARCHIVE"; do
        get "$f.sigstore.json" || die "$f.sigstore.json is missing: every release signs every file, refusing"
    done
    find_cosign
    verify_blob SHA256SUMS
    verify_blob "$ARCHIVE"
    note "OK  signature: $IDENTITY"
fi

if [[ "$VERIFY_MODE" == provenance && "$EDITION" == enterprise ]]; then
    get "$ARCHIVE.provenance.sigstore.json" \
        || die "$ARCHIVE.provenance.sigstore.json is missing: the Enterprise release attests every file, refusing"
    args=(verify-blob-attestation --bundle "$WORK/$ARCHIVE.provenance.sigstore.json" --type slsaprovenance1
          --certificate-identity "$IDENTITY" --certificate-oidc-issuer "$OIDC_ISSUER")
    [[ -n "$TRUSTED_ROOT" ]] && args+=(--trusted-root "$TRUSTED_ROOT")
    if ! "$COSIGN" "${args[@]}" "$WORK/$ARCHIVE" >"$WORK/verify.log" 2>&1; then
        sed 's/^/    /' "$WORK/verify.log" >&2
        die "PROVENANCE VERIFICATION FAILED for $ARCHIVE: it was not attested by $IDENTITY. Refusing to install."
    fi
    note "OK  provenance: SLSA build provenance attested by $IDENTITY"
elif [[ "$VERIFY_MODE" == provenance ]]; then
    command -v gh >/dev/null 2>&1 || die "--verify provenance needs gh (https://cli.github.com), signed in"
    if ! gh attestation verify "$WORK/$ARCHIVE" --repo "$REPO" \
            --signer-workflow "$REPO/.github/workflows/$WORKFLOW" \
            --source-ref "refs/tags/v$VERSION" \
            --cert-oidc-issuer "$OIDC_ISSUER" \
            --deny-self-hosted-runners >"$WORK/verify.log" 2>&1; then
        sed 's/^/    /' "$WORK/verify.log" >&2
        die "PROVENANCE VERIFICATION FAILED for $ARCHIVE: refusing to install."
    fi
    note "OK  provenance: SLSA build provenance of $REPO's $WORKFLOW at v$VERSION"
fi

# ── 2. The checksum ─────────────────────────────────────────────────────────
count="$(awk -v n="$ARCHIVE" '$2 == n {c++} END {print c+0}' "$SUMS")"
[[ "$count" -eq 1 ]] || die "SHA256SUMS has $count lines for $ARCHIVE (expected 1): refusing"
expected="$(awk -v n="$ARCHIVE" '$2 == n {print $1}' "$SUMS")"
actual="$(sha256_of "$WORK/$ARCHIVE")"
if [[ "$actual" != "$expected" ]]; then
    die "CHECKSUM MISMATCH for $ARCHIVE: expected $expected, got $actual. The file is corrupt or was tampered with: refusing."
fi
note "OK  checksum: $ARCHIVE sha256 $actual"

# ── 3. The archive ──────────────────────────────────────────────────────────
members="$(tar -tzf "$WORK/$ARCHIVE")" || die "$ARCHIVE is not a gzip tar archive: refusing"
while IFS= read -r m; do
    case "$m" in
        "$TOP/"|"$TOP/brutor"|"$TOP/LICENSE"|"$TOP/NOTICE"|"$TOP/THIRD_PARTY_LICENSES") ;;
        *) die "$ARCHIVE holds an unexpected member '$m': refusing" ;;
    esac
done <<<"$members"
grep -qx "$TOP/brutor" <<<"$members" || die "$ARCHIVE holds no $TOP/brutor: refusing"
mkdir "$WORK/x"
tar -xzf "$WORK/$ARCHIVE" -C "$WORK/x" "$TOP/brutor"
CANDIDATE="$WORK/x/$TOP/brutor"
[[ -f "$CANDIDATE" && ! -L "$CANDIDATE" ]] || die "$TOP/brutor in $ARCHIVE is not a regular file: refusing"
chmod 755 "$CANDIDATE"
# Verified above (signature, checksum, contents): a quarantine flag the
# download carried is cleared before the binary first runs (the installed
# copy is made from this one).
if [[ "$OS" == darwin ]]; then
    if command -v xattr >/dev/null 2>&1; then
        xattr -d com.apple.quarantine "$CANDIDATE" 2>/dev/null || true
    fi
    signature=""
    if command -v codesign >/dev/null 2>&1; then
        signature="$(codesign --display --verbose=2 "$CANDIDATE" 2>&1 || true)"
    fi
    if grep -q '^Authority=Developer ID Application: ' <<<"$signature"; then
        note "OK  platform signature: Developer ID"
    else
        note "NOTE this release is not platform-signed (no Developer ID, not notarised): the Sigstore signature and the checksum above are what verify it"
    fi
fi
reported="$("$CANDIDATE" --version 2>/dev/null || true)"
[[ "$reported" == "brutor $VERSION" ]] || die "the binary reports '$reported', not 'brutor $VERSION': refusing"

# ── Install ─────────────────────────────────────────────────────────────────
SUDO=""
if [[ -z "$TARGET_DIR" ]]; then
    if [[ -d /usr/local/bin && -w /usr/local/bin ]]; then
        TARGET_DIR=/usr/local/bin
    elif [[ -d /usr/local/bin ]] && command -v sudo >/dev/null 2>&1 && [[ -t 0 || -t 2 ]]; then
        TARGET_DIR=/usr/local/bin
        SUDO=sudo
        note "/usr/local/bin needs elevation: sudo may ask for your password"
    else
        TARGET_DIR="$HOME/.local/bin"
    fi
fi
umask 022
mkdir -p "$TARGET_DIR" 2>/dev/null || $SUDO mkdir -p "$TARGET_DIR"
DEST="$TARGET_DIR/brutor"
# Copied beside the destination, then renamed over it: a running `brutor` is
# never half written.
$SUDO cp "$CANDIDATE" "$DEST.install.$$"
$SUDO chmod 755 "$DEST.install.$$"
$SUDO mv -f "$DEST.install.$$" "$DEST"
echo "Installed $DEST (brutor $VERSION)"

case ":$PATH:" in
    *":$TARGET_DIR:"*) ;;
    *) echo "$TARGET_DIR is not on PATH: add  export PATH=\"$TARGET_DIR:\$PATH\"  to your shell profile" ;;
esac
echo "Next: brutor login"
