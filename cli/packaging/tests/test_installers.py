# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The installers install only what they verified: a genuine release installs; a tampered
archive, a list or a bundle of another identity (another repository, workflow, tag or issuer), a
checksum that is not the archive's, an archive with an unexpected member and a binary that is not
the version asked for are refused, and nothing is written where the binary would go.

The release is real (package.py writes its archive, its installers and SHA256SUMS); only Sigstore
is a stand-in (fake_sigstore.py), which checks a bundle the way cosign does. install.sh is tested
on Linux and macOS; install.ps1 on Windows (it installs a Windows binary, checks its Authenticode
signature and runs it), with the built brutor.exe in BRUTOR_TEST_BINARY. A release that is not
platform-signed (no Authenticode, no Developer ID) installs and says so; on Windows a signature that
does not verify is refused.

    python -m pytest cli/packaging/tests
"""
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path

import pytest

import fake_sigstore as fake

HERE = Path(__file__).resolve().parent
PACKAGING = HERE.parent
CLI = PACKAGING.parent
WINDOWS = sys.platform == "win32"
VERSION = tomllib.loads((CLI / "Cargo.toml").read_text())["workspace"]["package"]["version"]
OTHER_VERSION = "0.0.1"
# The build time of a release (SOURCE_DATE_EPOCH): every archive member carries it.
BUILT_AT = 1795687627
REPO = "brutor-ai/brutor-agent-control"
ENTERPRISE_REPO = "brutor-ai/brutor-agent-control-enterprise"


def identity(version=VERSION, repo=REPO, workflow="cli-publish.yml"):
    return "https://github.com/%s/.github/workflows/%s@refs/tags/v%s" % (repo, workflow, version)


GENUINE = identity()


def host_target():
    if WINDOWS:
        return "windows-arm64" if platform.machine().upper() == "ARM64" else "windows-x64"
    if sys.platform == "darwin":
        return "darwin-universal"
    return "linux-arm64" if platform.machine() in ("aarch64", "arm64") else "linux-x64"


TARGET = host_target()
EXT = "zip" if WINDOWS else "tar.gz"


def archive(prefix="brutor", version=VERSION, target=TARGET):
    return "%s-%s-%s.%s" % (prefix, version, target, EXT)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ---------------------------------------------------------------------------
# A release directory, the stand-in tools, and a run of the installer
# ---------------------------------------------------------------------------

def binary(tmp, version=VERSION, signed=True):
    """The binary the release carries: on Windows the built one (Authenticode-signed by the CI step
    with a test certificate it trusts, or the unsigned copy), elsewhere a script reporting a version."""
    if WINDOWS:
        return Path(os.environ["BRUTOR_TEST_BINARY" if signed else "BRUTOR_TEST_UNSIGNED_BINARY"])
    b = tmp / ("brutor-bin-%s" % version)
    b.write_text('#!/bin/sh\n[ "$1" = --version ] && echo "brutor %s"\n' % version)
    b.chmod(0o755)
    return b


def release(tmp, name="rel", version=VERSION, prefix_edition="community", sign_as=GENUINE, bin_version=None,
            signed=True, built_at=BUILT_AT, bin_path=None):
    """A release of the host target as package.py writes it, each file signed as sign_as; built_at is
    the build's time (SOURCE_DATE_EPOCH), which every archive member carries; bin_path, a binary of
    its own instead of binary()'s."""
    out = tmp / name
    subprocess.run([sys.executable, str(PACKAGING / "package.py"), "build", "--partial", "--packagers", "",
                    "--edition", prefix_edition, "--version", version, "--out", str(out),
                    "--bin", "%s=%s" % (TARGET, bin_path or binary(tmp, bin_version or version, signed))],
                   check=True, capture_output=True, env={**os.environ, "SOURCE_DATE_EPOCH": str(built_at)})
    for f in sorted(out.iterdir()):
        fake.sign(str(f), sign_as)
    return out


def resum(d):
    """SHA256SUMS written again over what the directory holds (what an attacker who swaps files does)."""
    names = sorted(p.name for p in d.iterdir() if not p.name.endswith((".sigstore.json", ".provenance.json"))
                   and p.name != "SHA256SUMS")
    # newline="": the list as a release writes it, LF on every OS (text mode writes CRLF on Windows).
    (d / "SHA256SUMS").write_text("".join("%s  %s\n" % (sha256(d / n), n) for n in names), newline="")


@pytest.fixture
def tools(tmp_path):
    """A PATH holding the stand-in cosign and gh, and the log of their calls."""
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    for tool in ("cosign", "gh"):
        if WINDOWS:
            (stubs / (tool + ".cmd")).write_text('@"%s" "%s" %s %%*\r\n' % (sys.executable, HERE / "fake_sigstore.py", tool))
        else:
            (stubs / tool).write_text('#!/bin/sh\nexec "%s" "%s" %s "$@"\n' % (sys.executable, HERE / "fake_sigstore.py", tool))
            (stubs / tool).chmod(0o755)
    log = tmp_path / "sigstore.log"
    log.write_text("")
    return {"dir": stubs, "log": log}


SYSTEM_PATH = os.pathsep.join(["/usr/bin", "/bin", "/usr/sbin", "/sbin"]) if not WINDOWS else os.environ["PATH"]


def install(tmp, rel, *args, tools=None, path=None, env=None, script_in_release=True):
    """Run the installer of the release directory (or the repository's, with --from) into tmp/dest."""
    dest = tmp / "dest"
    e = {k: v for k, v in os.environ.items() if not k.startswith("BRUTOR_INSTALL_")}
    p = path if path is not None else SYSTEM_PATH
    if tools:
        p = str(tools["dir"]) + os.pathsep + p
        e["FAKE_SIGSTORE_LOG"] = str(tools["log"])
        e["FAKE_PROVENANCE_DIRS"] = str(rel)
    e["PATH"] = p
    e["HOME"] = str(tmp / "home")
    e["TMPDIR"] = str(tmp)
    e.update(env or {})
    if WINDOWS:
        script = (rel / "install.ps1") if script_in_release else (PACKAGING / "install.ps1")
        cmd = ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(script), "-Dir", str(dest)] + list(args)
    else:
        script = (rel / "install.sh") if script_in_release else (PACKAGING / "install.sh")
        cmd = ["bash", str(script), "--dir", str(dest)] + list(args)
    done = subprocess.run(cmd, capture_output=True, text=True, env=e, timeout=120)
    return done, dest


def calls(tools):
    return [json.loads(line) for line in tools["log"].read_text().splitlines()]


def installed(dest):
    return (dest / ("brutor.exe" if WINDOWS else "brutor")).is_file()


def refused(done, dest, why):
    assert done.returncode != 0, done.stdout + done.stderr
    assert why in done.stderr, done.stderr
    assert not dest.exists() or not any(dest.iterdir()), "a refusal writes nothing where the binary goes"


VERIFY_CHECKSUM = ["-Verify", "checksum"] if WINDOWS else ["--verify", "checksum"]
VERIFY_PROVENANCE = ["-Verify", "provenance"] if WINDOWS else ["--verify", "provenance"]


def opt(name, value):
    return ["-" + name.capitalize().replace("-r", "R"), value] if WINDOWS else ["--" + name, value]


# ---------------------------------------------------------------------------
# A genuine release installs, verified against the one identity
# ---------------------------------------------------------------------------

def test_a_genuine_release_installs_after_both_signatures_verify(tmp_path, tools):
    rel = release(tmp_path)
    done, dest = install(tmp_path, rel, tools=tools)
    assert done.returncode == 0, done.stderr
    assert installed(dest)
    assert "OK  signature: " + GENUINE in done.stderr
    verified = [c for c in calls(tools) if c[:2] == ["cosign", "verify-blob"]]
    assert [Path(c[-1]).name for c in verified] == ["SHA256SUMS", archive()]
    for c in verified:
        assert c[c.index("--certificate-identity") + 1] == GENUINE, "the exact identity, never a pattern"
        assert c[c.index("--certificate-oidc-issuer") + 1] == fake.ISSUER
    if not WINDOWS:
        out = subprocess.run([str(dest / "brutor"), "--version"], capture_output=True, text=True)
        assert out.stdout.strip() == "brutor " + VERSION
        assert stat.S_IMODE((dest / "brutor").stat().st_mode) == 0o755


def test_it_installs_from_a_directory_given_with_from(tmp_path, tools):
    rel = release(tmp_path)
    done, dest = install(tmp_path, rel, *opt("from", str(rel)), tools=tools, script_in_release=False)
    assert done.returncode == 0, done.stderr
    assert installed(dest)


def test_the_provenance_is_verified_when_asked_for(tmp_path, tools):
    rel = release(tmp_path)
    fake.attest(str(rel / archive()), REPO, REPO + "/.github/workflows/cli-publish.yml", "refs/tags/v" + VERSION)
    done, dest = install(tmp_path, rel, *VERIFY_PROVENANCE, tools=tools)
    assert done.returncode == 0, done.stderr
    assert "OK  provenance" in done.stderr
    (gh,) = [c for c in calls(tools) if c[0] == "gh"]
    assert gh[gh.index("--source-ref") + 1] == "refs/tags/v" + VERSION


def test_a_trusted_root_given_is_passed_to_cosign(tmp_path, tools):
    rel = release(tmp_path)
    root = tmp_path / "trusted_root.json"
    root.write_text("{}")
    done, dest = install(tmp_path, rel, *opt("trusted-root", str(root)), tools=tools)
    assert done.returncode == 0, done.stderr
    for c in [c for c in calls(tools) if c[0] == "cosign"]:
        assert c[c.index("--trusted-root") + 1] == str(root)


def test_the_enterprise_build_is_verified_against_the_enterprise_identity(tmp_path, tools):
    ent = identity(repo=ENTERPRISE_REPO, workflow="cli-enterprise-publish.yml")
    rel = release(tmp_path, prefix_edition="enterprise", sign_as=ent)
    done, dest = install(tmp_path, rel, *opt("edition", "enterprise"), tools=tools)
    assert done.returncode == 0, done.stderr
    assert "OK  signature: " + ent in done.stderr
    # The Community identity does not vouch for it, nor the Enterprise one for a Community build.
    shutil.rmtree(dest)
    done, dest = install(tmp_path, rel, tools=tools)
    refused(done, dest, "holds 0 community releases")
    community = release(tmp_path, name="community", sign_as=ent)
    done, dest = install(tmp_path, community, tools=tools)
    refused(done, dest, "SIGNATURE VERIFICATION FAILED")


def _enterprise_release(tmp_path, attested_as=None):
    ent = identity(repo=ENTERPRISE_REPO, workflow="cli-enterprise-publish.yml")
    rel = release(tmp_path, prefix_edition="enterprise", sign_as=ent)
    if attested_as is not None:
        fake.attest_blob(str(rel / archive(prefix="brutor-enterprise")), attested_as)
    return rel, ent


def test_the_enterprise_provenance_is_its_cosign_attestation(tmp_path, tools):
    """The Enterprise release is attested keyless with cosign (its private repository cannot use
    GitHub's artifact attestations): --verify provenance checks <archive>.provenance.sigstore.json
    against the release's own identity, and asks nothing of gh."""
    rel, ent = _enterprise_release(tmp_path)
    fake.attest_blob(str(rel / archive(prefix="brutor-enterprise")), ent)
    done, dest = install(tmp_path, rel, *opt("edition", "enterprise"), *VERIFY_PROVENANCE, tools=tools)
    assert done.returncode == 0, done.stderr
    assert "OK  provenance" in done.stderr
    (attested,) = [c for c in calls(tools) if c[:2] == ["cosign", "verify-blob-attestation"]]
    assert attested[attested.index("--type") + 1] == "slsaprovenance1"
    assert attested[attested.index("--certificate-identity") + 1] == ent
    assert not [c for c in calls(tools) if c[0] == "gh"]


def test_an_enterprise_release_without_its_provenance_bundle_is_refused(tmp_path, tools):
    rel, _ent = _enterprise_release(tmp_path)
    done, dest = install(tmp_path, rel, *opt("edition", "enterprise"), *VERIFY_PROVENANCE, tools=tools)
    refused(done, dest, "provenance.sigstore.json is missing")


def test_an_enterprise_provenance_attested_by_another_identity_is_refused(tmp_path, tools):
    rel, _ent = _enterprise_release(tmp_path, attested_as=GENUINE)
    done, dest = install(tmp_path, rel, *opt("edition", "enterprise"), *VERIFY_PROVENANCE, tools=tools)
    refused(done, dest, "PROVENANCE VERIFICATION FAILED")


def test_checksum_mode_skips_the_signature_and_says_so(tmp_path, tools):
    rel = release(tmp_path, sign_as=identity(repo="attacker/fork"))
    done, dest = install(tmp_path, rel, *VERIFY_CHECKSUM, tools=tools)
    assert done.returncode == 0, done.stderr
    assert "the signature is NOT verified" in done.stderr
    assert not [c for c in calls(tools) if c[0] == "cosign"]


# ---------------------------------------------------------------------------
# Adversarial: what does not verify is never installed
# ---------------------------------------------------------------------------

def test_a_tampered_archive_is_refused(tmp_path, tools):
    rel = release(tmp_path)
    with open(rel / archive(), "ab") as fh:
        fh.write(b"\0")
    done, dest = install(tmp_path, rel, tools=tools)
    refused(done, dest, "SIGNATURE VERIFICATION FAILED for " + archive())


def test_a_tampered_archive_with_a_new_checksum_list_is_refused(tmp_path, tools):
    """Whoever swaps the archive can write SHA256SUMS again; they cannot sign it as the release."""
    rel = release(tmp_path)
    with open(rel / archive(), "ab") as fh:
        fh.write(b"\0")
    resum(rel)
    done, dest = install(tmp_path, rel, tools=tools)
    refused(done, dest, "SIGNATURE VERIFICATION FAILED for SHA256SUMS")


@pytest.mark.parametrize("signer, why", [
    (identity(repo="attacker/brutor-agent-control"), "another repository (a fork)"),
    (identity(workflow="release.yml"), "another workflow of the repository"),
    (identity(version=OTHER_VERSION), "the release workflow at another tag"),
    ("https://github.com/%s/.github/workflows/cli-publish.yml@refs/heads/main" % REPO, "a branch, not a tag"),
    (identity(repo=ENTERPRISE_REPO, workflow="cli-enterprise-publish.yml"), "the Enterprise identity"),
])
def test_a_release_signed_by_any_other_identity_is_refused(tmp_path, tools, signer, why):
    rel = release(tmp_path, sign_as=signer)
    done, dest = install(tmp_path, rel, tools=tools)
    refused(done, dest, "SIGNATURE VERIFICATION FAILED")


def test_a_bundle_from_another_oidc_issuer_is_refused(tmp_path, tools):
    rel = release(tmp_path)
    for f in rel.iterdir():
        if not f.name.endswith(".sigstore.json"):
            fake.sign(str(f), GENUINE, issuer="https://accounts.google.com")
    done, dest = install(tmp_path, rel, tools=tools)
    refused(done, dest, "SIGNATURE VERIFICATION FAILED")


@pytest.mark.parametrize("missing", ["SHA256SUMS.sigstore.json", "ARCHIVE.sigstore.json"])
def test_a_missing_bundle_is_refused(tmp_path, tools, missing):
    rel = release(tmp_path)
    (rel / missing.replace("ARCHIVE", archive())).unlink()
    done, dest = install(tmp_path, rel, tools=tools)
    refused(done, dest, "is missing: every release signs every file")


def test_an_archive_whose_checksum_line_is_another_files_is_refused(tmp_path, tools):
    """Both signatures verify (another genuinely signed archive put in its place), the checksum does not.
    The other archive is another build of the same binary, a day later: on Windows the binary is the
    one the CI step signed, the same file in both."""
    rel = release(tmp_path)
    other = release(tmp_path, name="other", built_at=BUILT_AT + 86400)
    assert sha256(other / archive()) != sha256(rel / archive())
    shutil.copyfile(other / archive(), rel / archive())
    shutil.copyfile(other / (archive() + ".sigstore.json"), rel / (archive() + ".sigstore.json"))
    done, dest = install(tmp_path, rel, tools=tools)
    refused(done, dest, "CHECKSUM MISMATCH")


def test_checksum_mode_still_refuses_a_tampered_archive(tmp_path, tools):
    rel = release(tmp_path)
    with open(rel / archive(), "ab") as fh:
        fh.write(b"\0")
    done, dest = install(tmp_path, rel, *VERIFY_CHECKSUM, tools=tools)
    refused(done, dest, "CHECKSUM MISMATCH")


@pytest.mark.parametrize("sums, why", [
    ("not a checksum list\n", "not a checksum list"),
    ("", "SHA256SUMS is empty"),
    ("DUPLICATE", "has 2 lines"),
    ("CRLF", "not a checksum list"),
])
def test_a_malformed_checksum_list_is_refused(tmp_path, tools, sums, why):
    rel = release(tmp_path)
    text = (rel / "SHA256SUMS").read_text()
    if sums == "DUPLICATE":
        line = [x for x in text.splitlines() if x.endswith(archive())][0]
        sums = text + line + "\n"
    elif sums == "CRLF":
        sums = text.replace("\n", "\r\n")
    (rel / "SHA256SUMS").write_text(sums, newline="")
    fake.sign(str(rel / "SHA256SUMS"), GENUINE)
    done, dest = install(tmp_path, rel, tools=tools)
    refused(done, dest, why)


def _rewrite_archive(rel, extra):
    """The archive with an extra member, signed and listed as the release's (defence in depth)."""
    top = "brutor-%s-%s" % (VERSION, TARGET)
    src = rel / archive()
    tmp = rel.parent / ("rewrite." + EXT)
    if WINDOWS:
        with zipfile.ZipFile(src) as zin, zipfile.ZipFile(tmp, "w") as zout:
            for i in zin.infolist():
                zout.writestr(i, zin.read(i))
            zout.writestr(extra.replace("TOP", top), b"x")
    else:
        with tarfile.open(src, "r:gz") as tin, tarfile.open(tmp, "w:gz") as tout:
            for m in tin.getmembers():
                tout.addfile(m, tin.extractfile(m) if m.isfile() else None)
            name = extra.replace("TOP", top)
            if name.endswith("@symlink"):
                info = tarfile.TarInfo(name[: -len("@symlink")])
                info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                tout.addfile(info)
            else:
                info = tarfile.TarInfo(name)
                info.size = 1
                tout.addfile(info, __import__("io").BytesIO(b"x"))
    shutil.move(tmp, src)
    resum(rel)
    for f in (src, rel / "SHA256SUMS"):
        fake.sign(str(f), GENUINE)


@pytest.mark.parametrize("extra", ["TOP/../../evil", "/etc/evil", "TOP/extra", "elsewhere/brutor"]
                         + ([] if WINDOWS else ["TOP/brutor-link@symlink"]))
def test_an_archive_with_an_unexpected_member_is_refused_though_signed(tmp_path, tools, extra):
    rel = release(tmp_path)
    _rewrite_archive(rel, extra)
    done, dest = install(tmp_path, rel, tools=tools)
    refused(done, dest, "unexpected")


if not WINDOWS:
    # On Windows the binary is the build itself, which reports the workspace's version.
    def test_a_binary_that_is_not_the_version_asked_for_is_refused(tmp_path, tools):
        rel = release(tmp_path, bin_version=OTHER_VERSION)
        done, dest = install(tmp_path, rel, tools=tools)
        refused(done, dest, "not 'brutor %s'" % VERSION)

if WINDOWS:
    def test_a_release_that_is_not_platform_signed_installs_and_says_so(tmp_path, tools):
        rel = release(tmp_path, signed=False)
        done, dest = install(tmp_path, rel, tools=tools)
        assert done.returncode == 0, done.stderr
        assert installed(dest)
        assert "brutor.exe is not Authenticode-signed: this release is not platform-signed" in done.stderr

    def test_a_platform_signed_release_names_its_signer(tmp_path, tools):
        done, dest = install(tmp_path, release(tmp_path), tools=tools)
        assert done.returncode == 0, done.stderr
        assert "OK  Authenticode: CN=Brutor CLI test signing" in done.stderr

    def test_an_authenticode_signature_that_does_not_verify_is_refused(tmp_path, tools):
        rel = release(tmp_path, bin_path=Path(os.environ["BRUTOR_TEST_UNTRUSTED_BINARY"]))
        done, dest = install(tmp_path, rel, tools=tools)
        refused(done, dest, "carries an Authenticode signature that is not valid")

if sys.platform == "darwin":
    # A browser download is quarantined, and an archive's quarantine passes to what it unpacks:
    # the installer clears it from the binary it verified, which is not platform-signed here.
    def test_a_quarantined_download_installs_unquarantined_and_says_it_is_not_platform_signed(tmp_path, tools):
        rel = release(tmp_path)
        flag = "0083;00000000;Safari;"
        for f in rel.iterdir():
            subprocess.run(["xattr", "-w", "com.apple.quarantine", flag, str(f)], check=True)
        done, dest = install(tmp_path, rel, tools=tools)
        assert done.returncode == 0, done.stderr
        assert "NOTE this release is not platform-signed (no Developer ID, not notarised)" in done.stderr
        attrs = subprocess.run(["xattr", str(dest / "brutor")], capture_output=True, text=True, check=True).stdout
        assert "com.apple.quarantine" not in attrs


def test_two_releases_in_one_directory_need_a_version(tmp_path, tools):
    rel = release(tmp_path)
    old = release(tmp_path, name="old", version=OTHER_VERSION, sign_as=identity(version=OTHER_VERSION),
                  bin_version=OTHER_VERSION)
    shutil.copyfile(old / archive(version=OTHER_VERSION), rel / archive(version=OTHER_VERSION))
    (rel / "SHA256SUMS").write_text((rel / "SHA256SUMS").read_text() + "%s  %s\n" % (
        sha256(rel / archive(version=OTHER_VERSION)), archive(version=OTHER_VERSION)), newline="")
    fake.sign(str(rel / "SHA256SUMS"), GENUINE)
    done, dest = install(tmp_path, rel, *opt("from", str(rel)), tools=tools, script_in_release=False)
    refused(done, dest, "holds 2 community releases")


def test_a_provenance_of_another_workflow_is_refused(tmp_path, tools):
    rel = release(tmp_path)
    fake.attest(str(rel / archive()), REPO, REPO + "/.github/workflows/release.yml", "refs/tags/v" + VERSION)
    done, dest = install(tmp_path, rel, *VERIFY_PROVENANCE, tools=tools)
    refused(done, dest, "PROVENANCE VERIFICATION FAILED")


def test_no_sha256sums_is_refused(tmp_path, tools):
    rel = release(tmp_path)
    (rel / "SHA256SUMS").unlink()
    done, dest = install(tmp_path, rel, *opt("from", str(rel)), tools=tools, script_in_release=False)
    refused(done, dest, "no SHA256SUMS")


if not WINDOWS:
    # install.sh's own: fetching cosign, and its options.
    def test_without_cosign_the_pinned_release_is_fetched_and_a_wrong_one_refused(tmp_path):
        """No cosign on PATH: the installer fetches the cosign it pins, and refuses bytes that are not it."""
        rel = release(tmp_path)
        stubs = tmp_path / "curl-only"
        stubs.mkdir()
        # A curl that "downloads" a binary that is not cosign v3.1.4, and records what it was asked for.
        (stubs / "curl").write_text('#!/bin/sh\nwhile [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift;; https://*) echo "$1" >> "%s";; esac; shift; done\n'
                                    'printf "#!/bin/sh\\nexit 0\\n" > "$out"\n' % (tmp_path / "curl.log"))
        (stubs / "curl").chmod(0o755)
        done, dest = install(tmp_path, rel, path=str(stubs) + os.pathsep + SYSTEM_PATH)
        refused(done, dest, "is not cosign v3.1.4 (sha256 mismatch)")
        assert (tmp_path / "curl.log").read_text().startswith("https://github.com/sigstore/cosign/releases/download/v3.1.4/cosign-")


    @pytest.mark.parametrize("args, why", [
        (["--verify", "none"], "--verify must be signature, provenance or checksum"),
        (["--edition", "other"], "--edition must be community or enterprise"),
        (["--version", "1.2"], "--version must be a release version"),
        (["--version", "1.2.3;rm"], "--version must be a release version"),
        (["--surprise"], "unknown argument"),
    ])
    def test_a_wrong_option_is_refused(tmp_path, tools, args, why):
        rel = release(tmp_path)
        done, dest = install(tmp_path, rel, *args, tools=tools)
        assert done.returncode == 2 and why in done.stderr, done.stderr
        assert not installed(dest)


# ---------------------------------------------------------------------------
# The installers agree with each other and with the release workflows
# ---------------------------------------------------------------------------

def test_both_installers_pin_the_same_identities_and_cosign():
    sh = (PACKAGING / "install.sh").read_text()
    ps = (PACKAGING / "install.ps1").read_text()
    for text in (sh, ps):
        assert REPO in text and ENTERPRISE_REPO in text
        assert "cli-publish.yml" in text and "cli-enterprise-publish.yml" in text
        assert "https://token.actions.githubusercontent.com" in text
        assert "v3.1.4" in text
    workflow = (CLI.parent / ".github" / "workflows" / "cli-publish.yml").read_text()
    assert 'COSIGN_VERSION: "v3.1.4"' in workflow
    # The cosign the workflows run is one the installer pins.
    pinned = workflow.split("COSIGN_SHA256: ", 1)[1].split()[0]
    assert pinned in sh


def _workflow_value(text, key):
    (value,) = [line.split(":", 1)[1].strip() for line in text.split("\n") if line.startswith("  %s: " % key)]
    return value


def test_the_release_workflows_sign_as_the_fixed_identity_the_installers_pin():
    """Each release workflow names its signing identity once, fixed (never the repository a run
    is in), runs only as that workflow file, and verifies every bundle against exactly it; the
    installers pin the same repository and workflow. The Enterprise workflow is the private
    repository's alone (the public tree has none)."""
    workflows = CLI.parent / ".github" / "workflows"
    sh = (PACKAGING / "install.sh").read_text()
    cases = [("cli-publish.yml", REPO, "cli-publish.yml", REPO)]
    if (workflows / "cli-enterprise-publish.yml").is_file():
        cases.append(("cli-enterprise-publish.yml", ENTERPRISE_REPO, "cli-enterprise-publish.yml", ENTERPRISE_REPO))
    for name, repo, workflow, runs_from in cases:
        text = (workflows / name).read_text()
        signer = _workflow_value(text, "CLI_SIGNER")
        assert signer == "%s/.github/workflows/%s" % (repo, workflow), name
        assert 'REPO="%s"' % repo in sh and 'WORKFLOW="%s"' % workflow in sh, name
        caller = workflow if name == "cli-publish.yml" else "release.yml"
        assert "if: startsWith(github.workflow_ref, '%s/.github/workflows/%s@')" % (runs_from, caller) in text, name
        assert 'identity="https://github.com/${CLI_SIGNER}@refs/tags/v${VERSION}"' in text, name
        for line in text.split("\n"):
            if "--certificate-identity " in line:
                assert '--certificate-identity "$identity"' in line, (name, line)
        assert "github.repository" not in text and "GITHUB_REPOSITORY" not in text, name
    publish = (workflows / "cli-publish.yml").read_text()
    assert _workflow_value(publish, "CLI_REPO") == REPO


def test_the_installers_have_no_mode_that_installs_unverified_bytes():
    for name in ("install.sh", "install.ps1"):
        text = (PACKAGING / name).read_text()
        assert "'none'" not in text and "|none" not in text, name
        assert "identity-regexp" not in text and "insecure-ignore" not in text, name
