# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""package.py writes the release cli-publish.yml signs: reproducible archives holding exactly the
binary and the licence files (the licence, the notice and the third-party licences), packages that
install the same files, a SHA256SUMS of every file, a release that is complete and carries the
licence files in every archive and package or is refused, and the Homebrew formula and winget
manifests from the release's checksums, which install and point to the same files.

    python -m pytest cli/packaging/tests
"""
import hashlib
import io
import os
import re
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest
import yaml

HERE = Path(__file__).resolve().parent
PACKAGING = HERE.parent
sys.path.insert(0, str(PACKAGING))
import package as pkg  # noqa: E402

CLI_DIR = Path(pkg.CLI)

VERSION = "1.2.3"
EPOCH = "1795687627"


def run(*args, env=None):
    return subprocess.run([sys.executable, str(PACKAGING / "package.py"), *args], capture_output=True, text=True,
                          env={**os.environ, "SOURCE_DATE_EPOCH": EPOCH, **(env or {})})


@pytest.fixture
def bins(tmp_path):
    out = {}
    for t in pkg.TARGETS:
        b = tmp_path / "bin" / t / ("brutor.exe" if t.startswith("windows") else "brutor")
        b.parent.mkdir(parents=True)
        b.write_bytes(("binary of %s\n" % t).encode())
        out[t] = b
    return out


def build(tmp_path, bins, *extra, out="dist", targets=None):
    args = ["build", "--version", VERSION, "--out", str(tmp_path / out)]
    for t in targets or pkg.TARGETS:
        args += ["--bin", "%s=%s" % (t, bins[t])]
    return run(*args, *extra)


def partial(tmp_path, bins, out="dist", targets=None):
    return build(tmp_path, bins, "--partial", "--packagers", "", out=out, targets=targets)


def test_the_archives_hold_exactly_the_binary_and_the_licence_files(tmp_path, bins):
    done = partial(tmp_path, bins)
    assert done.returncode == 0, done.stderr
    d = tmp_path / "dist"
    top = "brutor-%s-linux-x64" % VERSION
    with tarfile.open(d / ("%s.tar.gz" % top)) as tar:
        ms = {m.name: m for m in tar.getmembers()}
        assert sorted(ms) == [top, top + "/LICENSE", top + "/NOTICE", top + "/THIRD_PARTY_LICENSES", top + "/brutor"]
        assert ms[top].isdir()
        assert ms[top + "/brutor"].mode == 0o755 and ms[top + "/brutor"].uid == 0
        assert all(m.mtime == int(EPOCH) for m in ms.values())
        assert tar.extractfile(top + "/brutor").read() == bins["linux-x64"].read_bytes()
        assert tar.extractfile(top + "/THIRD_PARTY_LICENSES").read() == (CLI_DIR / "THIRD_PARTY_LICENSES").read_bytes()
    wtop = "brutor-%s-windows-arm64" % VERSION
    with zipfile.ZipFile(d / ("%s.zip" % wtop)) as z:
        assert sorted(z.namelist()) == [wtop + "/", wtop + "/LICENSE", wtop + "/NOTICE", wtop + "/THIRD_PARTY_LICENSES",
                                        wtop + "/brutor.exe"]
    assert (d / "install.sh").stat().st_mode & 0o111


def test_the_same_inputs_give_the_same_bytes(tmp_path, bins):
    assert partial(tmp_path, bins, out="a").returncode == 0
    assert partial(tmp_path, bins, out="b").returncode == 0
    for f in sorted((tmp_path / "a").iterdir()):
        assert f.read_bytes() == (tmp_path / "b" / f.name).read_bytes(), f.name


def test_sha256sums_lists_every_file_with_its_digest(tmp_path, bins):
    assert partial(tmp_path, bins).returncode == 0
    d = tmp_path / "dist"
    sums = pkg.read_sums(str(d / "SHA256SUMS"))
    assert sorted(sums) == sorted(p.name for p in d.iterdir() if p.name != "SHA256SUMS")
    for name, digest in sums.items():
        assert hashlib.sha256((d / name).read_bytes()).hexdigest() == digest


@pytest.mark.parametrize("args, why", [
    (["--partial", "--packagers", "", "--version", "1.2"], "not a release version"),
    ([], "a release has every package and its SBOM"),
    (["--packagers", "deb,zip", "--partial"], "--packagers takes"),
])
def test_build_refuses_what_is_not_a_release(tmp_path, bins, args, why):
    a = ["build", "--version", VERSION, "--out", str(tmp_path / "dist")]
    for t in pkg.TARGETS:
        a += ["--bin", "%s=%s" % (t, bins[t])]
    done = run(*(a + args))
    assert done.returncode == 1 and why in done.stderr, done.stderr


def test_build_refuses_a_missing_target_and_a_used_directory(tmp_path, bins):
    done = build(tmp_path, bins, targets=["linux-x64"])
    assert done.returncode == 1 and "no binary for linux-arm64" in done.stderr
    assert partial(tmp_path, bins).returncode == 0
    again = partial(tmp_path, bins)
    assert again.returncode == 1 and "not empty" in again.stderr


def nfpm_path():
    nfpm = os.environ.get("NFPM") or shutil.which("nfpm")
    assert nfpm, "the packaging tests need nfpm (on PATH, or NFPM=<path>)"
    return nfpm


def _complete(tmp_path, bins, *extra):
    """A complete, signed-looking release, built by package.py with the real nfpm: what check
    --signed accepts."""
    sbom = tmp_path / "sbom.json"
    sbom.write_text('{"bomFormat": "CycloneDX"}')
    done = build(tmp_path, bins, "--nfpm", nfpm_path(), "--sbom", str(sbom), *extra, out="release")
    assert done.returncode == 0, done.stderr
    d = tmp_path / "release"
    for n in pkg.expected_files("brutor", VERSION) + ["SHA256SUMS"]:
        (d / (n + ".sigstore.json")).write_text("{}")
    return d


def _resum(d):
    pkg.write_sums(str(d), pkg.expected_files("brutor", VERSION))


def test_check_accepts_exactly_a_complete_release(tmp_path, bins):
    d = _complete(tmp_path, bins)
    done = run("check", "--version", VERSION, "--dir", str(d), "--signed")
    assert done.returncode == 0, done.stderr
    names = pkg.expected_files("brutor", VERSION)
    assert len([n for n in names if n.endswith((".deb", ".rpm", ".apk"))]) == 6
    assert len([n for n in names if n.endswith((".tar.gz", ".zip"))]) == 5


@pytest.mark.parametrize("plant, why", [
    (lambda d: (d / "extra.txt").write_text("x"), "not a file of the release"),
    (lambda d: (d / "install.sh.sigstore.json").unlink(), "has no Sigstore bundle"),
    (lambda d: (d / ("brutor-%s-linux-x64.tar.gz" % VERSION)).write_bytes(b"tampered"), "not its SHA256SUMS line"),
    (lambda d: (d / ("brutor_%s_arm64.deb" % VERSION)).unlink(), "listed but not there"),
    (lambda d: (d / "SHA256SUMS").write_text((d / "SHA256SUMS").read_text() * 2), "listed twice"),
    (lambda d: ((d / ("brutor-%s-linux-x64.tar.gz" % VERSION)).write_bytes(b"not an archive"), _resum(d)), "cannot be read"),
])
def test_check_refuses_each_plant(tmp_path, bins, plant, why):
    d = _complete(tmp_path, bins)
    plant(d)
    done = run("check", "--version", VERSION, "--dir", str(d), "--signed")
    assert done.returncode == 1 and why in done.stderr, done.stderr


def test_check_provenance_needs_a_cosign_provenance_bundle_of_every_file(tmp_path, bins):
    """--provenance (the Enterprise release, whose repository cannot use GitHub's attestations): every
    file has its SLSA provenance as a cosign bundle, <file>.provenance.sigstore.json, and only then."""
    d = _complete(tmp_path, bins)
    signed = pkg.expected_files("brutor", VERSION) + ["SHA256SUMS"]
    done = run("check", "--version", VERSION, "--dir", str(d), "--signed", "--provenance")
    assert done.returncode == 1 and "has no provenance bundle" in done.stderr, done.stderr
    for n in signed:
        (d / (n + ".provenance.sigstore.json")).write_text("{}")
    done = run("check", "--version", VERSION, "--dir", str(d), "--signed", "--provenance")
    assert done.returncode == 0, done.stderr
    # Without --provenance a provenance bundle is no file of the release.
    done = run("check", "--version", VERSION, "--dir", str(d), "--signed")
    assert done.returncode == 1 and "not a file of the release" in done.stderr, done.stderr


def test_check_provenance_is_of_a_signed_release_only(tmp_path, bins):
    d = _complete(tmp_path, bins)
    done = run("check", "--version", VERSION, "--dir", str(d), "--provenance")
    assert done.returncode != 0 and "--provenance needs --signed" in done.stderr, done.stderr


def _without(path, name):
    """Rewrite the archive at `path` without its member `name` (as an older package.py wrote it)."""
    if str(path).endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            kept = [(i, z.read(i)) for i in z.infolist() if not i.filename.endswith("/" + name)]
        with zipfile.ZipFile(path, "w") as z:
            for i, data in kept:
                z.writestr(i, data)
        return
    with tarfile.open(path) as tar:
        kept = [(m, tar.extractfile(m).read() if m.isfile() else None) for m in tar.getmembers()
                if not m.name.endswith("/" + name)]
    with tarfile.open(path, "w:gz") as tar:
        for m, data in kept:
            tar.addfile(m, io.BytesIO(data) if data is not None else None)


def _with_mode(path, name, mode):
    """Rewrite the archive at `path` with its member `name` at `mode` (a binary whose executable
    bit was lost on the way, through a workflow artifact, before it was archived)."""
    if str(path).endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            kept = [(i, z.read(i)) for i in z.infolist()]
        with zipfile.ZipFile(path, "w") as z:
            for i, data in kept:
                if i.filename.endswith("/" + name):
                    i.external_attr = (0o100000 | mode) << 16
                z.writestr(i, data)
        return
    with tarfile.open(path) as tar:
        kept = [(m, tar.extractfile(m).read() if m.isfile() else None) for m in tar.getmembers()]
    with tarfile.open(path, "w:gz") as tar:
        for m, data in kept:
            if m.name.endswith("/" + name):
                m.mode = mode
            tar.addfile(m, io.BytesIO(data) if data is not None else None)


def test_the_archives_carry_an_executable_binary_whatever_mode_it_arrived_with(tmp_path, bins):
    """The binaries reach the packaging job through workflow artifacts, which keep no Unix mode:
    they arrive 0644 (the fixture's too), and every archive still carries the binary 0755 and the
    licence files 0644."""
    assert all(not b.stat().st_mode & 0o111 for b in bins.values())
    assert partial(tmp_path, bins).returncode == 0
    d = tmp_path / "dist"
    archives = [pkg.archive_name("brutor", VERSION, t) for t in pkg.TARGETS]
    assert pkg.shipped_faults("brutor", str(d), archives) == []
    for name in archives:
        files = pkg.shipped(str(d / name))
        assert files[pkg.binary_path("brutor", name)][1] == 0o755, name
        assert all(files[p][1] == 0o644 for p in pkg.licence_paths("brutor", name).values()), name


@pytest.mark.parametrize("target", ["linux-x64", "windows-arm64", "darwin-universal"])
@pytest.mark.parametrize("member, mode, want", [("brutor", 0o644, "0755"), ("LICENSE", 0o755, "0644")])
def test_the_check_refuses_an_archive_whose_files_have_another_mode(tmp_path, bins, target, member, mode, want):
    assert partial(tmp_path, bins).returncode == 0
    d = tmp_path / "dist"
    name = pkg.archive_name("brutor", VERSION, target)
    if member == "brutor" and target.startswith("windows"):
        member = "brutor.exe"
    _with_mode(d / name, member, mode)
    faults = pkg.shipped_faults("brutor", str(d), [name])
    assert len(faults) == 1 and "has mode %04o, not %s" % (mode, want) in faults[0], faults


def test_the_check_refuses_an_archive_without_the_binary(tmp_path, bins):
    assert partial(tmp_path, bins).returncode == 0
    d = tmp_path / "dist"
    name = pkg.archive_name("brutor", VERSION, "linux-arm64")
    _without(d / name, "brutor")
    assert pkg.shipped_faults("brutor", str(d), [name]) == ["%s carries no binary (%s)" % (
        name, pkg.binary_path("brutor", name))]


def test_check_refuses_a_release_whose_binary_is_not_executable(tmp_path, bins):
    d = _complete(tmp_path, bins)
    name = pkg.archive_name("brutor", VERSION, "darwin-universal")
    _with_mode(d / name, "brutor", 0o644)
    _resum(d)
    done = run("check", "--version", VERSION, "--dir", str(d), "--signed")
    assert done.returncode == 1 and "%s: the binary" % name in done.stderr and "not 0755" in done.stderr, done.stderr


@pytest.mark.parametrize("target", ["linux-x64", "windows-arm64", "darwin-universal"])
@pytest.mark.parametrize("member", ["THIRD_PARTY_LICENSES", "LICENSE", "NOTICE"])
def test_check_refuses_an_archive_without_a_licence_file(tmp_path, bins, target, member):
    d = _complete(tmp_path, bins)
    name = pkg.archive_name("brutor", VERSION, target)
    _without(d / name, member)
    _resum(d)
    done = run("check", "--version", VERSION, "--dir", str(d), "--signed")
    assert done.returncode == 1 and "%s carries no %s" % (name, member) in done.stderr, done.stderr


@pytest.mark.parametrize("packager", pkg.PACKAGERS)
def test_check_refuses_a_package_without_the_third_party_licences(tmp_path, bins, packager, monkeypatch):
    """The deb, the rpm and the apk are each opened and read: a package nfpm wrote without the
    file (its entry left out of the configuration) is refused."""
    d = _complete(tmp_path, bins)
    real = pkg.render

    def without_notices(template, values):
        text = real(template, values)
        if template.endswith("nfpm.yaml.in"):
            text = re.sub(r"  - src: \"[^\"]*THIRD_PARTY_LICENSES\"\n(    .*\n)+", "", text)
            assert "THIRD_PARTY_LICENSES" not in text.split("contents:", 1)[1].split("rpm:", 1)[0]
        return text

    monkeypatch.setattr(pkg, "render", without_notices)
    monkeypatch.setenv("SOURCE_DATE_EPOCH", EPOCH)
    name = pkg.package_name("brutor", VERSION, "linux-arm64", packager)
    (d / name).unlink()
    pkg.nfpm_package(nfpm_path(), "brutor", VERSION, "linux-arm64", packager, str(bins["linux-arm64"]),
                     str(CLI_DIR), int(EPOCH), str(d))
    _resum(d)
    done = run("check", "--version", VERSION, "--dir", str(d), "--signed")
    assert done.returncode == 1 and "%s carries no THIRD_PARTY_LICENSES" % name in done.stderr, done.stderr
    assert done.stderr.count("carries no") == 1, done.stderr


def test_check_reads_the_licence_files_of_every_package(tmp_path, bins):
    d = _complete(tmp_path, bins)
    notices = (CLI_DIR / "THIRD_PARTY_LICENSES").read_bytes()
    for name in pkg.expected_files("brutor", VERSION):
        if name.endswith((".deb", ".rpm", ".apk")):
            files = pkg.shipped_files(str(d / name))
            assert files["usr/share/doc/brutor/THIRD_PARTY_LICENSES"] == notices, name
            assert files["usr/share/doc/brutor/copyright"] == (CLI_DIR / "LICENSE").read_bytes(), name
            assert files["usr/bin/brutor"] == bins["linux-x64" if "amd64" in name or "x86_64" in name else "linux-arm64"].read_bytes(), name
            # The binary arrived 0644 (as a workflow artifact does): each package installs it 0755.
            modes = pkg.shipped(str(d / name))
            assert modes["usr/bin/brutor"][1] == 0o755, name
            assert modes["usr/share/doc/brutor/THIRD_PARTY_LICENSES"][1] == 0o644, name


def test_check_refuses_a_release_whose_files_carry_different_notices(tmp_path, bins):
    """One release, one third-party licences file: an archive written from another tree is refused."""
    other = tmp_path / "other"
    other.mkdir()
    for n in pkg.LICENCE_FILES:
        shutil.copyfile(CLI_DIR / n, other / n)
    with open(other / "THIRD_PARTY_LICENSES", "a") as fh:
        fh.write("\n")
    d = _complete(tmp_path, bins)
    part = tmp_path / "part"
    done = run("build", "--version", VERSION, "--out", str(part), "--partial", "--packagers", "",
               "--licence-dir", str(other), "--bin", "linux-x64=%s" % bins["linux-x64"])
    assert done.returncode == 0, done.stderr
    name = pkg.archive_name("brutor", VERSION, "linux-x64")
    shutil.copyfile(part / name, d / name)
    _resum(d)
    done = run("check", "--version", VERSION, "--dir", str(d), "--signed")
    assert done.returncode == 1 and "2 different THIRD_PARTY_LICENSES files" in done.stderr, done.stderr


@pytest.mark.parametrize("plant, why", [
    (lambda t: None, None),
    (lambda t: t.unlink(), "no THIRD_PARTY_LICENSES in"),
    (lambda t: t.write_text("MIT\n"), "is not a third-party licences file"),
])
def test_build_takes_the_third_party_licences_from_the_licence_dir(tmp_path, bins, plant, why):
    licences = tmp_path / "licences"
    licences.mkdir()
    for n in pkg.LICENCE_FILES:
        shutil.copyfile(CLI_DIR / n, licences / n)
    plant(licences / "THIRD_PARTY_LICENSES")
    done = run("build", "--version", VERSION, "--out", str(tmp_path / "dist"), "--partial", "--packagers", "",
               "--licence-dir", str(licences), "--bin", "linux-x64=%s" % bins["linux-x64"])
    if why is None:
        assert done.returncode == 0, done.stderr
    else:
        assert done.returncode == 1 and why in done.stderr, done.stderr


def test_the_committed_notices_are_a_notices_file_and_each_plant_is_not():
    text = (CLI_DIR / "THIRD_PARTY_LICENSES").read_text()
    assert pkg.notices_faults(text) == []
    for plant, why in [
        (text.replace("Third-party licences: ", "Licences: ", 1), "no title line"),
        (text.replace(pkg.NOTICES_GENERATOR, "Written by hand.", 1), "no generator line"),
        (re.sub(r"Dependencies \((\d+)\)", lambda m: "Dependencies (%d)" % (int(m.group(1)) + 1), text, count=1), "lists"),
        (re.sub(r"\n(\S+) (\S+) (MIT OR Apache-2.0)\n", r"\n\1 \2\n", text, count=1), "without a licence"),
        (text.split("\n=====", 1)[0] + "\n", "no licence texts"),
        (text.replace("\n", "\r\n"), "CRLF"),
        ("", "no `Dependencies (N)` line"),
    ]:
        assert any(why in f for f in pkg.notices_faults(plant)), why


def test_the_homebrew_formula_names_each_archive_with_its_checksum(tmp_path, bins):
    d = _complete(tmp_path, bins)
    out = tmp_path / "brutor.rb"
    done = run("homebrew", "--version", VERSION, "--sums", str(d / "SHA256SUMS"), "--out", str(out))
    assert done.returncode == 0, done.stderr
    text = out.read_text()
    sums = pkg.read_sums(str(d / "SHA256SUMS"))
    for t in ("darwin-universal", "linux-x64", "linux-arm64"):
        name = "brutor-%s-%s.tar.gz" % (VERSION, t)
        assert "/releases/download/v%s/%s\"\n    sha256 \"%s\"" % (VERSION, name, sums[name]) in text.replace("      ", "    ")
    assert 'prefix.install "LICENSE", "NOTICE", "THIRD_PARTY_LICENSES"' in text
    assert "class Brutor < Formula" in text and 'version "%s"' % VERSION in text and "@" not in text.split("class", 1)[1].replace("@REPO", "")
    if shutil.which("ruby"):
        assert subprocess.run(["ruby", "-c", str(out)], capture_output=True).returncode == 0


def test_the_winget_manifests_are_the_three_of_one_version(tmp_path, bins):
    d = _complete(tmp_path, bins)
    out = tmp_path / "winget"
    done = run("winget", "--version", VERSION, "--sums", str(d / "SHA256SUMS"), "--out", str(out), "--date", "2026-11-26")
    assert done.returncode == 0, done.stderr
    docs = {p.name: yaml.safe_load(p.read_text()) for p in out.iterdir()}
    assert sorted(docs) == ["BrutorAI.Brutor.installer.yaml", "BrutorAI.Brutor.locale.en-US.yaml", "BrutorAI.Brutor.yaml"]
    for doc in docs.values():
        assert doc["PackageIdentifier"] == "BrutorAI.Brutor" and str(doc["PackageVersion"]) == VERSION
        assert doc["ManifestVersion"] == "1.10.0"
    inst = docs["BrutorAI.Brutor.installer.yaml"]
    sums = pkg.read_sums(str(d / "SHA256SUMS"))
    assert [i["Architecture"] for i in inst["Installers"]] == ["x64", "arm64"]
    for i in inst["Installers"]:
        name = "brutor-%s-windows-%s.zip" % (VERSION, i["Architecture"])
        assert i["InstallerUrl"].endswith("/v%s/%s" % (VERSION, name))
        assert i["InstallerSha256"] == sums[name].upper()
        (nested,) = i["NestedInstallerFiles"]
        assert nested == {"RelativeFilePath": "brutor-%s-windows-%s\\brutor.exe" % (VERSION, i["Architecture"]),
                          "PortableCommandAlias": "brutor"}
    assert str(inst["ReleaseDate"]) == "2026-11-26"
    # The zip winget unpacks carries the third-party licences beside brutor.exe; the locale points to them.
    with zipfile.ZipFile(d / pkg.archive_name("brutor", VERSION, "windows-x64")) as z:
        assert "brutor-%s-windows-x64/THIRD_PARTY_LICENSES" % VERSION in z.namelist()
    (doc,) = docs["BrutorAI.Brutor.locale.en-US.yaml"]["Documentations"]
    assert doc == {"DocumentLabel": "Third-party licences",
                   "DocumentUrl": "https://github.com/%s/blob/v%s/cli/THIRD_PARTY_LICENSES" % (pkg.PUBLIC_REPO, VERSION)}


def test_a_template_value_left_unset_is_refused(tmp_path):
    t = tmp_path / "t.in"
    t.write_text("@VERSION@ @MISSING@")
    with pytest.raises(pkg.Refused, match="MISSING"):
        pkg.render(str(t), {"VERSION": VERSION})


def test_the_nfpm_template_reads_only_what_package_py_fills_in():
    text = (PACKAGING / "nfpm.yaml.in").read_text()
    used = set(re.findall(r"@([A-Z_]+)@", text))
    src = (PACKAGING / "package.py").read_text()
    assert used and all('"%s":' % v in src for v in used), used
    doc = yaml.safe_load(re.sub(r"@([A-Z_]+)@", lambda m: "x" + m.group(1).lower(), text))
    assert doc["contents"][0] == {"src": "xbinary", "dst": "/usr/bin/brutor",
                                  "file_info": {"mode": 0o755, "owner": "root", "group": "root"}}
    assert doc["conflicts"] == doc["replaces"] == ["xconflicts"]
    dst = {c["src"]: c["dst"] for c in doc["contents"]}
    assert dst == {"xbinary": "/usr/bin/brutor", "xlicense": "/usr/share/doc/xpackage/copyright",
                   "xnotice": "/usr/share/doc/xpackage/NOTICE",
                   "xnotices": "/usr/share/doc/xpackage/THIRD_PARTY_LICENSES"}


def test_the_image_ships_the_archives_licence_files_where_its_label_says():
    d = (PACKAGING / "Dockerfile").read_text()
    assert "COPY --chmod=0644 THIRD_PARTY_LICENSES /usr/share/licenses/brutor/THIRD_PARTY_LICENSES\n" in d
    assert 'ai.brutor.third-party-licenses="/usr/share/licenses/brutor/THIRD_PARTY_LICENSES"' in d
    assert "COPY --chmod=0644 LICENSE NOTICE /usr/share/doc/brutor/\n" in d
    # The release builds the image from the signed archives' own licence files.
    workflow = (PACKAGING.parent.parent / ".github" / "workflows" / "cli-publish.yml").read_text()
    assert '"$top/LICENSE" "$top/NOTICE" "$top/THIRD_PARTY_LICENSES"' in workflow


# The real nfpm: cli.yml installs the pinned release; NFPM names one elsewhere.
def test_nfpm_writes_the_three_packages_of_a_linux_target(tmp_path, bins):
    nfpm = nfpm_path()
    done = build(tmp_path, bins, "--partial", "--nfpm", nfpm, targets=["linux-arm64"])
    assert done.returncode == 0, done.stderr
    names = sorted(p.name for p in (tmp_path / "dist").iterdir())
    assert names == sorted(["brutor-%s-linux-arm64.tar.gz" % VERSION, "brutor_%s_arm64.deb" % VERSION,
                            "brutor-%s-1.aarch64.rpm" % VERSION, "brutor-%s-r0.aarch64.apk" % VERSION,
                            "install.sh", "install.ps1", "SHA256SUMS"])
    again = build(tmp_path, bins, "--partial", "--nfpm", nfpm, targets=["linux-arm64"], out="again")
    assert again.returncode == 0, again.stderr
    for n in names:
        assert (tmp_path / "dist" / n).read_bytes() == (tmp_path / "again" / n).read_bytes(), "reproducible: " + n
