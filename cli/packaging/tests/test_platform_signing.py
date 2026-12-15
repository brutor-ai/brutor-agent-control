# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Platform signing (the Apple Developer ID and notarisation, Authenticode) is decided once per
platform from the credentials the release environment holds: all of them sign, none publishes the
binaries not platform-signed with a warning and a release-notes section that says so, some is
refused. The Sigstore signature, the provenance and the checksums do not depend on it.

    python -m pytest cli/packaging/tests/test_platform_signing.py
"""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
PACKAGING = HERE.parent
sys.path.insert(0, str(PACKAGING))
import package as pkg  # noqa: E402

WORKFLOWS = PACKAGING.parent.parent / ".github" / "workflows"
# The Enterprise CLI (cli/enterprise) and its publish workflow are not exported: in the Community
# tree its cases are skipped; wherever cli/enterprise is present, its workflow must be too.
ENTERPRISE_CLI = PACKAGING.parent / "enterprise"
enterprise_cli = pytest.mark.skipif(not ENTERPRISE_CLI.is_dir(),
                                    reason="the Community tree has no Enterprise CLI (cli/enterprise)")
ALL_NAMES = [n for _, names in pkg.PLATFORM_SIGNING.values() for n in names] + [
    n for names in pkg.CHANNELS.values() for n in names]


def decide(tmp_path, platform, present=(), command="platform-signing"):
    """package.py platform-signing as the workflow step runs it: the credentials in the environment
    (a set one has a value, an absent one is the empty string GitHub gives a missing secret)."""
    out, summary = tmp_path / "output", tmp_path / "summary"
    env = {k: v for k, v in os.environ.items() if k not in ALL_NAMES}
    env.update({n: "" for n in ALL_NAMES})
    env.update({n: "value-of-" + n for n in present})
    env.update({"GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary)})
    done = subprocess.run([sys.executable, str(PACKAGING / "package.py"), command, platform],
                          capture_output=True, text=True, env=env)
    return done, (out.read_text() if out.exists() else ""), (summary.read_text() if summary.exists() else "")


@pytest.mark.parametrize("platform", sorted(pkg.PLATFORM_SIGNING))
def test_without_any_credential_the_binaries_are_published_not_platform_signed_and_it_says_so(tmp_path, platform):
    done, output, summary = decide(tmp_path, platform)
    assert done.returncode == 0, done.stderr
    assert output == "signing=none\n"
    assert re.search(r"^::warning title=%s binaries NOT platform-signed::" % platform, done.stdout, re.M), done.stdout
    assert "NOT platform-signed" in summary


@pytest.mark.parametrize("platform", sorted(pkg.PLATFORM_SIGNING))
def test_with_every_credential_the_binaries_are_platform_signed(tmp_path, platform):
    mode, names = pkg.PLATFORM_SIGNING[platform]
    done, output, summary = decide(tmp_path, platform, names)
    assert done.returncode == 0, done.stderr
    assert output == "signing=%s\n" % mode
    assert "::warning" not in done.stdout and summary == ""


@pytest.mark.parametrize("platform", sorted(pkg.PLATFORM_SIGNING))
def test_some_credentials_but_not_all_are_refused_and_no_value_is_printed(tmp_path, platform):
    _, names = pkg.PLATFORM_SIGNING[platform]
    done, output, _ = decide(tmp_path, platform, names[:1])
    assert done.returncode == 1
    assert output == ""
    assert "::error title=Platform signing (%s)::" % platform in done.stdout
    assert names[0] in done.stdout and names[-1] in done.stdout
    assert "value-of-" not in done.stdout + done.stderr


def note(tmp_path, body, *args):
    (tmp_path / "body.md").write_text(body)
    done = subprocess.run([sys.executable, str(PACKAGING / "package.py"), "signing-note", "--body",
                           str(tmp_path / "body.md"), "--out", str(tmp_path / "notes.md"), *args],
                          capture_output=True, text=True)
    return done, (tmp_path / "notes.md").read_text() if (tmp_path / "notes.md").exists() else ""


def test_the_release_notes_say_which_binaries_are_not_platform_signed_and_keep_the_rest(tmp_path):
    done, notes = note(tmp_path, "Highlights.\n\nChangelog: https://docs.brutor.ai/changelog/\n",
                       "--macos", "none", "--windows", "none")
    assert done.returncode == 0, done.stderr
    assert notes.startswith("Highlights.\n\nChangelog: https://docs.brutor.ai/changelog/\n\n" + pkg.NOTE_BEGIN)
    assert notes.rstrip("\n").endswith(pkg.NOTE_END)
    assert "| macOS (universal) | **Not platform-signed**: not signed with an Apple Developer ID and not notarised |" in notes
    assert "| Windows x64 and arm64 | **Not platform-signed**: not signed with Authenticode |" in notes
    assert pkg.UNSIGNED_DOCS in notes
    assert "Sigstore" in notes and "SLSA" in notes


def test_the_section_is_replaced_not_repeated_and_a_signed_release_says_signed(tmp_path):
    _, first = note(tmp_path, "Highlights.\n", "--macos", "none", "--windows", "none")
    done, notes = note(tmp_path, first + "\nWritten after.\n", "--macos", "developer-id", "--windows", "authenticode",
                       "--edition", "enterprise")
    assert done.returncode == 0, done.stderr
    assert notes.count(pkg.NOTE_BEGIN) == 1 and notes.count(pkg.NOTE_END) == 1
    assert "Not platform-signed" not in notes and pkg.UNSIGNED_DOCS not in notes
    assert "signed with the Developer ID (hardened runtime, secure timestamp) and notarised" in notes
    assert "(the enterprise build)" in notes
    assert notes.startswith("Highlights.\n\n" + pkg.NOTE_BEGIN) and notes.endswith("\nWritten after.\n")


def test_empty_notes_get_the_section_alone_and_a_broken_section_is_refused(tmp_path):
    _, notes = note(tmp_path, "", "--macos", "none", "--windows", "authenticode")
    assert notes.startswith(pkg.NOTE_BEGIN)
    done, _ = note(tmp_path, "x\n" + pkg.NOTE_BEGIN + "\nno end\n", "--macos", "none", "--windows", "none")
    assert done.returncode == 1 and "broken platform-signing section" in done.stderr


@pytest.mark.parametrize("mode", ["", "signed", "unsigned"])
def test_a_mode_the_build_did_not_report_is_refused(tmp_path, mode):
    done, _ = note(tmp_path, "x\n", "--macos", mode, "--windows", "none")
    assert done.returncode != 0


# ---------------------------------------------------------------------------
# The workflows use the one decision
# ---------------------------------------------------------------------------

def test_the_build_decides_each_platform_once_and_signs_only_when_it_says_so():
    text = (WORKFLOWS / "cli-build.yml").read_text()
    assert text.count("cli/packaging/package.py platform-signing macos") == 1
    assert text.count("cli/packaging/package.py platform-signing windows") == 1
    assert "continue-on-error" not in text
    for name in [n for _, names in pkg.PLATFORM_SIGNING.values() for n in names]:
        assert "%s: ${{ secrets.%s }}" % (name, name) in text, name
    # Every step that signs, notarises or logs in to the vault runs on the decision alone.
    for step in ("Sign with the Developer ID", "Notarise", "azure/login", "Sign with Authenticode"):
        at = text.index(step)
        block = text[text.rfind("\n      - ", 0, at):text.find("\n      - ", at)]
        assert re.search(r"if: steps\.signing\.outputs\.signing == '(developer-id|authenticode)'", block), step
    assert "macos_signing:" in text and "windows_signing:" in text


@pytest.mark.parametrize("workflow, edition", [
    ("cli-publish.yml", "community"),
    pytest.param("cli-enterprise-publish.yml", "enterprise", marks=enterprise_cli)])
def test_each_release_writes_the_platform_signing_section_of_its_notes(workflow, edition):
    text = (WORKFLOWS / workflow).read_text()
    assert "needs.build.outputs.macos_signing" in text and "needs.build.outputs.windows_signing" in text
    assert "package.py signing-note" in text
    if edition == "enterprise":
        assert "--edition enterprise" in text[text.index("package.py signing-note"):]
    for artifact in ("release-darwin-universal/brutor", "release-windows/bin-windows-x64/brutor.exe",
                     "release-windows/bin-windows-arm64/brutor.exe"):
        assert artifact in text, artifact
    assert "signed-darwin-universal" not in text and "signed-windows" not in text


# ---------------------------------------------------------------------------
# The package channels (Homebrew, winget): published only with their credentials
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", sorted(pkg.CHANNELS))
def test_a_channel_without_its_credentials_is_skipped_and_says_so(tmp_path, name):
    done, output, summary = decide(tmp_path, name, command="channel")
    assert done.returncode == 0, done.stderr
    assert output == "publish=false\n"
    assert re.search(r"^::warning title=%s NOT published::" % name, done.stdout, re.M), done.stdout
    assert "NOT published" in summary


@pytest.mark.parametrize("name", sorted(pkg.CHANNELS))
def test_a_channel_with_its_credentials_publishes(tmp_path, name):
    done, output, summary = decide(tmp_path, name, pkg.CHANNELS[name], command="channel")
    assert done.returncode == 0, done.stderr
    assert output == "publish=true\n" and "::warning" not in done.stdout and summary == ""


def test_part_of_a_credential_set_is_refused_without_printing_a_value(monkeypatch, capsys):
    monkeypatch.setenv("FIRST_TOKEN", "value-of-first")
    monkeypatch.delenv("SECOND_TOKEN", raising=False)
    with pytest.raises(pkg.Refused):
        pkg.configured(("FIRST_TOKEN", "SECOND_TOKEN"), "Channel (x)", "all or none")
    out = capsys.readouterr().out
    assert "::error title=Channel (x)::" in out and "SECOND_TOKEN" in out and "value-of-first" not in out
    monkeypatch.setenv("SECOND_TOKEN", "v")
    assert pkg.configured(("FIRST_TOKEN", "SECOND_TOKEN"), "Channel (x)", "all or none") is True


def test_the_notes_say_which_channels_are_not_published_and_how_to_install_instead(tmp_path):
    done, notes = note(tmp_path, "Highlights.\n", "--macos", "none", "--windows", "none",
                       "--homebrew", "false", "--winget", "true")
    assert done.returncode == 0, done.stderr
    assert "| Homebrew (`brew install brutor-ai/tap/brutor`) | **Not published** (no credentials configured) |" in notes
    assert "| winget (`winget install BrutorAI.Brutor`) | published |" in notes
    assert pkg.INSTALL_DOCS in notes and notes.index("## Package channels") < notes.index(pkg.NOTE_END)
    done, _ = note(tmp_path, "x\n", "--macos", "none", "--windows", "none", "--homebrew", "false")
    assert done.returncode == 1 and "go together" in done.stderr


def test_each_channel_job_runs_on_the_one_decision_and_the_notes_carry_it():
    text = (WORKFLOWS / "cli-publish.yml").read_text()
    assert "continue-on-error" not in text
    for name, (secret,) in pkg.CHANNELS.items():
        assert text.count("cli/packaging/package.py channel %s" % name) == 1
        job = text[text.index("\n  %s:\n" % name):]
        head = job[:job.index("    steps:")]
        assert "needs: [preflight, publish, channels]" in head
        assert "if: needs.channels.outputs.%s == 'true'" % name in head
        assert "::error::the release environment has no %s" % secret not in text
    assert '--homebrew "$HOMEBREW_PUBLISH" --winget "$WINGET_PUBLISH"' in text


@enterprise_cli
def test_the_enterprise_release_publishes_to_no_package_channel():
    assert "homebrew" not in (WORKFLOWS / "cli-enterprise-publish.yml").read_text().split("\njobs:")[1]
