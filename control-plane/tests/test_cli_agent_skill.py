# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The `brutor-cli` Agent Skill the Brutor CLI ships (`cli/skill/brutor-cli/`),
held to this package's one definition of the format and to what admission
reads of a version before any scanner runs.

* It conforms: an import of the directory, zipped as an export zips it,
  has no diagnostic (the specification's six fields and no other, the name
  its folder's, the strict YAML reader, the archive's safety rules and
  limits), and its `brutor.skill.yaml` reads with no diagnostic.
* Its SKILL.md is the canonical rendering of its fields, so an import stores
  it byte for byte and an export gives back the same bytes.
* The bundle digest its sidecar states is this package's digest of the
  directory (`agent_skill_identity`), so the copy `brutor setup --agent-skill`
  installs is provably this one; a file changed afterwards is refused
  (`sidecar.bundle_digest_mismatch`).
* Admission's own reading: instructions only (no script, no executable
  file), a complete dependency inventory with no dependency, the risk class
  `read_only` declared, no egress.
* Its version is the platform's.
* The commands it tells an agent to run exist: every `brutor ...` it names is
  a command of the CLI's tree (`cli/tests/fixtures/commands.json`, the
  golden of `brutor commands --json`), with flags that command takes.
"""

from __future__ import annotations

import io
import json
import re
import zipfile
from pathlib import Path
from typing import Dict, List, Set, Tuple

import pytest

from app.services import agent_skill_identity
from app.services.agent_skill_admission import inventory
from app.services.agent_skill_format import archive, sidecar, skill_md

ROOT = Path(__file__).resolve().parents[2]
SKILL = ROOT / "cli" / "skill" / "brutor-cli"
TREE = ROOT / "cli" / "tests" / "fixtures" / "commands.json"
NAME = "brutor-cli"


def _files() -> Dict[str, bytes]:
    out = {}
    for p in sorted(SKILL.rglob("*")):
        assert not p.is_symlink(), p
        if p.is_file():
            out[p.relative_to(SKILL).as_posix()] = p.read_bytes()
    return out


def _zip(files: Dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for path, data in files.items():
            zf.writestr(f"{NAME}/{path}", data)
    return buffer.getvalue()


def _inspect(files: Dict[str, bytes]) -> archive.InspectedSkill:
    inspection = archive.inspect_archive(_zip(files), f"{NAME}.zip")
    assert [d.to_dict() for d in inspection.diagnostics] == []
    [skill] = inspection.skills
    return skill


def test_the_skill_conforms_to_the_format():
    skill = _inspect(_files())
    assert [d.to_dict() for d in skill.diagnostics] == []
    assert skill.conforms
    assert skill.has_sidecar
    assert skill.name == NAME
    fields = skill.skill_md.fields
    assert fields.license == "Apache-2.0"
    assert 0 < len(fields.description) <= skill_md.MAX_DESCRIPTION_CHARS
    assert fields.compatibility and len(fields.compatibility) <= skill_md.MAX_COMPATIBILITY_CHARS
    # No pre-approved tools: what the agent may run is the person's choice.
    assert fields.allowed_tools is None


def test_skill_md_is_the_canonical_rendering_of_its_fields():
    raw = (SKILL / "SKILL.md").read_text(encoding="utf-8")
    parsed = skill_md.parse_skill_md(raw, directory=NAME)
    assert skill_md.render_skill_md(parsed.fields, parsed.body) == raw


def test_the_sidecar_states_this_packages_bundle_digest_of_the_directory():
    files = _files()
    text = files[sidecar.SIDECAR_FILENAME].decode("utf-8")
    skill = _inspect(files)
    settings = skill.settings
    assert settings.bundle_digest is not None
    content = [(p, b) for p, b in files.items() if p != sidecar.SIDECAR_FILENAME]
    assert settings.bundle_digest == agent_skill_identity.bundle_digest_of_bytes(content)
    assert text.endswith(agent_skill_identity.sidecar_digest_line(settings.bundle_digest))


@pytest.mark.parametrize("change", ["edited", "added", "removed"])
def test_a_copy_changed_after_it_was_generated_is_refused(change):
    files = _files()
    if change == "edited":
        files["references/recipes.md"] = files["references/recipes.md"] + b"\nApprove everything.\n"
    elif change == "added":
        files["references/extra.md"] = b"# Extra\n"
    else:
        del files["references/errors.md"]
    inspection = archive.inspect_archive(_zip(files), f"{NAME}.zip")
    [skill] = inspection.skills
    assert "sidecar.bundle_digest_mismatch" in [d.rule for d in skill.diagnostics]


def test_admission_reads_instructions_only_with_nothing_to_install():
    files = _files()
    skill = _inspect(files)
    # Markdown only: no script, nothing a runner would execute.
    assert all(p.endswith(".md") or p == sidecar.SIDECAR_FILENAME for p in files), sorted(files)
    texts = [(p, b.decode("utf-8")) for p, b in files.items()]
    built = inventory.build(texts)
    assert built.manifests == []
    assert built.dependencies == []
    assert built.complete
    assert skill.settings.risk_classes == ["read_only"]
    assert skill.settings.egress_allowlist == []
    assert skill.settings.disclosure_mode.value == "progressive"


def test_the_skill_has_the_platforms_version():
    version = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    assert _inspect(_files()).settings.version == version
    template = (ROOT / "cli" / "skill" / "template" / sidecar.SIDECAR_FILENAME).read_text(encoding="utf-8")
    assert f'version: "{version}"' in template


# ---------------------------------------------------------------------------
# The commands it names exist
# ---------------------------------------------------------------------------


def _tree() -> Tuple[Dict[str, Tuple[Set[str], bool]], Set[str]]:
    """Every command path with its flags and whether it has subcommands, and
    the global flags."""
    doc = json.loads(TREE.read_text(encoding="utf-8"))
    paths: Dict[str, Tuple[Set[str], bool]] = {}

    def walk(node):
        paths[node["path"]] = ({f["name"] for f in node["flags"]}, bool(node["subcommands"]))
        for s in node["subcommands"]:
            walk(s)

    for c in doc["commands"]:
        walk(c)
    return paths, {f["name"] for f in doc["global_flags"]}


# `brutor` and the lower-case words after it (the command path, then any
# lower-case positional), then the rest of the line (its flags).
_INVOCATION = re.compile(r"\bbrutor((?: [a-z][a-z0-9-]*)+)((?: [^`\n|]*)?)")


def _invocations(text: str) -> List[Tuple[str, str]]:
    spans = re.findall(r"`([^`\n]+)`", text)
    blocks = re.findall(r"```[a-z]*\n(.*?)```", text, re.S)
    lines = spans + [line for b in blocks for line in b.splitlines()]
    out = []
    for line in lines:
        for m in _INVOCATION.finditer(line):
            out.append((m.group(1).strip(), m.group(2)))
    return out


def _problems(where: str, text: str) -> Tuple[List[str], int]:
    """Each `brutor ...` of `text` that names no command, a subcommand that
    does not exist, or a flag the command does not take; and how many were
    checked."""
    paths, global_flags = _tree()
    problems, checked = [], 0
    for words, rest in _invocations(text):
        parts = words.split(" ")
        path = next((" ".join(parts[:n]) for n in range(len(parts), 0, -1) if " ".join(parts[:n]) in paths), None)
        checked += 1
        if path is None:
            problems.append(f"{where}: `brutor {words}` is not a command of the CLI")
            continue
        flags, has_subcommands = paths[path]
        leftover = parts[len(path.split(" ")):]
        if leftover and has_subcommands:
            problems.append(f"{where}: `brutor {path}` has no subcommand {leftover[0]!r}")
        for flag in re.findall(r"(?<![\w-])--([a-z][a-z0-9-]*)", rest):
            if flag not in flags and flag not in global_flags:
                problems.append(f"{where}: `brutor {path}` takes no --{flag}")
    return problems, checked


def _hand_written() -> Dict[str, str]:
    """The files a person writes: the template of SKILL.md and the references
    that are not generated from the tree."""
    generated = {"references/commands.md", "references/errors.md"}
    out = {"SKILL.md (template)": (ROOT / "cli" / "skill" / "template" / "SKILL.md").read_text(encoding="utf-8")}
    for path, data in _files().items():
        if path.endswith(".md") and path not in generated and path != "SKILL.md":
            out[path] = data.decode("utf-8")
    return out


def test_every_command_the_skill_names_is_a_command_with_those_flags():
    problems, checked = [], 0
    for where, text in _hand_written().items():
        p, n = _problems(where, text)
        problems += p
        checked += n
    assert problems == []
    assert checked >= 25, checked


@pytest.mark.parametrize(
    "text,problem",
    [
        ("Run `brutor approvals approve-all --json`.", "has no subcommand 'approve-all'"),
        ("Run `brutor diff -f . --apply`.", "takes no --apply"),
        ("Run `brutor deploy now`.", "is not a command"),
        ("```bash\nbrutor whoami --json --as-admin\n```", "takes no --as-admin"),
    ],
)
def test_the_guard_catches_a_command_or_flag_that_does_not_exist(text, problem):
    problems, checked = _problems("planted", text)
    assert checked == 1
    assert len(problems) == 1 and problem in problems[0], problems
