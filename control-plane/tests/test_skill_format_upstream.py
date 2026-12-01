# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The format against the upstream Agent Skills project, pinned at
83021e2be457a9b6679148719c1f6074f0ad975e (fixtures:
`tests/agent_skills_upstream/`, Apache-2.0, see its NOTICE).

* Every upstream case (the specification's examples, the reference
  validator's and parser's test cases) gets the diagnostics the fixture
  says, and the reference validator `skills-ref` agrees on valid/invalid,
  except where the fixture records a deviation (a non-ASCII name: the
  specification says a-z, `skills-ref` accepts any lower-case letter).
* Every SKILL.md this product renders validates with `skills-ref`, and
  `skills-ref` reads from it exactly the fields that were rendered, for
  values chosen to break a careless YAML writer.
* Every bundle the admin export produces validates with `skills-ref`.

The reference validator runs in its own interpreter (`python -I`, its
pinned dependencies only), built by `scripts/skills_ref_env.sh`, which
prints `BRUTOR_SKILLS_REF_PYTHON` and `BRUTOR_SKILLS_REF_SRC`. Without them
the `skills-ref` tests skip, unless `BRUTOR_SKILLS_REF=required`, which
fails them instead.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import zipfile
from pathlib import Path

import pytest

from app.services.agent_skill_format import skill_md as skill_md_format
from app.services.agent_skill_format.diagnostics import UPSTREAM_REVISION
from app.services.agent_skill_format.skill_md import SkillFields, render_skill_md

HERE = Path(__file__).resolve().parent / "agent_skills_upstream"
FIXTURES = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
CASES = FIXTURES["cases"]


def _skills_ref():
    python, src = os.environ.get("BRUTOR_SKILLS_REF_PYTHON"), os.environ.get("BRUTOR_SKILLS_REF_SRC")
    if python and src:
        return python, src
    message = "needs the pinned skills-ref: scripts/skills_ref_env.sh, then BRUTOR_SKILLS_REF_PYTHON/_SRC"
    if os.environ.get("BRUTOR_SKILLS_REF") == "required":
        pytest.fail(message)
    pytest.skip(message)


def _run_skills_ref(dirs, *, properties=False):
    python, src = _skills_ref()
    args = [python, "-I", str(HERE / "run_skills_ref.py"), src] + (["--properties"] if properties else [])
    proc = subprocess.run(args + [str(d) for d in dirs], capture_output=True, text=True, timeout=300,
                          cwd=str(HERE), env={"PATH": os.environ.get("PATH", ""), "LC_ALL": "C.UTF-8"})
    assert proc.returncode == 0, proc.stderr[-3000:]
    return json.loads(proc.stdout)


def _write(root: Path, directory: str, text: str, extra=None) -> Path:
    d = root / directory
    d.mkdir(parents=True)
    (d / "SKILL.md").write_text(text, encoding="utf-8")
    for path, data in (extra or {}).items():
        (d / path).parent.mkdir(parents=True, exist_ok=True)
        (d / path).write_bytes(data)
    return d


def test_the_fixtures_and_the_code_pin_the_same_revision():
    assert FIXTURES["upstream"]["revision"] == UPSTREAM_REVISION
    assert UPSTREAM_REVISION in (HERE / "NOTICE").read_text()
    assert "Apache License" in (HERE / "LICENSE").read_text()


@pytest.mark.parametrize("case", CASES, ids=[c["id"] for c in CASES])
def test_each_upstream_case_gets_the_expected_diagnostics(case):
    parsed, found = skill_md_format.check_skill_md(case["skill_md"], directory=case["directory"])
    assert sorted({d.rule for d in found}) == sorted(case["brutor_rules"]), [d.message for d in found]
    assert (parsed is not None) == (not case["brutor_rules"])


def test_the_reference_validator_agrees_except_where_a_deviation_is_recorded(tmp_path):
    dirs = {c["id"]: _write(tmp_path / c["id"], c["directory"], c["skill_md"]) for c in CASES}
    results = _run_skills_ref(dirs.values())
    for case in CASES:
        upstream_valid = results[str(dirs[case["id"]])] == []
        assert upstream_valid == case["upstream_valid"], (case["id"], results[str(dirs[case["id"]])])
        brutor_valid = not case["brutor_rules"]
        if upstream_valid != brutor_valid:
            # Stricter, never looser, and only where recorded.
            assert upstream_valid and case.get("deviation"), case["id"]


# Values a careless YAML writer gets wrong: reserved words, numbers, quotes,
# backslashes, colons, comments, indicators, Unicode, line breaks, tabs.
TRICKY = [
    "null", "true", "yes", "on", "~", "1e3", "0x1F", "012", "1.0", "- item", "? key", ": colon", "a: b",
    "# not a comment", "quote \" inside", "single ' inside", "back\\slash", "{flow}", "[list]", "&anchor",
    "*alias", "!tag", "%directive", "@at", "`tick`", "|block", ">fold", "line one\nline two", "tab\there",
    "trailing colon:", "Ünïcødé 漢字 😀", "---", "...", "x" * 500,
]


def _tricky_skills():
    for i, value in enumerate(TRICKY):
        name = f"tricky-{i}"
        yield name, SkillFields(
            name=name, description=value, license=value[:1024], compatibility=value[:500],
            metadata={value[:256]: value, "plain": value}, allowed_tools=value,
        ), f"# Body {i}\n\n{value}\n"


def test_what_the_renderer_writes_reads_back_identically_here():
    for _name, fields, body in _tricky_skills():
        text = render_skill_md(fields, body)
        parsed = skill_md_format.parse_skill_md(text, directory=fields.name)
        assert parsed.fields == fields and parsed.body == body
        assert render_skill_md(parsed.fields, parsed.body) == text  # a fixed point


def test_skills_ref_validates_every_rendering_and_reads_the_same_fields(tmp_path):
    rendered = {name: (fields, render_skill_md(fields, body)) for name, fields, body in _tricky_skills()}
    dirs = {name: _write(tmp_path, name, text) for name, (_f, text) in rendered.items()}
    assert {d: e for d, e in _run_skills_ref(dirs.values()).items() if e} == {}
    props = _run_skills_ref(dirs.values(), properties=True)
    for name, (fields, _text) in rendered.items():
        got = props[str(dirs[name])]
        # skills-ref's reader strips the description (its validator does not).
        assert got["description"] == fields.description.strip(), name
        assert (got["license"], got["compatibility"], got["allowed-tools"]) == (
            fields.license, fields.compatibility, fields.allowed_tools), name
        assert got["metadata"] == dict(fields.metadata), name


# --- the export --------------------------------------------------------------------------------


@pytest.fixture()
def h():
    from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
    from app.api.v1.endpoints.admin.agent_skills_export import create_agent_skills_export_router
    from app.core.logging_system import BrutorLogger
    from tests.admin_endpoint_harness import build_admin_harness

    logger = BrutorLogger("test-skill-format-upstream")
    harness = build_admin_harness([create_agent_skills_admin_router(logger=logger),
                                   create_agent_skills_export_router(logger)])
    yield harness
    harness.close()


SIDECAR = (
    "format: brutor.skill/1\nversion: \"2.3.4\"\nrisk_classes: [read_only]\n"
    "gateway:\n  approval_required: true\n  tags: [docs]\n"
)


def _zip(entries):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buffer.getvalue()


def test_every_exported_bundle_validates_with_skills_ref(h, tmp_path):
    valid = [c for c in CASES if not c["brutor_rules"]]
    entries = {}
    for c in valid:
        folder = c["directory"] if not any(e.startswith(c["directory"] + "/") for e in entries) else None
        if folder is None:
            continue
        entries[f"{folder}/SKILL.md"] = c["skill_md"]
        entries[f"{folder}/brutor.skill.yaml"] = SIDECAR
        entries[f"{folder}/references/REFERENCE.md"] = "See it.\n"
        entries[f"{folder}/assets/logo.bin"] = b"\x00\x01\x02binary"
    for name, fields, body in list(_tricky_skills())[:8]:
        entries[f"{name}/SKILL.md"] = render_skill_md(fields, body)
    r = h.client.post("/v1/admin/agent-skills/import", files=[("files", ("all.zip", _zip(entries), "application/zip"))],
                      headers=h.headers())
    assert r.status_code == 200, r.text
    imported = [x for x in r.json()["results"] if x["status"] == "imported"]
    assert len(imported) == len({k.split("/", 1)[0] for k in entries}), r.json()["results"]

    out = tmp_path / "exports"
    exported = []
    from app.middleware.rate_limit import limiter_of

    for item in imported:
        # Many exports, in a test's second: a later minute for the export limit each time.
        limiter_of(h.app).reset_local()
        first = h.client.post(f"/v1/admin/agent-skills/{item['skill_id']}/export", headers=h.headers())
        second = h.client.post(f"/v1/admin/agent-skills/{item['skill_id']}/export", headers=h.headers())
        assert first.status_code == 200 and first.content == second.content, first.text
        target = out / item["skill_id"]
        with zipfile.ZipFile(io.BytesIO(first.content)) as zf:
            zf.extractall(target)
            names = zf.namelist()
        (top,) = {n.split("/", 1)[0] for n in names}
        assert top == item["skill_name"]
        exported.append(target / top)
    results = _run_skills_ref(exported)
    assert {d: e for d, e in results.items() if e} == {}
    sidecars = [d for d in exported if (d / "brutor.skill.yaml").exists()]
    assert sidecars and all((d / "brutor.skill.yaml").read_text().startswith("format: brutor.skill/1\n")
                            for d in sidecars)
