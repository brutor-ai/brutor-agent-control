# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The Agent Skills format's one parser, one name rule, one YAML reader, the
settings file and the archive reader (`app/services/agent_skill_format`),
and the dry-run conformance report over HTTP.

Upstream cases and the reference validator: `test_skill_format_upstream.py`.
The defects this replaced: `test_skill_format_defects.py`.
"""

from __future__ import annotations

import io
import stat
import zipfile

import pytest

from app.constants import agent_skill as limits
from app.services.agent_skill_format import archive, names, sidecar, skill_md, yaml_strict
from app.services.agent_skill_format.diagnostics import BRUTOR, SPEC, FormatRefused


def _rules(text, directory="a"):
    return [d.rule for d in skill_md.check_skill_md(text, directory=directory)[1]]


def _md(front="", body="b\n", name="a"):
    return f"---\nname: {name}\ndescription: d\n{front}---\n{body}"


# --- names --------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", ["a", "0", "9lives", "a-b", "a1-b2-c3", "x" * 64])
def test_valid_names(name):
    assert names.name_diagnostics(name) == [] and names.validate_name(name) == name


@pytest.mark.parametrize("name,rule", [
    ("", "name.length"), ("x" * 65, "name.length"), ("A", "name.characters"), ("a_b", "name.characters"),
    ("a.b", "name.characters"), ("é", "name.characters"), ("a b", "name.characters"), ("-a", "name.hyphen_edge"),
    ("a-", "name.hyphen_edge"), ("a--b", "name.consecutive_hyphens"), (7, "name.type"),
])
def test_invalid_names(name, rule):
    assert rule in [d.rule for d in names.name_diagnostics(name)]
    with pytest.raises(ValueError):
        names.validate_name(name)


def test_every_name_rule_is_reported_at_once():
    assert {d.rule for d in names.name_diagnostics("-A--", directory="b")} == {
        "name.characters", "name.hyphen_edge", "name.consecutive_hyphens", "name.directory_mismatch"}


def test_there_is_one_name_rule_in_the_code():
    import pathlib
    import re

    app = pathlib.Path(__file__).resolve().parents[1] / "app"
    pattern = re.compile(r"SKILL_NAME_PATTERN|_SKILL_NAME_RE|\[a-z\]\[a-z0-9-\]|\[a-z0-9\]\(\?:\[a-z0-9")
    hits = [rel for p in app.rglob("*.py")
            if "skill" in (rel := str(p.relative_to(app))).lower() and rel != "services/agent_skill_format/names.py"
            and pattern.search(p.read_text(encoding="utf-8"))]
    assert hits == [], hits


# --- the YAML reader ----------------------------------------------------------------------------


@pytest.mark.parametrize("front,rule", [
    ("description: e\n", "yaml.duplicate_key"),
    ("license: !!python/object:os.system x\n", "yaml.tag"),
    ("license: !custom x\n", "yaml.tag"),
    ("license: &a x\ncompatibility: *a\n", "yaml.anchor"),
    ("metadata:\n  ? [a, b]\n  : c\n", "yaml.complex_key"),
    ("metadata: {a: {b: {c: {d: {e: f}}}}}\n", "yaml.depth"),
    ("license: [unclosed\n", "yaml.syntax"),
    ("license: \"\\x01\"\n", "yaml.character"),
    ("license: \"\\u2028\"\n", "yaml.character"),
    ("license: \"\\uFEFF\"\n", "yaml.character"),
])
def test_the_yaml_reader_refuses(front, rule):
    assert _rules(_md(front)) == [rule]


def test_a_directive_is_refused():
    assert yaml_strict.load.__doc__
    with pytest.raises(yaml_strict.YamlRefused) as e:
        yaml_strict.load("%YAML 1.1\n---\na: b\n", max_bytes=1000)
    assert e.value.diagnostic.rule == "yaml.directive"


def test_an_alias_bomb_is_refused_before_it_expands():
    bomb = "a: &a [x, x]\nb: &b [*a, *a]\nc: &c [*b, *b]\n"
    with pytest.raises(yaml_strict.YamlRefused) as e:
        yaml_strict.load(bomb, max_bytes=1000)
    assert e.value.diagnostic.rule == "yaml.anchor"


def test_the_frontmatter_has_a_size_limit():
    big = "x" * (skill_md.MAX_FRONTMATTER_BYTES + 1)
    assert _rules(_md(f"license: {big}\n")) == ["yaml.too_large"]


def test_every_scalar_is_the_string_it_is_written_as():
    doc = yaml_strict.load("a: 1.0\nb: yes\nc: null\nd: 2026-11-25\ne: ~\nf: 0x1F\n", max_bytes=1000)
    assert doc == {"a": "1.0", "b": "yes", "c": "null", "d": "2026-11-25", "e": "~", "f": "0x1F"}


def test_a_carriage_return_is_allowed_only_before_a_line_feed():
    assert _rules("---\r\nname: a\r\ndescription: d\r\n---\r\nbody\r\n") == []
    assert _rules(_md("license: a\rb\n")) == ["yaml.character"]


# --- SKILL.md -----------------------------------------------------------------------------------


def test_the_body_is_what_follows_the_closing_line_unchanged():
    parsed = skill_md.parse_skill_md("---\nname: a\ndescription: d\n---\n\n  # Title\n\n", directory="a")
    assert parsed.body == "\n  # Title\n\n"


def test_a_body_that_starts_with_a_second_frontmatter_is_refused():
    assert _rules(_md(body="---\nname: a\n---\nb\n")) == ["body.frontmatter"]
    assert _rules(_md(body="\n---\nnot first\n")) == []


def test_an_empty_body_conforms_as_in_the_specifications_minimal_example():
    assert _rules("---\nname: a\ndescription: d\n---\n") == []


@pytest.mark.parametrize("text,rule", [
    ("\ufeff---\nname: a\ndescription: d\n---\n", "skill_md.bom"),
    ("# no frontmatter\n", "frontmatter.missing"),
    ("---\nname: a\n", "frontmatter.unclosed"),
    ("---\n- a\n---\n", "frontmatter.not_mapping"),
    (b"---\nname: \xff\n---\n", "skill_md.encoding"),
])
def test_the_document_shape(text, rule):
    assert _rules(text) == [rule]


@pytest.mark.parametrize("front,rules", [
    ("compatibility: ''\n", ["compatibility.empty"]),
    (f"compatibility: {'x' * 501}\n", ["compatibility.length"]),
    ("compatibility:\n  - a\n", ["compatibility.type"]),
    ("allowed-tools:\n  - Read\n", ["allowed_tools.type"]),
    ("metadata: x\n", ["metadata.type"]),
    ("metadata:\n  a: [1]\n", ["metadata.value_type"]),
    ("metadata:\n  brutor.ai/policy: x\n", ["metadata.reserved_key"]),
    ("metadata:\n  io.modelcontextprotocol/x: y\n", ["metadata.reserved_key"]),
    ("license: ''\n", ["license.empty"]),
    ("version: 1.0.0\nrisk: [read_only]\n", ["frontmatter.unknown_field", "frontmatter.unknown_field"]),
])
def test_the_fields(front, rules):
    assert _rules(_md(front)) == rules


def test_a_missing_required_field_is_reported_once():
    assert _rules("---\nlicense: MIT\n---\n") == ["name.missing", "description.missing"]


def test_the_source_of_each_rule():
    found = skill_md.check_skill_md(_md("metadata:\n  brutor.ai/x: y\nfoo: bar\n"), directory="a")[1]
    by_rule = {d.rule: d.source for d in found}
    assert by_rule == {"frontmatter.unknown_field": SPEC, "metadata.reserved_key": BRUTOR}


def test_the_rendering_is_canonical_and_a_fixed_point():
    fields = skill_md.SkillFields(name="a", description='say "hi" -- or ---\tnot', license="MIT",
                                  compatibility="git", metadata={"z": "1", "a": "2"}, allowed_tools="Read")
    text = skill_md.render_skill_md(fields, "body\n")
    assert text == ('---\nname: "a"\ndescription: "say \\"hi\\" -- or --\\x2D\\tnot"\nlicense: "MIT"\n'
                    'compatibility: "git"\nmetadata:\n  "a": "2"\n  "z": "1"\nallowed-tools: "Read"\n---\nbody\n')
    assert "---" not in text.split("\n", 1)[1].rsplit("\n---\n", 1)[0]
    again = skill_md.parse_skill_md(text, directory="a")
    assert again.fields == fields and skill_md.render_skill_md(again.fields, again.body) == text


def test_nothing_that_does_not_conform_is_rendered():
    with pytest.raises(FormatRefused):
        skill_md.render_skill_md(skill_md.SkillFields(name="a--b", description="d"), "")


# --- brutor.skill.yaml --------------------------------------------------------------------------


GOOD_SIDECAR = """format: brutor.skill/1
version: "3.2.1"
disclosure_mode: both
risk_classes: [open_world, read_only]
egress_allowlist:
  - host: api.example.com
    ports: [443, 8443]
gateway:
  approval_required: false
  required_mcp_servers: [sc-1]
  rate_limit_tier: premium
  icon_name: BarChart3
  input_schema: '{"type": "object", "properties": {"q": {"type": "string"}}}'
"""


def test_the_settings_file_round_trips_canonically():
    settings = sidecar.parse_sidecar(GOOD_SIDECAR)
    assert settings.version == "3.2.1" and settings.disclosure_mode.value == "both"
    assert settings.egress_allowlist == [{"host": "api.example.com", "ports": [443, 8443]}]
    assert settings.gateway["input_schema"]["properties"]["q"] == {"type": "string"}
    rendered = sidecar.render_sidecar(settings)
    assert sidecar.parse_sidecar(rendered) == settings
    assert sidecar.render_sidecar(sidecar.parse_sidecar(rendered)) == rendered


@pytest.mark.parametrize("text,rule", [
    ('version: "1.0.0"\n', "sidecar.format"),
    ('format: brutor.skill/2\nversion: "1.0.0"\n', "sidecar.format"),
    ("format: brutor.skill/1\n", "sidecar.version"),
    ('format: brutor.skill/1\nversion: "01.0.0"\n', "sidecar.version"),
    ('format: brutor.skill/1\nversion: "1.0.0"\ntenant: t1\n', "sidecar.unknown_key"),
    ('format: brutor.skill/1\nversion: "1.0.0"\ndisclosure_mode: legacy\n', "sidecar.disclosure_mode"),
    ('format: brutor.skill/1\nversion: "1.0.0"\ngateway:\n  approval_required: yes\n', "sidecar.type"),
    ('format: brutor.skill/1\nversion: "1.0.0"\ngateway:\n  input_schema: \'{"type": "array"}\'\n', "sidecar.gateway"),
    ('format: brutor.skill/1\nversion: "1.0.0"\negress_allowlist:\n  - host: 10.0.0.1\n', "sidecar.egress_allowlist"),
    ('format: brutor.skill/1\nversion: "1.0.0"\negress_allowlist:\n  - host: a.example\n    ports: [x]\n',
     "sidecar.type"),
])
def test_the_settings_file_is_strict(text, rule):
    settings, found = sidecar.check_sidecar(text)
    assert settings is None and rule in [d.rule for d in found], [d.message for d in found]


# --- the archive --------------------------------------------------------------------------------


def _zip(entries) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for entry in entries:
            if isinstance(entry, zipfile.ZipInfo):
                zf.writestr(entry, b"")
            else:
                zf.writestr(*entry)
    return buffer.getvalue()


def _info(name, mode, flag_bits=0):
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    info.external_attr = mode << 16
    info.flag_bits |= flag_bits
    return info


@pytest.mark.parametrize("mode", [stat.S_IFLNK | 0o777, stat.S_IFCHR | 0o600, stat.S_IFBLK | 0o600,
                                  stat.S_IFIFO | 0o600, stat.S_IFSOCK | 0o600, stat.S_IFDIR | 0o755])
def test_an_entry_that_is_not_a_regular_file_refuses_the_archive(mode):
    found = archive.inspect_archive(_zip([("a/SKILL.md", _md()), _info("a/x", mode)]), "z.zip")
    assert [d.rule for d in found.diagnostics] == ["archive.entry_type"] and found.skills == []


def test_an_ambiguous_name_encoding_refuses_the_archive():
    info = zipfile.ZipInfo("a/caf\u00e9.md")
    data = bytearray(_zip([("a/SKILL.md", _md()), (info, "x")]))
    # Clear the UTF-8 flag (bit 11) in both headers: the name is now cp437.
    for sig in (b"PK\x03\x04", b"PK\x01\x02"):
        at = 0
        while (at := data.find(sig, at)) != -1:
            flags_at = at + (6 if sig == b"PK\x03\x04" else 8)
            data[flags_at + 1] &= ~0x08 & 0xFF
            at += 4
    found = archive.inspect_archive(bytes(data), "z.zip")
    assert [d.rule for d in found.diagnostics] == ["archive.name_encoding"]


@pytest.mark.parametrize("path,rule", [
    ("a/x//y.md", "archive.path_not_normal"),
    ("a/./y.md", "archive.path_not_normal"),
    ("a/" + "/".join(["d"] * limits.PATH_MAX_SEGMENTS) + "/f.md", "archive.path"),
    ("a/brutor.SKILL.yaml", "archive.path"),
    ("a/x/BRUTOR.skill.yaml", None),
    ("a/Brutor.skill.yaml", "archive.path"),
    ("a/skill.md", "archive.path"),
])
def test_paths(path, rule):
    found = archive.inspect_archive(_zip([("a/SKILL.md", _md()), (path, "x")]), "z.zip")
    (skill,) = found.skills
    assert [d.rule for d in skill.diagnostics] == ([rule] if rule else [])


def test_paths_that_collide_refuse_the_skill():
    found = archive.inspect_archive(_zip([("a/SKILL.md", _md()), ("a/R.md", "1"), ("a/r.md", "2")]), "z.zip")
    assert [d.rule for d in found.skills[0].diagnostics] == ["archive.path_collision"]


def test_a_file_over_the_per_file_limit_refuses_the_skill(monkeypatch):
    monkeypatch.setattr(limits, "FILE_MAX_BYTES", len(_md()))
    found = archive.inspect_archive(_zip([("a/SKILL.md", _md()), ("a/big.md", "x" * (len(_md()) + 1))]), "z.zip")
    assert [d.rule for d in found.skills[0].diagnostics] == ["archive.file_too_large"]


def test_a_misspelt_skill_md_is_reported_not_left_unassigned():
    found = archive.inspect_archive(_zip([("a/skill.md", _md())]), "z.zip")
    (skill,) = found.skills
    assert [d.rule for d in skill.diagnostics] == ["skill_md.missing"] and found.unassigned_files == []


def test_the_settings_file_is_read_not_stored():
    found = archive.inspect_archive(_zip([("a/SKILL.md", _md()), ("a/brutor.skill.yaml", GOOD_SIDECAR),
                                          ("a/references/r.md", "r")]), "z.zip")
    (skill,) = found.skills
    assert skill.conforms and skill.has_sidecar and skill.settings.version == "3.2.1"
    assert [f.path for f in skill.files] == ["references/r.md"]


# --- the dry-run report -------------------------------------------------------------------------


@pytest.fixture()
def h():
    from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
    from app.core.logging_system import BrutorLogger
    from tests.admin_endpoint_harness import build_admin_harness

    harness = build_admin_harness([create_agent_skills_admin_router(logger=BrutorLogger("test-skill-format"))])
    harness.db = harness.Factory()
    yield harness
    harness.db.close()
    harness.close()


def test_the_upload_report_names_every_problem_and_writes_nothing(h):
    from app.database.models.agent_skill import AgentSkill

    upload = _zip([("good/SKILL.md", _md(name="good")), ("bad/SKILL.md", _md("version: 2\n", name="bad--x"))])
    r = h.client.post("/v1/admin/agent-skills/conformance", files=[("files", ("u.zip", upload, "application/zip"))],
                      headers=h.headers())
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["upstream"]["revision"] == "83021e2be457a9b6679148719c1f6074f0ad975e"
    (arch,) = body["archives"]
    by = {s["folder"]: s for s in arch["skills"]}
    assert by["good"]["conforms"] is True and body["conforms"] is False
    assert {d["rule"] for d in by["bad"]["diagnostics"]} == {
        "frontmatter.unknown_field", "name.consecutive_hyphens", "name.directory_mismatch"}
    assert h.db.query(AgentSkill).count() == 0


def test_the_upload_report_of_a_bad_archive(h):
    r = h.client.post("/v1/admin/agent-skills/conformance",
                      files=[("files", ("x.zip", b"nope", "application/zip")), ("files", ("x.txt", b"", "text/plain"))],
                      headers=h.headers())
    assert [a["diagnostics"][0]["rule"] for a in r.json()["archives"]] == ["archive.invalid", "archive.not_a_zip"]


def test_the_row_report(h):
    r = h.client.post("/v1/admin/agent-skills", json={"name": "rowrep", "description": "d", "skill_md_content": "b"},
                      headers=h.headers())
    skill = r.json().get("skill", r.json())
    report = h.client.get(f"/v1/admin/agent-skills/{skill['id']}/conformance", headers=h.headers()).json()
    assert (report["conforms"], report["diagnostics"], report["name"]) == (True, [], "rowrep")
    assert h.client.get("/v1/admin/agent-skills/nope/conformance", headers=h.headers()).status_code == 404
    assert h.client.get(f"/v1/admin/agent-skills/{skill['id']}/conformance", headers=h.headers("t2")).status_code == 404


def test_the_reports_need_their_permissions(h):
    from app.core.admin_user.permissions import Permission

    none = h.limited_headers("t1", [Permission.AGENT_SKILL_READ])
    r = h.client.post("/v1/admin/agent-skills/conformance", files=[("files", ("u.zip", b"x", "application/zip"))],
                      headers=none)
    assert r.status_code == 403
