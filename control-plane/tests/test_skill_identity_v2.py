# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A skill version's content identity (manifest format 2) and its provenance.

* The manifest covers every byte that steers execution or the gateway: every
  field column, the canonical SKILL.md, the sidecar as exported, every file's
  raw bytes (an asset decoded, not its base64 text) with its length and
  attributes, and the portable bundle digest. Every column of a version's
  tables is either in it or declared not content (`identity.COLUMNS`); a new
  column fails here until it is declared (a planted column proves it).
* The database's manifest equals the format's independent restatement
  (`agent_skill_identity.render_manifest`) byte for byte, and the golden
  below is the one the skill runner's tests hold too
  (`skill-runner/src/manifest.rs`, `GOLDEN_MANIFEST`).
* The reader refuses format 1, a malformed line, a wrong length and a
  `bundle` line its own files do not give.
* Exports carry the bundle digest (sidecar and header), and an import
  refuses a bundle whose files no longer give the digest it states.
* Provenance: a zip import records the archive's digest and its name, a sync
  the commit and path and the redacted repository, a new version its
  parent's lineage and the parent; nothing claims a verified publisher; a
  sync never adopts a version written here.
"""

from __future__ import annotations

import base64
import hashlib
import io
import os
import zipfile

import pytest
from sqlalchemy import text

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.api.v1.endpoints.admin.agent_skills_export import create_agent_skills_export_router
from app.constants.agent_skill import SkillDisclosureMode
from app.core.logging_system import BrutorLogger
from app.database import skill_version_lock
from app.services import agent_skill_identity as identity
from app.services import agent_skill_provenance as provenance
from app.services.agent_skill_format import archive, sidecar
from app.services.agent_skill_format.skill_md import SkillFields, render_skill_md
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

BASE = "/v1/admin/agent-skills"
ON_PG = os.environ.get("BRUTOR_PG_TESTS") == "1"
pg_only = pytest.mark.skipif(not ON_PG, reason="the manifest is computed by Postgres (BRUTOR_PG_TESTS=1)")


def sha(data) -> str:
    return hashlib.sha256(data if isinstance(data, bytes) else data.encode("utf-8")).hexdigest()


# ---------------------------------------------------------------------------
# The golden version (also in skill-runner/src/manifest.rs)
# ---------------------------------------------------------------------------

PNG = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR"
GOLDEN_SKILL_MD = render_skill_md(SkillFields(name="golden-skill", description="Says hello."), "# Hello\n")
GOLDEN_SIDECAR = sidecar.render_sidecar(sidecar.SkillSettings(version="1.2.3"))
GOLDEN_FIELDS = {
    "allowed_tools": None, "compatibility": None, "description": "Says hello.",
    "disclosure_mode": "PROGRESSIVE", "gateway_config": "{}", "license": None, "metadata": None,
    "name": "golden-skill", "skill_md_content": "# Hello\n", "version": "1.2.3",
}
GOLDEN_FILES = [
    identity.FileEntry("script", "scripts/run.py", b"print(1)\n", '{"args_schema": null, "description": null}',
                       language="PYTHON", execution_mode="SANDBOX"),
    identity.FileEntry("asset", "assets/logo.png", PNG,
                       '{"mime_type": "image/png", "asset_type": "IMAGE", "description": null, "vars_schema": null}',
                       encoding="base64"),
]


def golden() -> str:
    return identity.render_manifest(fields=GOLDEN_FIELDS, risk_classes=None, egress_lines=[],
                                    skill_md=GOLDEN_SKILL_MD, sidecar_stored=GOLDEN_SIDECAR, files=GOLDEN_FILES)


GOLDEN_MANIFEST = (
    "brutor-skill-manifest 2\n"
    "field allowed_tools absent\n"
    "field compatibility absent\n"
    f"field description {sha('Says hello.')} 11\n"
    f"field disclosure_mode {sha('PROGRESSIVE')} 11\n"
    f"field gateway_config {sha('{}')} 2\n"
    "field license absent\n"
    "field metadata absent\n"
    f"field name {sha('golden-skill')} 12\n"
    f"field skill_md_content {sha('# Hello' + chr(10))} 8\n"
    f"field version {sha('1.2.3')} 5\n"
    "risk_classes undeclared\n"
    "skill_md @SKILL_MD@\n"
    "sidecar @SIDECAR@\n"
    f"script {sha('print(1)' + chr(10))} 9 PYTHON SANDBOX {sha(GOLDEN_FILES[0].attributes_jsonb)} scripts/run.py\n"
    f"asset {sha(PNG)} 16 base64 {sha(GOLDEN_FILES[1].attributes_jsonb)} assets/logo.png\n"
    "bundle @BUNDLE@\n"
)
#: The literal the runner's tests hold (sha256 of the manifest above).
GOLDEN_HASH = "b4865a0afab93e95d31b91391addd7e67499394c8863512df49db55e8395dade"
GOLDEN_BUNDLE = "sha256:510e5687803edaf45aa9bf221296b16d316c0ee2e915de111481206d54272494"


class TestTheFormat:
    def test_the_golden_manifest(self):
        listing = (f"brutor-skill-bundle 1\n{sha(GOLDEN_SKILL_MD)} {len(GOLDEN_SKILL_MD.encode())} SKILL.md\n"
                   f"{sha(PNG)} 16 assets/logo.png\n{sha('print(1)' + chr(10))} 9 scripts/run.py\n")
        bundle = "sha256:" + sha(listing)
        exported_sidecar = GOLDEN_SIDECAR + f'bundle_digest: "{bundle}"\n'
        expected = (GOLDEN_MANIFEST
                    .replace("@SKILL_MD@", f"{sha(GOLDEN_SKILL_MD)} {len(GOLDEN_SKILL_MD.encode())}")
                    .replace("@SIDECAR@", f"{sha(exported_sidecar)} {len(exported_sidecar.encode())}")
                    .replace("@BUNDLE@", bundle))
        assert golden() == expected
        assert identity.content_hash(expected) == GOLDEN_HASH
        assert bundle == GOLDEN_BUNDLE

    def test_it_reads_back(self):
        m = identity.parse_manifest(golden())
        assert m.fields["name"] == identity.FileDigest(sha("golden-skill"), 12)
        assert m.fields["license"] is None and m.risk_classes is None and m.egress == []
        asset = next(f for f in m.files if f.kind == "asset")
        # Raw bytes: the MCP extension's digest of the file, and its size.
        assert asset.digest.mcp() == "sha256:" + sha(PNG) and asset.digest.length == len(PNG)
        assert asset.encoding == "base64"
        assert m.bundle == GOLDEN_BUNDLE

    def test_the_asset_digest_is_of_the_bytes_not_of_the_base64_text(self):
        line = next(x for x in golden().splitlines() if x.startswith("asset "))
        assert sha(PNG) in line and sha(base64.b64encode(PNG)) not in line

    def test_a_metadata_change_changes_the_hash(self):
        with_metadata = {**GOLDEN_FIELDS, "metadata": '{"author": "a"}'}
        other = {**GOLDEN_FIELDS, "metadata": '{"author": "b"}'}
        hashes = {identity.content_hash(identity.render_manifest(
            fields=f, risk_classes=None, egress_lines=[], skill_md=GOLDEN_SKILL_MD, sidecar_stored=GOLDEN_SIDECAR,
            files=GOLDEN_FILES)) for f in (GOLDEN_FIELDS, with_metadata, other)}
        assert len(hashes) == 3

    @pytest.mark.parametrize("change", ["name", "version", "gateway_config", "disclosure_mode", "allowed_tools",
                                        "compatibility", "license", "description", "skill_md_content"])
    def test_every_field_changes_the_hash(self, change):
        fields = {**GOLDEN_FIELDS, change: (GOLDEN_FIELDS[change] or "") + "x"}
        changed = identity.render_manifest(fields=fields, risk_classes=None, egress_lines=[], skill_md=GOLDEN_SKILL_MD,
                                           sidecar_stored=GOLDEN_SIDECAR, files=GOLDEN_FILES)
        assert identity.content_hash(changed) != GOLDEN_HASH

    def test_one_flipped_asset_byte_changes_the_hash_and_the_bundle(self):
        flipped = bytes([PNG[0] ^ 1]) + PNG[1:]
        files = [GOLDEN_FILES[0], identity.FileEntry(**{**GOLDEN_FILES[1].__dict__, "data": flipped})]
        changed = identity.render_manifest(fields=GOLDEN_FIELDS, risk_classes=None, egress_lines=[],
                                           skill_md=GOLDEN_SKILL_MD, sidecar_stored=GOLDEN_SIDECAR, files=files)
        assert identity.content_hash(changed) != GOLDEN_HASH
        assert identity.parse_manifest(changed).bundle != GOLDEN_BUNDLE

    def test_the_order_of_the_files_does_not_change_the_manifest(self):
        reordered = identity.render_manifest(fields=GOLDEN_FIELDS, risk_classes=None, egress_lines=[],
                                             skill_md=GOLDEN_SKILL_MD, sidecar_stored=GOLDEN_SIDECAR,
                                             files=list(reversed(GOLDEN_FILES)))
        assert reordered == golden()


def _with(text_: str, n: int, line: str) -> str:
    lines = text_.split("\n")
    lines[n - 1] = line
    return "\n".join(lines)


class TestTheReaderRefuses:
    def test_format_1(self):
        v1 = ("brutor-skill-manifest 1\nskill_md " + "0" * 64 + "\ndescription " + "0" * 64
              + "\nrisk_classes undeclared\n")
        with pytest.raises(identity.ManifestInvalid) as refused:
            identity.parse_manifest(v1)
        assert refused.value.line == 1 and "format version" in refused.value.message

    def test_a_length_that_is_not_a_length(self):
        g = golden()
        n = next(i for i, x in enumerate(g.split("\n"), 1) if x.startswith("asset "))
        line = g.split("\n")[n - 1].split(" ")
        for bad in ("016", "-1", "x", ""):
            with pytest.raises(identity.ManifestInvalid):
                identity.parse_manifest(_with(g, n, " ".join(line[:2] + [bad] + line[3:])))

    def test_a_bundle_line_its_files_do_not_give(self):
        g = golden()
        n = len(g.split("\n")) - 1
        with pytest.raises(identity.ManifestInvalid) as refused:
            identity.parse_manifest(_with(g, n, "bundle sha256:" + "0" * 64))
        assert "bundle" in refused.value.message

    def test_a_length_that_differs_from_the_bundle_listing(self):
        # A length changed on the file line: the bundle the reader computes
        # from the lines no longer matches the `bundle` line.
        g = golden()
        n = next(i for i, x in enumerate(g.split("\n"), 1) if x.startswith("asset "))
        line = g.split("\n")[n - 1].split(" ")
        line[2] = "17"
        with pytest.raises(identity.ManifestInvalid):
            identity.parse_manifest(_with(g, n, " ".join(line)))

    @pytest.mark.parametrize("mutate", [
        lambda g: g[:-1],
        lambda g: g + "x",
        lambda g: g + "\n",
        lambda g: g.replace("\n", "\r\n"),
        lambda g: g.replace("field name ", "field nam "),
        lambda g: g.replace("field name " + sha("golden-skill") + " 12", "field name absent"),
        lambda g: g.replace("PYTHON SANDBOX", "RUBY SANDBOX"),
        lambda g: g.replace(" base64 ", " binary "),
        lambda g: g.replace("scripts/run.py", "SKILL.md"),
        lambda g: g.replace("risk_classes undeclared", "risk_classes read_only,idempotent"),
    ])
    def test_a_malformed_manifest(self, mutate):
        with pytest.raises(identity.ManifestInvalid):
            identity.parse_manifest(mutate(golden()))


class TestEveryColumnIsDeclared:
    def test_the_models_columns_are_exactly_the_declared_ones(self):
        from app.database import Base
        import app.database.models  # noqa: F401  (every table)

        found = {t: [c.name for c in Base.metadata.tables[t].columns] for t in identity.COLUMNS}
        assert identity.unclassified_columns(found) == {}

    def test_a_planted_column_is_reported(self):
        found = {t: list(cols) for t, cols in identity.COLUMNS.items()}
        found["agent_skills"].append("approval_policy")
        found["agent_skill_assets"].remove("encoding")
        assert identity.unclassified_columns(found) == {
            "agent_skills": ["approval_policy"], "agent_skill_assets": ["-encoding"]}

    def test_the_lock_fixes_exactly_the_content(self):
        declared = {c for c, how in identity.COLUMNS["agent_skills"].items()
                    if how.startswith(("manifest:", "derived:"))} | {"tenant_id"}
        assert set(skill_version_lock.CONTENT_COLUMNS) == declared

    def test_every_field_column_is_a_manifest_field(self):
        fields = {c for c, how in identity.COLUMNS["agent_skills"].items() if how.startswith("manifest: field ")}
        assert fields == set(identity.FIELD_COLUMNS)
        assert list(identity.FIELD_COLUMNS) == sorted(identity.FIELD_COLUMNS, key=str.encode)


class TestBase64:
    @pytest.mark.parametrize("value", ["YWxwaGE", "YWxw aGE=", "YWxwaGE=\n", "YWxwaGF=", "!!!!"])
    def test_only_the_canonical_spelling_is_read(self, value):
        with pytest.raises(ValueError):
            identity.file_bytes(value, "base64")

    def test_the_canonical_spelling_is_the_bytes(self):
        assert identity.file_bytes("YWxwaGE=", "base64") == b"alpha"
        assert identity.file_bytes("alpha", "utf-8") == b"alpha"


class TestProvenance:
    @pytest.mark.parametrize("raw,redacted", [
        ("https://x-access-token:ghp_secret@github.com/org/repo.git", "https://github.com/org/repo.git"),
        ("https://user@gitlab.example.com:8443/g/r?private_token=abc#frag", "https://gitlab.example.com:8443/g/r"),
        ("HTTPS://GitHub.com/org/repo", "https://github.com/org/repo"),
        ("git@github.com:org/repo.git", "github.com:org/repo.git"),
        ("https://github.com/org/repo\x00\n", "https://github.com/org/repo"),
        ("   ", None),
    ])
    def test_a_locator_loses_its_credentials(self, raw, redacted):
        assert provenance.redact_locator(raw) == redacted

    def test_a_zip(self):
        p = provenance.zip_archive(b"PK\x05\x06" + b"\x00" * 18, "C:\\Users\\me\\skills.zip?sig=x")
        assert p.source_digest == "sha256:" + sha(b"PK\x05\x06" + b"\x00" * 18)
        assert p.source_locator == "zip:skills.zip" and p.verification_status == "unknown"

    def test_a_sync(self):
        p = provenance.git_source("https://t:secret@github.com/o/r", "A" * 40, "skills/x/SKILL.md")
        assert p.source_digest == "git:" + "a" * 40 + ":skills/x/SKILL.md"
        assert p.source_locator == "https://github.com/o/r" and p.verification_status == "unknown"
        with pytest.raises(ValueError):
            provenance.git_source("https://github.com/o/r", "abc123", "SKILL.md")

    def test_a_new_version_keeps_the_lineage(self):
        class Parent:
            id, source_digest, source_locator, verification_status = "p", "sha256:" + "1" * 64, "zip:a.zip", "unknown"
        p = provenance.new_version(Parent())
        assert (p.parent_version_id, p.source_digest, p.source_locator, p.verification_status) == (
            "p", Parent.source_digest, "zip:a.zip", "unknown")
        assert provenance.is_imported(p)
        assert provenance.lineage_origin(p) == "zip"
        assert provenance.lineage_origin(provenance.git_source("https://github.com/o/r", "a" * 40, "SKILL.md")) == "git"
        assert provenance.lineage_origin(provenance.manual()) == "manual"


class TestTheExportCarriesTheDigest:
    def test_the_sidecar_and_the_import(self):
        settings = sidecar.SkillSettings(version="1.2.3", bundle_digest=GOLDEN_BUNDLE)
        rendered = sidecar.render_sidecar(settings)
        assert rendered == GOLDEN_SIDECAR + identity.sidecar_digest_line(GOLDEN_BUNDLE)
        assert sidecar.parse_sidecar(rendered).bundle_digest == GOLDEN_BUNDLE
        with pytest.raises(Exception):
            sidecar.parse_sidecar(GOLDEN_SIDECAR + 'bundle_digest: "sha256:XYZ"\n')

    def _zip(self, files):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for path, data in files.items():
                zf.writestr(path, data)
        return buf.getvalue()

    def _exported(self, **change):
        files = {"golden-skill/SKILL.md": GOLDEN_SKILL_MD.encode(), "golden-skill/scripts/run.py": b"print(1)\n",
                 "golden-skill/assets/logo.png": PNG}
        files["golden-skill/brutor.skill.yaml"] = sidecar.render_sidecar(
            sidecar.SkillSettings(version="1.2.3", bundle_digest=GOLDEN_BUNDLE)).encode()
        files.update(change)
        return self._zip(files)

    def test_an_untouched_export_imports(self):
        inspected = archive.inspect_archive(self._exported(), "golden.zip")
        assert [s.conforms for s in inspected.skills] == [True], [d.to_dict() for s in inspected.skills
                                                                 for d in s.diagnostics]

    @pytest.mark.parametrize("change", [
        {"golden-skill/assets/logo.png": bytes([PNG[0] ^ 1]) + PNG[1:]},
        {"golden-skill/scripts/run.py": b"print(2)\n"},
        {"golden-skill/references/extra.md": b"planted"},
        {"golden-skill/SKILL.md": GOLDEN_SKILL_MD.encode() + b"\n"},
    ])
    def test_a_changed_export_is_refused(self, change):
        inspected = archive.inspect_archive(self._exported(**change), "golden.zip")
        rules = [d.rule for s in inspected.skills for d in s.diagnostics]
        assert "sidecar.bundle_digest_mismatch" in rules, rules


# ---------------------------------------------------------------------------
# On Postgres
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("skills_idn"):
        logger = BrutorLogger("test-skill-identity")
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=logger), create_agent_skills_export_router(logger)],
            database_url=url)
        yield harness
        harness.close()


_n = {"i": 0}


def _skill(h, **over) -> dict:
    _n["i"] += 1
    body = {"name": f"idn-skill-{_n['i']}", "description": "Says hello.", "skill_md_content": "# Hello\n", **over}
    r = h.client.post(BASE, json=body, headers=h.headers("t1"))
    assert r.status_code == 201, r.text
    return r.json()["skill"]


def _manifest_of(s, skill_id: str) -> str:
    return s.execute(text("SELECT brutor_skill_manifest(a) FROM agent_skills AS a WHERE a.id = :i"),
                     {"i": skill_id}).scalar()


def _add_golden_files(h, skill_id: str) -> None:
    hd = h.headers("t1")
    r = h.client.post(f"{BASE}/{skill_id}/scripts", json={"filename": "scripts/run.py", "script_content": "print(1)\n"},
                      headers=hd)
    assert r.status_code == 201, r.text
    r = h.client.post(f"{BASE}/{skill_id}/assets", json={
        "filename": "assets/logo.png", "content": base64.b64encode(PNG).decode(), "encoding": "base64",
        "asset_type": "image", "mime_type": "image/png"}, headers=hd)
    assert r.status_code == 201, r.text


@pg_only
class TestOnPostgres:
    def test_the_database_writes_the_golden_manifest(self, h):
        skill = _skill(h, name="golden-skill", version="1.2.3")
        _add_golden_files(h, skill["id"])
        r = h.client.post(f"{BASE}/{skill['id']}/publish", headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        with h.Factory() as s:
            row = s.execute(text("SELECT content_manifest, content_hash, bundle_digest, skill_md, skill_sidecar "
                                 "FROM agent_skills WHERE id = :i"), {"i": skill["id"]}).one()
        assert row.skill_md == GOLDEN_SKILL_MD and row.skill_sidecar == GOLDEN_SIDECAR
        assert row.content_manifest == golden()
        assert row.content_hash == GOLDEN_HASH and row.bundle_digest == GOLDEN_BUNDLE

    def test_the_export_carries_the_digest_and_its_bytes_give_it(self, h):
        with h.Factory() as s:
            skill_id = s.execute(text("SELECT id FROM agent_skills WHERE content_hash = :h"),
                                 {"h": GOLDEN_HASH}).scalar()
        r = h.client.post(f"{BASE}/{skill_id}/export", headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert r.headers["x-brutor-bundle-digest"] == GOLDEN_BUNDLE
        assert r.headers["x-brutor-content-hash"] == GOLDEN_HASH
        with zipfile.ZipFile(io.BytesIO(r.content)) as zf:
            files = {n.split("/", 1)[1]: zf.read(n) for n in zf.namelist()}
        side = files.pop("brutor.skill.yaml").decode()
        assert side.endswith(f'bundle_digest: "{GOLDEN_BUNDLE}"\n')
        assert identity.bundle_digest_of_bytes(files.items()) == GOLDEN_BUNDLE
        m = identity.parse_manifest(golden())
        assert m.sidecar == identity.FileDigest.of(side.encode())

    def test_every_content_column_changes_the_manifest_and_nothing_else_does(self, h):
        skill = _skill(h)
        _add_golden_files(h, skill["id"])
        hashed = {
            "name": "name = 'idn-renamed'", "description": "description = 'other'", "license": "license = 'MIT'",
            "compatibility": "compatibility = 'git'", "allowed_tools": "allowed_tools = 'Read'",
            "metadata": "metadata = '{\"a\": \"b\"}'", "skill_md_content": "skill_md_content = '# Other'",
            "skill_md": "skill_md = skill_md || 'x'", "skill_sidecar": "skill_sidecar = skill_sidecar || '#'",
            "gateway_config": "gateway_config = '{\"approval_required\": true}'", "version": "version = '9.9.9'",
            "disclosure_mode": "disclosure_mode = 'BOTH'",
            "egress_allowlist": "egress_allowlist = '[{\"host\": \"api.example.com\", \"ports\": [443]}]'",
            "risk_classes": "risk_classes = '[]'",
        }
        assert set(hashed) == set(identity.hashed_columns("agent_skills"))
        not_content = {
            "enabled": "enabled = false", "tenant_limits": "tenant_limits = '{\"x\": 1}'",
            "tenant_governance": "tenant_governance = '{\"x\": 1}'", "pricing": "pricing = '{\"usd\": 1}'",
            "trusted_fact_source": "trusted_fact_source = true", "distribution_enabled": "distribution_enabled = true",
            "workflow_definition": "workflow_definition = '{\"nodes\": []}'",
            "source_locator": "source_locator = 'zip:a.zip'", "verification_status": "verification_status = 'unknown'",
            "execution_count": "execution_count = 7", "skill_md_hash": "skill_md_hash = 'x'",
        }
        files = {
            "agent_skill_scripts": ["script_content = 'print(2)'", "language = 'BASH'", "execution_mode = 'DISABLED'",
                                    "description = 'd'", "args_schema = '{\"type\": \"object\"}'",
                                    "filename = 'scripts/other.py'"],
            "agent_skill_assets": ["content = 'iVBORw=='", "encoding = 'utf-8'", "description = 'd'",
                                   "mime_type = 'image/gif'", "vars_schema = '{}'", "asset_type = 'DATA'",
                                   "filename = 'assets/other.png'"],
        }
        with h.Factory() as s:
            base = _manifest_of(s, skill["id"])
            for column, change in hashed.items():
                s.execute(text(f"SAVEPOINT c"))
                s.execute(text(f"UPDATE agent_skills SET {change} WHERE id = :i"), {"i": skill["id"]})
                assert _manifest_of(s, skill["id"]) != base, column
                s.execute(text("ROLLBACK TO SAVEPOINT c"))
            for column, change in not_content.items():
                s.execute(text("SAVEPOINT c"))
                s.execute(text(f"UPDATE agent_skills SET {change} WHERE id = :i"), {"i": skill["id"]})
                assert _manifest_of(s, skill["id"]) == base, column
                s.execute(text("ROLLBACK TO SAVEPOINT c"))
            for table, changes in files.items():
                for change in changes:
                    s.execute(text("SAVEPOINT c"))
                    s.execute(text(f"UPDATE {table} SET {change} WHERE skill_id = :i"), {"i": skill["id"]})
                    assert _manifest_of(s, skill["id"]) != base, (table, change)
                    s.execute(text("ROLLBACK TO SAVEPOINT c"))
            s.rollback()

    def test_the_tables_columns_are_exactly_the_declared_ones_and_a_planted_one_fails(self, h):
        def columns(s):
            rows = s.execute(text("SELECT table_name, column_name FROM information_schema.columns "
                                  "WHERE table_schema = current_schema() AND table_name = ANY(:t)"),
                             {"t": list(identity.COLUMNS)}).all()
            found = {t: [] for t in identity.COLUMNS}
            for t, c in rows:
                found[t].append(c)
            return found

        with h.Factory() as s:
            assert identity.unclassified_columns(columns(s)) == {}
            s.execute(text("ALTER TABLE agent_skills ADD COLUMN planted_policy text"))
            assert identity.unclassified_columns(columns(s)) == {"agent_skills": ["planted_policy"]}
            s.rollback()

    def test_an_asset_is_hashed_as_its_raw_bytes_with_its_length(self, h):
        skill = _skill(h)
        _add_golden_files(h, skill["id"])
        with h.Factory() as s:
            m = identity.parse_manifest(_manifest_of(s, skill["id"]))
        asset = next(f for f in m.files if f.kind == "asset")
        assert (asset.digest.sha256, asset.digest.length) == (sha(PNG), len(PNG))

    @pytest.mark.parametrize("content", ["YWxwaGE", "YWxw\naGE=", "YWxwaGF="])
    def test_base64_in_another_spelling_is_refused(self, h, content):
        skill = _skill(h)
        r = h.client.post(f"{BASE}/{skill['id']}/assets", json={
            "filename": "assets/a.bin", "content": content, "encoding": "base64"}, headers=h.headers("t1"))
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["code"] == "skill_asset_encoding"
        with h.Factory() as s:
            with pytest.raises(Exception, match=skill_version_lock.CHECK_ASSET_ENCODING):
                s.execute(text("INSERT INTO agent_skill_assets (id, tenant_id, skill_id, filename, content, "
                               "content_hash, asset_type, encoding) VALUES ('asa-x', 't1', :i, 'b.bin', :c, 'h', "
                               "'DATA', 'base64')"), {"i": skill["id"], "c": content})
            s.rollback()

    def test_nothing_may_claim_a_verified_publisher(self, h):
        skill = _skill(h)
        with h.Factory() as s:
            for status in ("verified", "invalid", "trusted"):
                with pytest.raises(Exception, match=skill_version_lock.CHECK_VERIFICATION_STATUS):
                    s.execute(text("UPDATE agent_skills SET verification_status = :v WHERE id = :i"),
                              {"v": status, "i": skill["id"]})
                s.rollback()
            with pytest.raises(Exception, match=skill_version_lock.CHECK_SOURCE_LOCATOR):
                s.execute(text("UPDATE agent_skills SET source_locator = 'https://u:p@h/r' WHERE id = :i"),
                          {"i": skill["id"]})
            s.rollback()

    def test_a_new_version_keeps_the_provenance_chain_and_a_fixed_one_keeps_its_provenance(self, h):
        skill = _skill(h)
        with h.Factory() as s:
            s.execute(text("UPDATE agent_skills SET source_digest = :d, source_locator = 'zip:a.zip', "
                           "verification_status = 'unknown' WHERE id = :i"),
                      {"d": "sha256:" + "1" * 64, "i": skill["id"]})
            s.commit()
        hd = h.headers("t1")
        assert h.client.post(f"{BASE}/{skill['id']}/publish", headers=hd).status_code == 200
        r = h.client.post(f"{BASE}/{skill['id']}/versions", json={}, headers=hd)
        assert r.status_code == 201, r.text
        new = r.json()["skill"]
        assert (new["parent_version_id"], new["source_digest"], new["source_locator"], new["verification_status"]) == (
            skill["id"], "sha256:" + "1" * 64, "zip:a.zip", "unknown")
        with h.Factory() as s:
            with pytest.raises(Exception, match="provenance cannot change"):
                s.execute(text("UPDATE agent_skills SET source_digest = NULL WHERE id = :i"), {"i": skill["id"]})
            s.rollback()

    def test_a_zip_import_records_the_archive(self, h):
        zip_bytes = TestTheExportCarriesTheDigest()._zip({
            "zipped-skill/SKILL.md": render_skill_md(SkillFields(name="zipped-skill", description="d"), "# b\n").encode(),
            "zipped-skill/scripts/run.py": b"print(1)\n"})
        r = h.client.post(f"{BASE}/import", files=[("files", ("bundle.zip", zip_bytes, "application/zip"))],
                          headers=h.headers("t1"))
        assert r.status_code in (200, 201), r.text
        with h.Factory() as s:
            row = s.execute(text("SELECT source_digest, source_locator, verification_status FROM agent_skills "
                                 "WHERE name = 'zipped-skill'")).one()
        assert tuple(row) == ("sha256:" + sha(zip_bytes), "zip:bundle.zip", "unknown")


def test_the_disclosure_mode_text_is_the_enum_name():
    # The manifest's `field disclosure_mode` is the column's text: the enum's name.
    assert SkillDisclosureMode.PROGRESSIVE.name == "PROGRESSIVE"
