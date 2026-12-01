# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A skill version's content is fixed once it is published, in the database itself.

A skill row is one version. While it is a `draft` or `validated` its content
(the skill row's content columns and its scripts, resources and assets) may
change. When it leaves `draft` (validate, publish, archive) Postgres computes
the version's **content manifest** (format 2, `app/services/agent_skill_identity.py`
is its definition and reader), its SHA-256, the **content hash**, and the
portable **bundle digest**. An edit of a validated version returns it to
draft (its validation lapses and the hash is cleared), and a validated
version is published or archived only while its content still has the hash
it was validated with: what is published is exactly what was validated. Once
`published`, `deprecated`, `archived` or `revoked` (`FIXED_STATUSES`; `revoked`
since revision `skl3_lifecycle`) the database refuses every change to that
content:

* `brutor_skill_manifest(agent_skills)` builds the manifest of a row (the
  row itself, so a BEFORE trigger passes `NEW`) and its files: every field
  column, the risk classes, the egress allow-list, the canonical SKILL.md,
  the sidecar as exported, every file's raw-byte SHA-256 and length, its
  attributes, and the bundle digest. The skill runner verifies it and
  accepts no other format (`skill-runner/src/manifest.rs`).

* `brutor_agent_skill_version_lock` (BEFORE INSERT OR UPDATE on
  `agent_skills`) fills `content_manifest`, `content_hash` and
  `bundle_digest` when a row leaves `draft`; turns a content edit of a
  `validated` row into a return to `draft` (clearing them and the
  validation); refuses publishing or archiving a `validated` row whose
  content no longer matches its hash, or that changes content in the same
  statement; and refuses, on a fixed row, any change to a content column,
  to its import provenance (`source_digest`, `source_locator`), a
  `parent_version_id` other than its clearing (the parent deleted), and any
  return to `draft` or `validated`.

* `brutor_agent_skill_file_lock` (BEFORE INSERT, UPDATE or DELETE on the
  three file tables) refuses a write to a file of a fixed version, and
  returns a `validated` version to `draft` when one of its files is written.
  It locks the skill row (`FOR UPDATE`), so a file write and the validate or
  publish of the same version cannot interleave. Deleting a whole skill or
  a whole tenant still removes the files (the parent row is gone by the time
  the cascade reaches them).

* `brutor_agent_skill_execution_hash` (BEFORE INSERT on
  `agent_skill_executions`) records the content hash of the version that is
  run on its execution record, and refuses a different one if the caller
  states one.

* CHECK constraints: a row has a content hash and a bundle digest exactly
  when it is not a draft; the hash is the SHA-256 of the manifest and the
  digest is the manifest's `bundle` line; an asset is `utf-8` or canonical
  `base64` (so its raw bytes have one spelling, the same in Postgres, Python
  and Rust); the provenance columns have their forms (`PROVENANCE_CHECKS`).

* The Agent Skills format's CHECKs (`FORMAT_CHECKS`): a row that can be
  validated, published or served (`VALIDATED`, `PUBLISHED`, `DEPRECATED`)
  has its canonical SKILL.md (`skill_md`) and its sidecar (`skill_sidecar`),
  both rendered by the format's one renderer (`app/services/agent_skill_format/`)
  on every write; a row with a SKILL.md has the specification's
  string-to-string `metadata`; and `gateway_config` is an object.

The refusals raise SQLSTATE `55000` (object_not_in_prerequisite_state) with
a message that starts `skill_version_locked`. The admin API refuses the same
writes first, with a `409`; the database is the guarantee behind it.

`INSTALL` is executed by the schema revision that introduced this format
(`skl2_manifest_v2`) and by `Base.metadata.create_all` on Postgres (see
`install_on_create`), so a schema built from the models and one built from
the revisions are the same. A change to this module needs a new revision
that executes `INSTALL` again (every statement is `CREATE OR REPLACE` or
drops first) and `BACKFILL`. Earlier revisions carry the statements they
installed themselves.
"""

from __future__ import annotations

from sqlalchemy import MetaData, event, text

from app.constants import agent_skill_provenance as provenance
from app.services import agent_skill_identity as identity

MANIFEST_FORMAT = identity.MANIFEST_HEADER

#: The SQLSTATE of a refused write, and the start of its message.
LOCKED_SQLSTATE = "55000"
LOCKED_MESSAGE = "skill_version_locked"

_FILE_TABLES = ("agent_skill_scripts", "agent_skill_resources", "agent_skill_assets")

# The content columns of a skill row: fixed once the row is not a draft.
# Every column of `identity.COLUMNS["agent_skills"]` that is in the manifest
# or derived from it, and the tenant (`tests/test_skill_identity_v2.py`
# checks the two lists agree).
_CONTENT_COLUMNS_TEXT = (
    "tenant_id", "name", "version", "description", "license", "compatibility", "allowed_tools",
    "skill_md_content", "skill_md_hash", "skill_md", "skill_sidecar", "content_manifest", "content_hash",
    "bundle_digest",
)
_CONTENT_COLUMNS_JSON = ("metadata", "egress_allowlist", "gateway_config", "risk_classes")
_CONTENT_COLUMNS_ENUM = ("disclosure_mode",)
#: Every column the lock fixes, for the test that compares them with the identity.
CONTENT_COLUMNS = _CONTENT_COLUMNS_TEXT + _CONTENT_COLUMNS_JSON + _CONTENT_COLUMNS_ENUM

#: The tool-risk classes a skill version may declare (`agent_skills.risk_classes`).
RISK_CLASSES = identity.RISK_CLASSES
#: The CHECK on `agent_skills.risk_classes` and the function it calls.
CHECK_RISK_CLASSES = "ck_agent_skills_risk_classes"

RISK_CLASSES_VALID_FUNCTION = f"""
CREATE OR REPLACE FUNCTION brutor_skill_risk_classes_valid(p jsonb) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $valid$
SELECT CASE
    WHEN p IS NULL THEN true
    WHEN jsonb_typeof(p) <> 'array' THEN false
    ELSE NOT EXISTS (
            SELECT 1 FROM jsonb_array_elements(p) AS e
             WHERE jsonb_typeof(e) <> 'string'
                OR e #>> '{{}}' NOT IN ({", ".join(f"'{c}'" for c in RISK_CLASSES)}))
        -- canonical: sorted bytewise, no duplicates
        AND p = coalesce((SELECT jsonb_agg(x ORDER BY x)
                            FROM (SELECT DISTINCT x COLLATE "C" AS x
                                    FROM jsonb_array_elements_text(p) AS x) AS d), '[]'::jsonb)
END
$valid$
"""

#: The statuses whose content is fixed: a change is a new version. A draft and
#: a validated version change (an edit returns a validated one to draft).
FIXED_STATUSES = ("PUBLISHED", "DEPRECATED", "ARCHIVED", "REVOKED")
_FIXED_SQL = "(" + ", ".join(f"'{status}'" for status in FIXED_STATUSES) + ")"


def _changed(column: str, cast: str = "") -> str:
    return f"NEW.{column}{cast} IS DISTINCT FROM OLD.{column}{cast}"


_CONTENT_CHANGED = " OR ".join(
    [_changed(c) for c in _CONTENT_COLUMNS_TEXT]
    + [_changed(c, "::jsonb") for c in _CONTENT_COLUMNS_JSON]
    + [_changed(c, "::text") for c in _CONTENT_COLUMNS_ENUM]
)

# ---------------------------------------------------------------------------
# The manifest (format 2; `app/services/agent_skill_identity.py`)
# ---------------------------------------------------------------------------

_SHA = "encode(sha256(convert_to({0}, 'UTF8')), 'hex')"

#: `<sha256> <length>` of bytes.
DIGEST_FUNCTION = r"""
CREATE OR REPLACE FUNCTION brutor_skill_digest(p bytea) RETURNS text
LANGUAGE sql IMMUTABLE STRICT AS $digest$
SELECT encode(sha256(p), 'hex') || ' ' || octet_length(p)::text
$digest$
"""

#: A `field` line of a text value (NULL: absent).
FIELD_FUNCTION = r"""
CREATE OR REPLACE FUNCTION brutor_skill_field(p_name text, p_value text) RETURNS text
LANGUAGE sql IMMUTABLE AS $field$
SELECT 'field ' || p_name || ' '
       || coalesce(brutor_skill_digest(convert_to(p_value, 'UTF8')), 'absent') || E'\n'
$field$
"""

#: The canonical spelling of base64 (RFC 4648 alphabet and padding, no line
#: breaks, zero trailing bits): the one that decodes the same in Postgres,
#: Python (`b64decode(validate=True)`) and Rust (`STANDARD`).
BASE64_CANONICAL_FUNCTION = r"""
CREATE OR REPLACE FUNCTION brutor_skill_base64_canonical(p text) RETURNS boolean
LANGUAGE sql IMMUTABLE STRICT AS $b64$
SELECT CASE
    WHEN p ~ '^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$'
        THEN translate(encode(decode(p, 'base64'), 'base64'), E'\n', '') = p
    ELSE false
END
$b64$
"""

#: An asset's raw bytes: a `base64` asset decoded, a `utf-8` one encoded.
ASSET_BYTES_FUNCTION = r"""
CREATE OR REPLACE FUNCTION brutor_skill_asset_bytes(p_content text, p_encoding text) RETURNS bytea
LANGUAGE sql IMMUTABLE AS $bytes$
SELECT CASE WHEN p_encoding = 'base64' THEN decode(p_content, 'base64')
            ELSE convert_to(p_content, 'UTF8') END
$bytes$
"""

#: The SHA-256 of a file's attributes in `jsonb` text.
ATTRIBUTES_FUNCTION = r"""
CREATE OR REPLACE FUNCTION brutor_skill_attributes(p jsonb) RETURNS text
LANGUAGE sql IMMUTABLE STRICT AS $attrs$
SELECT encode(sha256(convert_to(p::text, 'UTF8')), 'hex')
$attrs$
"""

#: Every file of a version: SKILL.md (kind 0, no manifest line: it has its
#: own), then its scripts (1), resources (2) and assets (3), each with its
#: `<sha256> <length>` and its manifest line.
FILES_FUNCTION = r"""
CREATE OR REPLACE FUNCTION brutor_skill_files(p_skill_id varchar, p_skill_md text)
RETURNS TABLE (kind_order integer, path text, digest text, line text)
LANGUAGE sql STABLE AS $files$
SELECT 0, 'SKILL.md'::text, brutor_skill_digest(convert_to(p_skill_md, 'UTF8')), NULL::text
 WHERE p_skill_md IS NOT NULL
UNION ALL
SELECT 1, s.filename::text, d.digest,
       'script ' || d.digest || ' ' || s.language::text || ' ' || s.execution_mode::text || ' '
       || brutor_skill_attributes(jsonb_build_object(
              'args_schema', s.args_schema::jsonb, 'description', s.description))
       || ' ' || s.filename
  FROM agent_skill_scripts AS s,
       LATERAL (SELECT brutor_skill_digest(convert_to(s.script_content, 'UTF8')) AS digest) AS d
 WHERE s.skill_id = p_skill_id
UNION ALL
SELECT 2, r.filename::text, d.digest,
       'resource ' || d.digest || ' '
       || brutor_skill_attributes(jsonb_build_object(
              'mime_type', r.mime_type, 'resource_type', r.resource_type::text))
       || ' ' || r.filename
  FROM agent_skill_resources AS r,
       LATERAL (SELECT brutor_skill_digest(convert_to(r.content, 'UTF8')) AS digest) AS d
 WHERE r.skill_id = p_skill_id
UNION ALL
SELECT 3, a.filename::text, d.digest,
       'asset ' || d.digest || ' ' || a.encoding || ' '
       || brutor_skill_attributes(jsonb_build_object(
              'asset_type', a.asset_type::text, 'description', a.description,
              'mime_type', a.mime_type, 'vars_schema', a.vars_schema::jsonb))
       || ' ' || a.filename
  FROM agent_skill_assets AS a,
       LATERAL (SELECT brutor_skill_digest(brutor_skill_asset_bytes(a.content, a.encoding)) AS digest) AS d
 WHERE a.skill_id = p_skill_id
$files$
"""

#: The bundle digest of a version: `sha256:` and the SHA-256 of its bundle listing.
BUNDLE_FUNCTION = r"""
CREATE OR REPLACE FUNCTION brutor_skill_bundle_digest(p_skill_id varchar, p_skill_md text) RETURNS text
LANGUAGE sql STABLE AS $bundle$
SELECT 'sha256:' || encode(sha256(convert_to(
           'brutor-skill-bundle 1' || E'\n'
           || coalesce(string_agg(f.digest || ' ' || f.path || E'\n', '' ORDER BY f.path COLLATE "C"), ''),
           'UTF8')), 'hex')
  FROM brutor_skill_files(p_skill_id, p_skill_md) AS f
$bundle$
"""

#: The `bundle` line's digest of a manifest (NULL when it has none).
MANIFEST_BUNDLE_FUNCTION = r"""
CREATE OR REPLACE FUNCTION brutor_skill_manifest_bundle(p text) RETURNS text
LANGUAGE sql IMMUTABLE STRICT AS $mb$
SELECT substring(p from E'\nbundle (sha256:[0-9a-f]{64})\n$')
$mb$
"""


def _field_expression(column: str) -> str:
    if column == "disclosure_mode":
        return "r.disclosure_mode::text"
    if column == "gateway_config":
        return "r.gateway_config::text"
    if column == "metadata":
        return ("CASE WHEN r.metadata IS NULL OR json_typeof(r.metadata) = 'null' THEN NULL "
                "ELSE r.metadata::jsonb::text END")
    return f"r.{column}"


_FIELD_LINES = "\n        || ".join(
    f"brutor_skill_field('{c}', {_field_expression(c)})" for c in identity.FIELD_COLUMNS)

MANIFEST_FUNCTION = r"""
CREATE OR REPLACE FUNCTION brutor_skill_manifest(r agent_skills) RETURNS text
LANGUAGE plpgsql STABLE AS $manifest$
DECLARE
    v_bundle text := brutor_skill_bundle_digest(r.id, r.skill_md);
BEGIN
    RETURN '@HEADER@' || E'\n'
        || @FIELDS@
        || 'risk_classes ' || CASE
               WHEN r.risk_classes IS NULL THEN 'undeclared'
               WHEN jsonb_array_length(r.risk_classes) = 0 THEN 'none'
               ELSE (SELECT string_agg(x, ',' ORDER BY x COLLATE "C")
                       FROM jsonb_array_elements_text(r.risk_classes) AS x) END || E'\n'
        || coalesce((
            SELECT string_agg(line || E'\n', '' ORDER BY line COLLATE "C")
              FROM (
                SELECT 'egress '
                       || CASE WHEN e->>'host' IS NOT NULL THEN 'host ' || (e->>'host')
                               ELSE 'cidr ' || (e->>'cidr') END
                       || ' '
                       || (SELECT string_agg(p, ',' ORDER BY p::integer)
                             FROM json_array_elements_text(e->'ports') AS p) AS line
                  FROM json_array_elements(coalesce(r.egress_allowlist, '[]'::json)) AS e
              ) AS egress), '')
        || 'skill_md ' || coalesce(brutor_skill_digest(convert_to(r.skill_md, 'UTF8')), 'absent') || E'\n'
        || 'sidecar ' || coalesce(brutor_skill_digest(convert_to(
               r.skill_sidecar || 'bundle_digest: "' || v_bundle || '"' || E'\n', 'UTF8')), 'absent') || E'\n'
        || coalesce((
            SELECT string_agg(f.line || E'\n', '' ORDER BY f.kind_order, f.path COLLATE "C")
              FROM brutor_skill_files(r.id, r.skill_md) AS f
             WHERE f.kind_order > 0), '')
        || 'bundle ' || v_bundle || E'\n';
END
$manifest$
""".replace("@HEADER@", MANIFEST_FORMAT).replace("@FIELDS@", _FIELD_LINES)

_LOCKED = f"RAISE EXCEPTION USING ERRCODE = '{LOCKED_SQLSTATE}', MESSAGE = format('{LOCKED_MESSAGE}: "

VERSION_LOCK_FUNCTION = f"""
CREATE OR REPLACE FUNCTION brutor_agent_skill_version_lock() RETURNS trigger
LANGUAGE plpgsql AS $lock$
DECLARE
    v_manifest text;
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.status::text IN {_FIXED_SQL} THEN
        IF NEW.status::text NOT IN {_FIXED_SQL} THEN
            {_LOCKED}skill %s is %s and cannot return to %s; '
                                 'create a new version', OLD.id, lower(OLD.status::text),
                                 lower(NEW.status::text));
        END IF;
        IF {_CONTENT_CHANGED} THEN
            {_LOCKED}skill %s is %s; its content cannot change',
                                 OLD.id, lower(OLD.status::text));
        END IF;
        IF NEW.source_digest IS DISTINCT FROM OLD.source_digest
           OR NEW.source_locator IS DISTINCT FROM OLD.source_locator
           OR (NEW.parent_version_id IS DISTINCT FROM OLD.parent_version_id
               AND NEW.parent_version_id IS NOT NULL) THEN
            {_LOCKED}skill %s is %s; its provenance cannot change',
                                 OLD.id, lower(OLD.status::text));
        END IF;
    ELSIF TG_OP = 'UPDATE' AND OLD.status::text = 'VALIDATED' THEN
        IF NEW.status::text IN {_FIXED_SQL} THEN
            -- What is published (or archived) is exactly what was validated.
            v_manifest := brutor_skill_manifest(NEW);
            IF ({_CONTENT_CHANGED})
               OR {_SHA.format("v_manifest")} IS DISTINCT FROM OLD.content_hash THEN
                {_LOCKED}skill %s changed after it was validated; '
                                     'validate it again', OLD.id);
            END IF;
            RETURN NEW;
        END IF;
        IF NEW.status::text = 'VALIDATED' AND ({_CONTENT_CHANGED}) THEN
            -- An edit of a validated version returns it to draft: its
            -- validation was of the content it had.
            NEW.status := 'DRAFT';
        END IF;
        IF NEW.status::text = 'DRAFT' THEN
            NEW.last_validated_at := NULL;
            NEW.validation_errors := NULL;
        END IF;
    END IF;
    IF NEW.status::text = 'DRAFT' THEN
        NEW.content_manifest := NULL;
        NEW.content_hash := NULL;
        NEW.bundle_digest := NULL;
    ELSIF TG_OP = 'INSERT' OR OLD.status::text = 'DRAFT' THEN
        NEW.content_manifest := brutor_skill_manifest(NEW);
        NEW.content_hash := {_SHA.format("NEW.content_manifest")};
        NEW.bundle_digest := brutor_skill_manifest_bundle(NEW.content_manifest);
    END IF;
    RETURN NEW;
END
$lock$
"""

FILE_LOCK_FUNCTION = f"""
CREATE OR REPLACE FUNCTION brutor_agent_skill_file_lock() RETURNS trigger
LANGUAGE plpgsql AS $lock$
DECLARE
    v_skill varchar;
    v_status text;
    v_tenant varchar;
BEGIN
    FOREACH v_skill IN ARRAY (CASE TG_OP
            WHEN 'INSERT' THEN ARRAY[NEW.skill_id]
            WHEN 'DELETE' THEN ARRAY[OLD.skill_id]
            ELSE ARRAY[OLD.skill_id, NEW.skill_id] END) LOOP
        SELECT status::text INTO v_status FROM agent_skills WHERE id = v_skill FOR UPDATE;
        IF FOUND AND v_status = 'VALIDATED' THEN
            -- A file edit of a validated version returns it to draft.
            UPDATE agent_skills SET status = 'DRAFT' WHERE id = v_skill;
        ELSIF FOUND AND v_status IN {_FIXED_SQL} THEN
            v_tenant := CASE WHEN TG_OP = 'DELETE' THEN OLD.tenant_id ELSE NEW.tenant_id END;
            IF TG_OP = 'DELETE' AND NOT EXISTS (SELECT 1 FROM tenants WHERE id = v_tenant) THEN
                CONTINUE;  -- the tenant is being deleted, and its skills with it
            END IF;
            {_LOCKED}skill %s is %s; its files cannot change',
                                 v_skill, lower(v_status));
        END IF;
    END LOOP;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END
$lock$
"""

EXECUTION_HASH_FUNCTION = f"""
CREATE OR REPLACE FUNCTION brutor_agent_skill_execution_hash() RETURNS trigger
LANGUAGE plpgsql AS $hash$
DECLARE
    v_hash varchar;
BEGIN
    IF NEW.skill_id IS NULL THEN
        RETURN NEW;
    END IF;
    SELECT content_hash INTO v_hash FROM agent_skills WHERE id = NEW.skill_id;
    IF NEW.skill_content_hash IS NOT NULL AND NEW.skill_content_hash IS DISTINCT FROM v_hash THEN
        {_LOCKED}execution %s states content hash %s, '
                             'but skill %s holds %s', NEW.id, NEW.skill_content_hash,
                             NEW.skill_id, coalesce(v_hash, 'none (a draft)'));
    END IF;
    NEW.skill_content_hash := v_hash;
    RETURN NEW;
END
$hash$
"""

METADATA_VALID_FUNCTION = """
CREATE OR REPLACE FUNCTION brutor_skill_metadata_valid(p json) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $valid$
SELECT CASE
    WHEN p IS NULL OR json_typeof(p) = 'null' THEN true
    WHEN json_typeof(p) <> 'object' THEN false
    ELSE NOT EXISTS (SELECT 1 FROM json_each(p) AS e WHERE json_typeof(e.value) <> 'string')
END
$valid$
"""

#: Format 1 and the overloads it was computed by: dropped by `INSTALL`.
_RETIRED = (
    "DROP FUNCTION IF EXISTS brutor_skill_manifest(varchar, text, text, json, jsonb)",
    "DROP FUNCTION IF EXISTS brutor_skill_manifest(varchar, text, text, json)",
)

FUNCTIONS: tuple[str, ...] = _RETIRED + (
    RISK_CLASSES_VALID_FUNCTION,
    METADATA_VALID_FUNCTION,
    DIGEST_FUNCTION,
    FIELD_FUNCTION,
    BASE64_CANONICAL_FUNCTION,
    ASSET_BYTES_FUNCTION,
    ATTRIBUTES_FUNCTION,
    FILES_FUNCTION,
    BUNDLE_FUNCTION,
    MANIFEST_BUNDLE_FUNCTION,
    MANIFEST_FUNCTION,
    VERSION_LOCK_FUNCTION,
    FILE_LOCK_FUNCTION,
    EXECUTION_HASH_FUNCTION,
)

#: Computes the manifest, the hash and the bundle digest of every row that is
#: not a draft, in place (run after `FUNCTIONS`, with the version-lock
#: trigger disabled).
BACKFILL = (
    "UPDATE agent_skills AS s SET content_manifest = m.manifest, "
    f"content_hash = {_SHA.format('m.manifest')}, "
    "bundle_digest = brutor_skill_manifest_bundle(m.manifest) "
    "FROM (SELECT a.id, brutor_skill_manifest(a) AS manifest FROM agent_skills AS a "
    "WHERE a.status <> 'DRAFT') AS m WHERE s.id = m.id"
)

#: The CHECK constraints on `agent_skills` and its files.
CHECK_HASH_WHEN_LOCKED = "ck_agent_skills_content_hash_when_locked"
CHECK_HASH_OF_MANIFEST = "ck_agent_skills_content_hash_of_manifest"
CHECK_BUNDLE_DIGEST = "ck_agent_skills_bundle_digest"
CHECK_ASSET_ENCODING = "ck_agent_skill_assets_encoding"
CHECK_SKILL_MD_WHEN_SERVABLE = "ck_agent_skills_skill_md_when_servable"
CHECK_SIDECAR_WHEN_SERVABLE = "ck_agent_skills_sidecar_when_servable"
CHECK_METADATA = "ck_agent_skills_metadata"
CHECK_GATEWAY_CONFIG = "ck_agent_skills_gateway_config"
CHECK_VERIFICATION_STATUS = "ck_agent_skills_verification_status"
CHECK_SOURCE_DIGEST = "ck_agent_skills_source_digest"
CHECK_SOURCE_LOCATOR = "ck_agent_skills_source_locator"
CHECK_PARENT_VERSION = "ck_agent_skills_parent_version"


def _constraint(table: str, name: str, condition: str) -> tuple[str, str]:
    return (f"ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {name}",
            f"ALTER TABLE {table} ADD CONSTRAINT {name} CHECK ({condition})")


TRIGGERS_AND_CHECKS: tuple[str, ...] = (
    "DROP TRIGGER IF EXISTS trg_agent_skills_version_lock ON agent_skills",
    "CREATE TRIGGER trg_agent_skills_version_lock BEFORE INSERT OR UPDATE ON agent_skills "
    "FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_version_lock()",
    *(
        stmt
        for table in _FILE_TABLES
        for stmt in (
            f"DROP TRIGGER IF EXISTS trg_{table}_file_lock ON {table}",
            f"CREATE TRIGGER trg_{table}_file_lock BEFORE INSERT OR UPDATE OR DELETE ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_file_lock()",
        )
    ),
    "DROP TRIGGER IF EXISTS trg_agent_skill_executions_content_hash ON agent_skill_executions",
    "CREATE TRIGGER trg_agent_skill_executions_content_hash BEFORE INSERT ON agent_skill_executions "
    "FOR EACH ROW EXECUTE FUNCTION brutor_agent_skill_execution_hash()",
    *_constraint("agent_skills", CHECK_HASH_WHEN_LOCKED, "(status = 'DRAFT') = (content_hash IS NULL)"),
    *_constraint("agent_skills", CHECK_HASH_OF_MANIFEST,
                 f"content_hash IS NULL OR (content_manifest IS NOT NULL AND "
                 f"content_hash = {_SHA.format('content_manifest')})"),
    *_constraint("agent_skills", CHECK_BUNDLE_DIGEST,
                 "(bundle_digest IS NULL) = (content_hash IS NULL) AND (bundle_digest IS NULL OR "
                 "bundle_digest = brutor_skill_manifest_bundle(content_manifest))"),
    *_constraint("agent_skill_assets", CHECK_ASSET_ENCODING,
                 "encoding IN ('utf-8', 'base64') AND "
                 "(encoding <> 'base64' OR brutor_skill_base64_canonical(content))"),
)

#: The CHECK on the declared risk classes (needs `RISK_CLASSES_VALID_FUNCTION`).
RISK_CLASSES_CHECK: tuple[str, ...] = _constraint(
    "agent_skills", CHECK_RISK_CLASSES, "brutor_skill_risk_classes_valid(risk_classes)")

#: The CHECKs of the Agent Skills format (need `METADATA_VALID_FUNCTION`).
FORMAT_CHECKS: tuple[str, ...] = (
    # A revoked version may be one archived without a canonical SKILL.md
    # (revision `skl1_conformance`): it is never served either.
    *_constraint("agent_skills", CHECK_SKILL_MD_WHEN_SERVABLE,
                 "status::text IN ('DRAFT', 'ARCHIVED', 'REVOKED') OR skill_md IS NOT NULL"),
    *_constraint("agent_skills", CHECK_SIDECAR_WHEN_SERVABLE,
                 "status::text IN ('DRAFT', 'ARCHIVED', 'REVOKED') OR skill_sidecar IS NOT NULL"),
    *_constraint("agent_skills", CHECK_METADATA, "skill_md IS NULL OR brutor_skill_metadata_valid(metadata)"),
    *_constraint("agent_skills", CHECK_GATEWAY_CONFIG, "jsonb_typeof(gateway_config) = 'object'"),
)

_URL = "^[A-Za-z][A-Za-z0-9+.-]*://"

#: The forms of the provenance columns (`app/services/agent_skill_provenance.py`).
#: `verification_status` holds `unsigned` or `unknown` only: nothing verifies a
#: publisher signature yet, so nothing may claim `verified` (or `invalid`).
PROVENANCE_CHECKS: tuple[str, ...] = (
    *_constraint("agent_skills", CHECK_VERIFICATION_STATUS,
                 "verification_status IN ("
                 + ", ".join(f"'{v.value}'" for v in provenance.ACTIVE_VERIFICATION_STATUSES) + ")"),
    *_constraint("agent_skills", CHECK_SOURCE_DIGEST,
                 "source_digest IS NULL OR source_digest ~ '^sha256:[0-9a-f]{64}$' "
                 "OR source_digest ~ '^git:([0-9a-f]{40}|[0-9a-f]{64}):[^[:cntrl:]]+$'"),
    *_constraint("agent_skills", CHECK_SOURCE_LOCATOR,
                 "source_locator IS NULL OR (source_locator <> '' "
                 "AND source_locator !~ '[[:cntrl:]]' "
                 f"AND source_locator !~ '{_URL}[^/]*@' "
                 f"AND source_locator !~ '{_URL}[^?#]*[?#]')"),
    *_constraint("agent_skills", CHECK_PARENT_VERSION, "parent_version_id IS DISTINCT FROM id"),
)

INSTALL: tuple[str, ...] = (FUNCTIONS + TRIGGERS_AND_CHECKS + RISK_CLASSES_CHECK + FORMAT_CHECKS
                            + PROVENANCE_CHECKS)

_CHECKS = (
    ("agent_skills", CHECK_PARENT_VERSION), ("agent_skills", CHECK_SOURCE_LOCATOR),
    ("agent_skills", CHECK_SOURCE_DIGEST), ("agent_skills", CHECK_VERIFICATION_STATUS),
    ("agent_skills", CHECK_GATEWAY_CONFIG), ("agent_skills", CHECK_METADATA),
    ("agent_skills", CHECK_SIDECAR_WHEN_SERVABLE), ("agent_skills", CHECK_SKILL_MD_WHEN_SERVABLE),
    ("agent_skills", CHECK_RISK_CLASSES), ("agent_skill_assets", CHECK_ASSET_ENCODING),
    ("agent_skills", CHECK_BUNDLE_DIGEST), ("agent_skills", CHECK_HASH_OF_MANIFEST),
    ("agent_skills", CHECK_HASH_WHEN_LOCKED),
)

UNINSTALL: tuple[str, ...] = (
    *(f"ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {name}" for table, name in _CHECKS),
    "DROP TRIGGER IF EXISTS trg_agent_skill_executions_content_hash ON agent_skill_executions",
    *(f"DROP TRIGGER IF EXISTS trg_{table}_file_lock ON {table}" for table in _FILE_TABLES),
    "DROP TRIGGER IF EXISTS trg_agent_skills_version_lock ON agent_skills",
    "DROP FUNCTION IF EXISTS brutor_agent_skill_execution_hash()",
    "DROP FUNCTION IF EXISTS brutor_agent_skill_file_lock()",
    "DROP FUNCTION IF EXISTS brutor_agent_skill_version_lock()",
    "DROP FUNCTION IF EXISTS brutor_skill_manifest(agent_skills)",
    "DROP FUNCTION IF EXISTS brutor_skill_manifest_bundle(text)",
    "DROP FUNCTION IF EXISTS brutor_skill_bundle_digest(varchar, text)",
    "DROP FUNCTION IF EXISTS brutor_skill_files(varchar, text)",
    "DROP FUNCTION IF EXISTS brutor_skill_attributes(jsonb)",
    "DROP FUNCTION IF EXISTS brutor_skill_asset_bytes(text, text)",
    "DROP FUNCTION IF EXISTS brutor_skill_base64_canonical(text)",
    "DROP FUNCTION IF EXISTS brutor_skill_field(text, text)",
    "DROP FUNCTION IF EXISTS brutor_skill_digest(bytea)",
    "DROP FUNCTION IF EXISTS brutor_skill_risk_classes_valid(jsonb)",
    "DROP FUNCTION IF EXISTS brutor_skill_metadata_valid(json)",
)


_LOCKED_TABLES = frozenset({"agent_skills", "agent_skill_executions", *_FILE_TABLES})


def _install_after_create(target, connection, tables=None, **_kw) -> None:
    if connection.dialect.name != "postgresql":
        return
    if not _LOCKED_TABLES <= {t.name for t in (tables or ())}:
        return  # a partial create_all, or the tables were there already
    for statement in INSTALL:
        connection.execute(text(statement))


def install_on_create(metadata: MetaData) -> None:
    """Execute `INSTALL` after `metadata.create_all` on Postgres, when that call
    created the skill tables."""
    event.listen(metadata, "after_create", _install_after_create)


def is_locked_error(exc: BaseException) -> bool:
    """True for the database's refusal of a write to a version that is not a draft."""
    orig = getattr(exc, "orig", None)
    code = getattr(orig, "pgcode", None) or getattr(getattr(orig, "diag", None), "sqlstate", None)
    return code == LOCKED_SQLSTATE and LOCKED_MESSAGE in str(orig)
