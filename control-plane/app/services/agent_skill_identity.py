# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A skill version's content identity: manifest format 2 and the portable bundle digest.

The database computes a version's **content manifest** when the version
leaves draft (`app/database/skill_version_lock.py`, function
`brutor_skill_manifest`), and the SHA-256 of the manifest is the version's
**content hash** (`agent_skills.content_hash`). This module is the format's
Python reader, its bundle digest and the record of which column of a version
is in the identity (`COLUMNS`). The skill runner reads the same format
(`skill-runner/src/manifest.rs`) and accepts nothing else.

# The manifest (format 2)

UTF-8 text, one line per part of the content, every line ending with a line
feed (the last one too), in this order::

    brutor-skill-manifest 2
    field <column> <sha256> <length>          one per field column, sorted by
    field <column> absent                     column name (FIELD_COLUMNS)
    risk_classes undeclared | none | <class>[,<class>...]
    egress cidr|host <destination> <port>[,<port>...]   zero or more, sorted bytewise
    skill_md <sha256> <length> | skill_md absent        the canonical SKILL.md
    sidecar <sha256> <length> | sidecar absent          brutor.skill.yaml as exported
    script <sha256> <length> <LANGUAGE> <EXECUTION_MODE> <attributes> <path>
    resource <sha256> <length> <attributes> <path>
    asset <sha256> <length> <ENCODING> <attributes> <path>
    bundle sha256:<hex>

* The first line is the format and its version, and is the domain
  separation of the content hash: no other text the product hashes starts
  with it.
* `<sha256>` is lowercase hex over the **exact bytes**, and `<length>` is
  their number, in decimal without leading zeros. A text column's bytes are
  its UTF-8; a script's or a resource's its UTF-8 (the stored text is the
  file, losslessly); an asset's its **raw bytes** (a `base64` asset decoded,
  a `utf-8` one encoded): what the file is on disk, so a file line's digest
  and length are the MCP Skills extension's `sha256:<hex>` and size of that
  file.
* A JSON column (`gateway_config`, `metadata`) is hashed in its PostgreSQL
  `jsonb` text form (`value::jsonb::text`: keys ordered, one spelling of
  every value), so equal settings hash equally however they were written.
* `skill_md` is `agent_skills.skill_md`, the canonical SKILL.md of the one
  renderer (`agent_skill_format/skill_md.py`), byte for byte. `absent` only
  for a row of an earlier format that does not conform (never served).
* `sidecar` is `brutor.skill.yaml` byte for byte as an export writes it: the
  stored rendering (`agent_skills.skill_sidecar`, `agent_skill_format/
  sidecar.py`) followed by the line `bundle_digest: "sha256:<hex>"`.
* `<attributes>` is the SHA-256 of the file's other content in `jsonb` text:
  a script's `{"args_schema", "description"}`, a resource's `{"mime_type",
  "resource_type"}`, an asset's `{"asset_type", "description", "mime_type",
  "vars_schema"}` (absent values are JSON null).
* `<ENCODING>` is how an asset is stored and sent: `utf-8` or `base64`
  (canonical base64, `ck_agent_skill_assets_encoding`).
* Files are sorted bytewise by path within their kind, kinds in the order
  above. A path is in normal form (`agent_skill_paths`) and never holds a
  control character; last on its line, it needs no quoting.
* `bundle` is the portable bundle digest (below), which the database writes
  to `agent_skills.bundle_digest` as well. A reader recomputes it from the
  manifest's own `skill_md`, script, resource and asset lines and refuses a
  manifest whose `bundle` line differs.

Not in the manifest: the tenant and the row id (the same content is the same
identity in every tenant), and what is not content (`COLUMNS` says what and
why). The name and the version are fields, so two skills with the same files
have different hashes.

# The portable bundle digest

What every copy of the version's directory can be checked against: the
admin export, the Portal's local install, a laptop copy, an MCP
distribution. Over the **bundle listing**::

    brutor-skill-bundle 1
    <sha256> <length> <path>          SKILL.md and every script, resource and
                                      asset, sorted bytewise by path

with the same per-file digests and lengths as the manifest, the paths
relative to the skill's directory. `brutor.skill.yaml` is not in it (the
Portal's bundle has none, and the admin export's carries the digest). The
digest is written `sha256:<hex>` of the listing's UTF-8 bytes: in the
manifest, `agent_skills.bundle_digest`, the export's sidecar and its
`X-Brutor-Bundle-Digest` header.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

MANIFEST_HEADER = "brutor-skill-manifest 2"
BUNDLE_HEADER = "brutor-skill-bundle 1"
DIGEST_PREFIX = "sha256:"
SKILL_MD_PATH = "SKILL.md"

#: The field columns of `agent_skills`, in the manifest's order (bytewise).
FIELD_COLUMNS: Tuple[str, ...] = (
    "allowed_tools", "compatibility", "description", "disclosure_mode", "gateway_config", "license",
    "metadata", "name", "skill_md_content", "version",
)
#: The field columns hashed in their `jsonb` text form.
JSON_FIELD_COLUMNS = frozenset({"gateway_config", "metadata"})

FILE_KINDS: Tuple[str, ...] = ("script", "resource", "asset")
LANGUAGES = ("PYTHON", "JAVASCRIPT", "TYPESCRIPT", "BASH")
EXECUTION_MODES = ("SANDBOX", "TRUSTED", "DISABLED")
ASSET_ENCODINGS = ("utf-8", "base64")
RISK_CLASSES = ("destructive", "idempotent", "open_world", "read_only")

# ---------------------------------------------------------------------------
# Which column is content
# ---------------------------------------------------------------------------

#: Every column of a skill version's tables and how the identity treats it.
#: A value starting `manifest:` names the manifest line that covers the
#: column; any other value is why the column is not content (a category,
#: then the reason). A column missing here fails
#: `tests/test_skill_identity_v2.py`: a new column is declared, never
#: silently outside the identity.
COLUMNS: Dict[str, Dict[str, str]] = {
    "agent_skills": {
        "id": "identity: the row, not its content; the same content is the same hash in any row",
        "tenant_id": "identity: the scope; the same content is the same hash in every tenant",
        "name": "manifest: field name",
        "description": "manifest: field description",
        "license": "manifest: field license",
        "compatibility": "manifest: field compatibility",
        "allowed_tools": "manifest: field allowed_tools",
        "metadata": "manifest: field metadata",
        "skill_md_content": "manifest: field skill_md_content",
        "skill_md": "manifest: skill_md",
        "skill_sidecar": "manifest: sidecar",
        "gateway_config": "manifest: field gateway_config",
        "version": "manifest: field version",
        "disclosure_mode": "manifest: field disclosure_mode",
        "egress_allowlist": "manifest: egress",
        "risk_classes": "manifest: risk_classes",
        "content_manifest": "derived: the manifest itself",
        "content_hash": "derived: the SHA-256 of the manifest",
        "bundle_digest": "derived: the manifest's bundle line",
        "skill_md_hash": "derived: the SHA-256 of skill_md_content, which is a field",
        "tenant_limits": "operator: the installation's limits, changed without a new version (audited)",
        "tenant_governance": "operator: the installation's policy, changed without a new version (audited)",
        "pricing": "operator: the declared price of the skill, not of a version",
        "enabled": "operator: whether the installation serves the skill",
        "trusted_fact_source": "operator: the installation's trust in the skill's outputs",
        "distribution_enabled": "operator: whether the installation distributes the version's files to hosts",
        "status": "lifecycle: where the version is in its lifecycle",
        "published_at": "lifecycle: when it was published",
        "published_by": "lifecycle: who published it",
        "deprecated_at": "lifecycle: when it was deprecated",
        "deprecation_reason": "lifecycle: why it was deprecated",
        "revoked_at": "lifecycle: when it was revoked",
        "revoked_by": "lifecycle: who revoked it",
        "revocation_reason": "lifecycle: why it was revoked",
        "validation_errors": "lifecycle: the last validation's findings",
        "last_validated_at": "lifecycle: when it was last validated",
        "execution_count": "counter: how often it ran",
        "last_executed_at": "counter: when it last ran",
        "workflow_definition": "editor: the workflow editor's canvas; nothing runs it",
        "workflow_executions": "editor: the workflow editor's run history",
        "created_at": "audit: when the row was written",
        "updated_at": "audit: when the row was last written",
        "created_by": "audit: who wrote the row",
        "updated_by": "audit: who last wrote the row",
        "source_repo_id": "provenance: the skill source it was synchronised from",
        "source_commit_sha": "provenance: the commit it was synchronised from",
        "source_path": "provenance: its path in the repository",
        "parent_version_id": "provenance: the version it was made from",
        "source_digest": "provenance: the digest of what it was imported from",
        "source_locator": "provenance: where it was imported from, redacted",
        "original_digest": "provenance: the digest of the files it was imported from, as they came",
        "original_bundle_digest": "provenance: the digest of our form of those files",
        "source_repository": "provenance: the one key of the repository it was synchronised from",
        "verification_status": "provenance: whether a publisher signature was verified",
        "origin_type": "provenance: how the version was made (manual, zip, git, new_version)",
        "content_authors": "audit: who wrote the version's content (separation of duties)",
    },
    "agent_skill_scripts": {
        "id": "identity: the row",
        "tenant_id": "identity: the scope",
        "skill_id": "identity: the version the file belongs to",
        "filename": "manifest: script path",
        "script_content": "manifest: script sha256 and length",
        "language": "manifest: script language",
        "execution_mode": "manifest: script execution mode",
        "description": "manifest: script attributes",
        "args_schema": "manifest: script attributes",
        "script_hash": "derived: the SHA-256 of the content",
        "approved_by": "review: who approved the TRUSTED mode, which is hashed",
        "approved_at": "review: when the TRUSTED mode was approved",
        "created_at": "audit: when the row was written",
        "updated_at": "audit: when the row was last written",
    },
    "agent_skill_resources": {
        "id": "identity: the row",
        "tenant_id": "identity: the scope",
        "skill_id": "identity: the version the file belongs to",
        "filename": "manifest: resource path",
        "content": "manifest: resource sha256 and length",
        "resource_type": "manifest: resource attributes",
        "mime_type": "manifest: resource attributes",
        "content_hash": "derived: the SHA-256 of the content",
        "size_bytes": "derived: the length, which the manifest computes from the bytes",
        "created_at": "audit: when the row was written",
        "updated_at": "audit: when the row was last written",
    },
    "agent_skill_assets": {
        "id": "identity: the row",
        "tenant_id": "identity: the scope",
        "skill_id": "identity: the version the file belongs to",
        "filename": "manifest: asset path",
        "content": "manifest: asset sha256 and length (raw bytes)",
        "encoding": "manifest: asset encoding",
        "asset_type": "manifest: asset attributes",
        "description": "manifest: asset attributes",
        "mime_type": "manifest: asset attributes",
        "vars_schema": "manifest: asset attributes",
        "content_hash": "derived: the SHA-256 of the stored text",
        "size_bytes": "derived: the length, which the manifest computes from the raw bytes",
        "created_at": "audit: when the row was written",
        "updated_at": "audit: when the row was last written",
    },
}


def hashed_columns(table: str) -> List[str]:
    """The columns of `table` the manifest covers."""
    return sorted(c for c, how in COLUMNS[table].items() if how.startswith("manifest:"))


def unclassified_columns(found: Mapping[str, Iterable[str]]) -> Dict[str, List[str]]:
    """`found` is {table: its columns, as the database has them}. Returns,
    per table, the columns `COLUMNS` does not declare, and the declared ones
    the table does not have (prefixed `-`): empty when the record is exact."""
    out: Dict[str, List[str]] = {}
    for table, columns in found.items():
        have = set(columns)
        known = set(COLUMNS.get(table, {}))
        diff = sorted(have - known) + sorted(f"-{c}" for c in known - have)
        if diff:
            out[table] = diff
    return out


# ---------------------------------------------------------------------------
# Digests
# ---------------------------------------------------------------------------


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class FileDigest:
    """A file's raw-byte SHA-256 (hex) and length."""

    sha256: str
    length: int

    @classmethod
    def of(cls, data: bytes) -> "FileDigest":
        return cls(sha256_hex(data), len(data))

    def mcp(self) -> str:
        """The MCP Skills extension's spelling of the digest."""
        return DIGEST_PREFIX + self.sha256


def file_bytes(content: str, encoding: Optional[str]) -> bytes:
    """A stored file's raw bytes: a `base64` one decoded (strictly: the
    canonical spelling only, as the database requires), any other encoded as
    UTF-8. `ValueError` for base64 that is not canonical."""
    if (encoding or "utf-8") == "base64":
        data = base64.b64decode(content or "", validate=True)
        if base64.b64encode(data).decode("ascii") != (content or ""):
            raise ValueError("not canonical base64")
        return data
    return (content or "").encode("utf-8")


def bundle_listing(files: Iterable[Tuple[str, FileDigest]]) -> str:
    """The bundle listing of (path, digest): SKILL.md and every file."""
    rows = sorted(files, key=lambda f: f[0].encode("utf-8"))
    seen = set()
    lines = [BUNDLE_HEADER]
    for path, d in rows:
        if path in seen:
            raise ValueError(f"the path {path!r} is twice in the bundle")
        seen.add(path)
        lines.append(f"{d.sha256} {d.length} {path}")
    return "\n".join(lines) + "\n"


def bundle_digest(files: Iterable[Tuple[str, FileDigest]]) -> str:
    """`sha256:<hex>` of the bundle listing."""
    return DIGEST_PREFIX + sha256_hex(bundle_listing(files).encode("utf-8"))


def bundle_digest_of_bytes(files: Iterable[Tuple[str, bytes]]) -> str:
    """The bundle digest of a directory's files: (path relative to the skill's
    directory, bytes), SKILL.md included, `brutor.skill.yaml` not."""
    return bundle_digest((p, FileDigest.of(b)) for p, b in files)


def sidecar_digest_line(digest: str) -> str:
    """The line an export appends to the stored `brutor.skill.yaml`."""
    return f'bundle_digest: "{digest}"\n'


# ---------------------------------------------------------------------------
# The reader
# ---------------------------------------------------------------------------


class ManifestInvalid(ValueError):
    """A manifest that is not format 2, with the 1-based line."""

    def __init__(self, line: int, message: str) -> None:
        super().__init__(f"line {line}: {message}")
        self.line = line
        self.message = message


@dataclass(frozen=True)
class ManifestFile:
    kind: str
    path: str
    digest: FileDigest
    attributes: str
    language: Optional[str] = None
    execution_mode: Optional[str] = None
    encoding: Optional[str] = None


@dataclass
class Manifest:
    fields: Dict[str, Optional[FileDigest]]
    risk_classes: Optional[List[str]]
    egress: List[str]
    skill_md: Optional[FileDigest]
    sidecar: Optional[FileDigest]
    files: List[ManifestFile] = field(default_factory=list)
    bundle: str = ""

    def bundle_files(self) -> List[Tuple[str, FileDigest]]:
        out = [(f.path, f.digest) for f in self.files]
        if self.skill_md is not None:
            out.append((SKILL_MD_PATH, self.skill_md))
        return out


_HEX = re.compile(r"[0-9a-f]{64}")
_LENGTH = re.compile(r"0|[1-9][0-9]{0,15}")
_PORTS = re.compile(r"[1-9][0-9]{0,4}(,[1-9][0-9]{0,4})*")


def _digest(n: int, sha: str, length: str) -> FileDigest:
    if not _HEX.fullmatch(sha):
        raise ManifestInvalid(n, "not a lowercase hex SHA-256 digest")
    if not _LENGTH.fullmatch(length):
        raise ManifestInvalid(n, "not a length (decimal, no leading zeros)")
    return FileDigest(sha, int(length))


def _optional_digest(n: int, rest: str, what: str) -> Optional[FileDigest]:
    if rest == "absent":
        return None
    parts = rest.split(" ")
    if len(parts) != 2:
        raise ManifestInvalid(n, f"expected '{what} <sha256> <length>' or '{what} absent'")
    return _digest(n, *parts)


def parse_manifest(text: str) -> Manifest:
    """Read a format 2 manifest; `ManifestInvalid` for anything else (another
    format, a line out of order, a malformed digest or length, a duplicate
    path, a `bundle` line its own files do not give, data after the last
    line feed)."""
    if not text.endswith("\n"):
        raise ManifestInvalid(text.count("\n") + 1, "the manifest does not end with a line feed")
    lines = text[:-1].split("\n")
    if lines[0] != MANIFEST_HEADER:
        raise ManifestInvalid(1, "an unknown manifest format version" if lines[0].startswith(
            "brutor-skill-manifest ") else "not a skill content manifest")
    n = 1
    fields: Dict[str, Optional[FileDigest]] = {}

    def line(i: int) -> str:
        if i - 1 >= len(lines):
            raise ManifestInvalid(i, "the manifest ends early")
        return lines[i - 1]

    for column in FIELD_COLUMNS:
        n += 1
        prefix = f"field {column} "
        current = line(n)
        if not current.startswith(prefix):
            raise ManifestInvalid(n, f"expected the line 'field {column} ...'")
        fields[column] = _optional_digest(n, current[len(prefix):], f"field {column}")
    for column in ("name", "description", "version", "disclosure_mode", "skill_md_content", "gateway_config"):
        if fields[column] is None:
            raise ManifestInvalid(FIELD_COLUMNS.index(column) + 2, f"the field {column} is never absent")

    n += 1
    current = line(n)
    if not current.startswith("risk_classes "):
        raise ManifestInvalid(n, "expected 'risk_classes undeclared|none|<classes>'")
    value = current[len("risk_classes "):]
    risk: Optional[List[str]]
    if value == "undeclared":
        risk = None
    elif value == "none":
        risk = []
    else:
        risk = value.split(",")
        if any(c not in RISK_CLASSES for c in risk) or risk != sorted(set(risk)):
            raise ManifestInvalid(n, "risk classes are unknown, unsorted or repeated")

    egress: List[str] = []
    n += 1
    while n <= len(lines) and line(n).startswith("egress "):
        current = line(n)
        parts = current.split(" ")
        if len(parts) != 4 or parts[1] not in ("host", "cidr") or not _PORTS.fullmatch(parts[3]):
            raise ManifestInvalid(n, "expected 'egress host|cidr <destination> <ports>'")
        ports = [int(p) for p in parts[3].split(",")]
        if any(p > 65535 for p in ports) or ports != sorted(set(ports)):
            raise ManifestInvalid(n, "ports are not 1-65535 in ascending order")
        if egress and egress[-1].encode() >= current.encode():
            raise ManifestInvalid(n, "egress lines out of order")
        if any(e.split(" ")[1:3] == parts[1:3] for e in egress):
            raise ManifestInvalid(n, "a duplicate egress destination")
        egress.append(current)
        n += 1

    current = line(n)
    if not current.startswith("skill_md "):
        raise ManifestInvalid(n, "expected 'skill_md <sha256> <length>' or 'skill_md absent'")
    skill_md = _optional_digest(n, current[len("skill_md "):], "skill_md")
    n += 1
    current = line(n)
    if not current.startswith("sidecar "):
        raise ManifestInvalid(n, "expected 'sidecar <sha256> <length>' or 'sidecar absent'")
    sidecar = _optional_digest(n, current[len("sidecar "):], "sidecar")

    files: List[ManifestFile] = []
    folded: set = set()
    kind_index = 0
    previous: Optional[bytes] = None
    n += 1
    while n <= len(lines) and not line(n).startswith("bundle "):
        current = line(n)
        kind, _, rest = current.partition(" ")
        if kind not in FILE_KINDS:
            raise ManifestInvalid(n, f"an unknown kind {kind!r}")
        k = FILE_KINDS.index(kind)
        if k < kind_index:
            raise ManifestInvalid(n, "a line out of order (kinds come in a fixed order)")
        if k > kind_index:
            kind_index, previous = k, None
        want = {"script": 5, "resource": 3, "asset": 4}[kind]
        parts = rest.split(" ", want)
        if len(parts) != want + 1 or not parts[-1]:
            raise ManifestInvalid(n, f"a {kind} line is incomplete")
        digest = _digest(n, parts[0], parts[1])
        language = mode = encoding = None
        if kind == "script":
            language, mode = parts[2], parts[3]
            if language not in LANGUAGES:
                raise ManifestInvalid(n, f"an unknown script language {language!r}")
            if mode not in EXECUTION_MODES:
                raise ManifestInvalid(n, f"an unknown execution mode {mode!r}")
        if kind == "asset":
            encoding = parts[2]
            if encoding not in ASSET_ENCODINGS:
                raise ManifestInvalid(n, f"an unknown asset encoding {encoding!r}")
        attributes, path = parts[-2], parts[-1]
        if not _HEX.fullmatch(attributes):
            raise ManifestInvalid(n, "the attributes are not a lowercase hex SHA-256 digest")
        if path == SKILL_MD_PATH or any(ord(c) < 0x20 or ord(c) == 0x7F for c in path):
            raise ManifestInvalid(n, "the path is not a file path of the skill")
        if previous is not None and previous >= path.encode("utf-8"):
            raise ManifestInvalid(n, f"{kind} lines out of order by path")
        if path.casefold() in folded:
            raise ManifestInvalid(n, "a duplicate path (case folded)")
        folded.add(path.casefold())
        previous = path.encode("utf-8")
        files.append(ManifestFile(kind, path, digest, attributes, language, mode, encoding))
        n += 1

    current = line(n)
    if not current.startswith("bundle " + DIGEST_PREFIX) or not _HEX.fullmatch(current[len("bundle sha256:"):]):
        raise ManifestInvalid(n, "expected 'bundle sha256:<hex>'")
    if n != len(lines):
        raise ManifestInvalid(n + 1, "data after the bundle line")
    m = Manifest(fields, risk, egress, skill_md, sidecar, files, current[len("bundle "):])
    if bundle_digest(m.bundle_files()) != m.bundle:
        raise ManifestInvalid(n, "the bundle digest is not the digest of the manifest's files")
    return m


def content_hash(manifest_text: str) -> str:
    return sha256_hex(manifest_text.encode("utf-8"))


# ---------------------------------------------------------------------------
# The writer (the database's function is the one that counts; this one is
# its independent restatement, for the tests and the documentation)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FileEntry:
    kind: str
    path: str
    data: bytes
    attributes_jsonb: str
    language: Optional[str] = None
    execution_mode: Optional[str] = None
    encoding: Optional[str] = None


def render_manifest(
    *,
    fields: Mapping[str, Optional[str]],
    risk_classes: Optional[Sequence[str]],
    egress_lines: Sequence[str],
    skill_md: Optional[str],
    sidecar_stored: Optional[str],
    files: Sequence[FileEntry],
) -> str:
    """The manifest of a version. `fields` is {column: its text}, a JSON
    column in its `jsonb` text form, None for absent; `egress_lines` the
    rule lines (`egress ...`); `sidecar_stored` `agent_skills.skill_sidecar`."""
    def opt(prefix: str, text: Optional[str]) -> str:
        if text is None:
            return f"{prefix} absent"
        d = FileDigest.of(text.encode("utf-8"))
        return f"{prefix} {d.sha256} {d.length}"

    lines = [MANIFEST_HEADER]
    lines += [opt(f"field {c}", fields.get(c)) for c in FIELD_COLUMNS]
    if risk_classes is None:
        lines.append("risk_classes undeclared")
    elif not risk_classes:
        lines.append("risk_classes none")
    else:
        lines.append("risk_classes " + ",".join(sorted(risk_classes)))
    lines += sorted(egress_lines, key=lambda s: s.encode("utf-8"))
    bundle: List[Tuple[str, FileDigest]] = []
    if skill_md is not None:
        bundle.append((SKILL_MD_PATH, FileDigest.of(skill_md.encode("utf-8"))))
    ordered = sorted(files, key=lambda f: (FILE_KINDS.index(f.kind), f.path.encode("utf-8")))
    bundle += [(f.path, FileDigest.of(f.data)) for f in ordered]
    digest = bundle_digest(bundle)
    lines.append(opt("skill_md", skill_md))
    lines.append(opt("sidecar", None if sidecar_stored is None else sidecar_stored + sidecar_digest_line(digest)))
    for f in ordered:
        d = FileDigest.of(f.data)
        attrs = sha256_hex(f.attributes_jsonb.encode("utf-8"))
        middle = {
            "script": f"{f.language} {f.execution_mode} ",
            "resource": "",
            "asset": f"{f.encoding} ",
        }[f.kind]
        lines.append(f"{f.kind} {d.sha256} {d.length} {middle}{attrs} {f.path}")
    lines.append(f"bundle {digest}")
    return "\n".join(lines) + "\n"
