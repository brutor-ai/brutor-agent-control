# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""SKILL.md: the one parser, the one field check and the one renderer.

# The format (Agent Skills specification, pinned revision in `diagnostics`)

A SKILL.md is UTF-8 text: a YAML frontmatter between a first line `---` and
the next line `---`, then the Markdown body. The frontmatter is a mapping of
at most these six fields, and no other (`frontmatter.unknown_field`):

    name           required; see `names.py`
    description    required; a string of 1-1024 characters, not blank
    license        a string of 1-1024 characters
    compatibility  a string of 1-500 characters
    metadata       a mapping of string keys to string values
    allowed-tools  a string: the tools, separated by spaces (stored verbatim)

Nothing is invented, truncated, coerced or dropped: a value the rules refuse
is refused, with every diagnostic, and the caller stores nothing.

# The canonical SKILL.md (`render_skill_md`)

What the product stores (`agent_skills.skill_md`), exports, serves to the
Portal and hashes is one rendering of the six fields and the body:

    ---\\n
    name: "<name>"\\n
    description: "<description>"\\n
    license: "<license>"\\n                    when set
    compatibility: "<compatibility>"\\n        when set
    metadata:\\n                               when it has an entry
      "<key>": "<value>"\\n                      one per entry, keys sorted by code point
    allowed-tools: "<allowed-tools>"\\n        when set
    ---\\n
    <body, byte for byte as stored>

Fields in the specification's order; every value a YAML double-quoted
string (`quote`) in which `\\\\`, `"`, line feed and tab are escaped
(`\\\\`, `\\"`, `\\n`, `\\t`), the third hyphen of a run of three is
`\\x2D` (so no reader that splits on `---` misreads it), and every other
character is itself (the reader refuses every character that would need
another escape). The body is what follows the
closing `---` line of the SKILL.md it came from, unchanged. Same fields,
same bytes: the rendering has no date, no tenant and no product key.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Tuple

from app.services.agent_skill_format import names, yaml_strict
from app.services.agent_skill_format.diagnostics import BRUTOR, SPEC, Diagnostic, FormatRefused

SKILL_MD = "SKILL.md"

#: The frontmatter fields of the specification, in its order.
FIELDS: Tuple[str, ...] = ("name", "description", "license", "compatibility", "metadata", "allowed-tools")

MAX_DESCRIPTION_CHARS = 1024
MAX_COMPATIBILITY_CHARS = 500
#: The specification sets no limit for these; the product does (`brutor` rules).
MAX_LICENSE_CHARS = 1024
MAX_ALLOWED_TOOLS_CHARS = 4096
MAX_METADATA_ENTRIES = 128
MAX_METADATA_KEY_CHARS = 256
MAX_METADATA_VALUE_CHARS = 4096
#: The frontmatter's own text, in bytes.
MAX_FRONTMATTER_BYTES = 65_536
#: The body, in characters (the admin API's limit since skills were added).
MAX_BODY_CHARS = 500_000
#: `metadata` keys the product will not store: its own namespace (product
#: settings live in `brutor.skill.yaml`, never in `metadata`) and the one the
#: MCP Skills extension reserves for itself.
RESERVED_METADATA_PREFIXES: Tuple[str, ...] = ("brutor.ai/", "io.modelcontextprotocol/")

DELIMITER = "---"


@dataclass(frozen=True)
class SkillFields:
    """The six frontmatter fields as stored: `None` is absent. `metadata`
    is never empty (an empty mapping is absent)."""

    name: str
    description: str
    license: Optional[str] = None
    compatibility: Optional[str] = None
    metadata: Optional[Mapping[str, str]] = None
    allowed_tools: Optional[str] = None


@dataclass(frozen=True)
class SkillMd:
    """A parsed SKILL.md: its fields and its body."""

    fields: SkillFields
    body: str


_ESCAPES = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\t": "\\t"}


def quote(value: str) -> str:
    """`value` as a YAML double-quoted scalar: `\\`, `"`, line feed and tab
    escaped, and the third hyphen of every run of three written `\\x2D`, so
    the frontmatter never holds the text `---` (readers that find the
    frontmatter by splitting on `---`, as `skills-ref` does, read it whole)."""
    out = []
    run = 0
    for ch in value:
        if ch == "-":
            if run == 2:
                out.append("\\x2D")
                run = 0
                continue
            run += 1
            out.append(ch)
            continue
        run = 0
        out.append(_ESCAPES.get(ch, ch))
    return '"' + "".join(out) + '"'


def render_frontmatter(fields: SkillFields) -> str:
    """The canonical frontmatter block, both delimiter lines included."""
    lines = [DELIMITER, f"name: {quote(fields.name)}", f"description: {quote(fields.description)}"]
    if fields.license is not None:
        lines.append(f"license: {quote(fields.license)}")
    if fields.compatibility is not None:
        lines.append(f"compatibility: {quote(fields.compatibility)}")
    if fields.metadata:
        lines.append("metadata:")
        for key in sorted(fields.metadata):
            lines.append(f"  {quote(key)}: {quote(fields.metadata[key])}")
    if fields.allowed_tools is not None:
        lines.append(f"allowed-tools: {quote(fields.allowed_tools)}")
    lines.append(DELIMITER)
    return "\n".join(lines) + "\n"


def render_skill_md(fields: SkillFields, body: str) -> str:
    """The canonical SKILL.md of `fields` and `body` (see the module's
    docstring). `FormatRefused` when the fields or the body do not conform:
    nothing non-conforming is ever rendered."""
    found = field_diagnostics(fields) + body_diagnostics(body)
    if found:
        raise FormatRefused(found)
    return render_frontmatter(fields) + body


# ---------------------------------------------------------------------------
# Checks
# ---------------------------------------------------------------------------


def _text_field(value: object, field: str, max_chars: int, source_of_max: str) -> List[Diagnostic]:
    rule = field.replace("-", "_")
    if not isinstance(value, str):
        return [Diagnostic(f"{rule}.type", f"'{field}' must be a string.", SPEC, field)]
    if not value.strip():
        return [Diagnostic(f"{rule}.empty", f"'{field}' must not be empty.", SPEC, field)]
    found = []
    if len(value) > max_chars:
        found.append(Diagnostic(
            f"{rule}.length", f"'{field}' must be at most {max_chars} characters; it has {len(value)}.",
            source_of_max, field))
    bad = yaml_strict.first_unprintable(value)
    if bad is not None:
        found.append(Diagnostic(
            f"{rule}.character", f"'{field}' holds the character U+{ord(value[bad]):04X}, which is not allowed.",
            BRUTOR, field))
    return found


def _metadata_diagnostics(value: object) -> List[Diagnostic]:
    if not isinstance(value, Mapping):
        return [Diagnostic("metadata.type", "'metadata' must be a mapping of string keys to string values.",
                           SPEC, "metadata")]
    found: List[Diagnostic] = []
    if len(value) > MAX_METADATA_ENTRIES:
        found.append(Diagnostic("metadata.entries",
                                f"'metadata' may have at most {MAX_METADATA_ENTRIES} entries; it has {len(value)}.",
                                BRUTOR, "metadata"))
    for key in sorted(value, key=str):
        item = value[key]
        if not isinstance(key, str) or not isinstance(item, str):
            found.append(Diagnostic(
                "metadata.value_type",
                f"'metadata' maps strings to strings; the entry {str(key)!r} is not a string value.",
                SPEC, "metadata"))
            continue
        if not key or len(key) > MAX_METADATA_KEY_CHARS:
            found.append(Diagnostic("metadata.key_length",
                                    f"A 'metadata' key must be 1-{MAX_METADATA_KEY_CHARS} characters ({key[:40]!r}).",
                                    BRUTOR, "metadata"))
        if len(item) > MAX_METADATA_VALUE_CHARS:
            found.append(Diagnostic("metadata.value_length",
                                    f"The 'metadata' value of {key!r} is longer than {MAX_METADATA_VALUE_CHARS} "
                                    "characters.", BRUTOR, "metadata"))
        if key.startswith(RESERVED_METADATA_PREFIXES):
            found.append(Diagnostic(
                "metadata.reserved_key",
                f"The 'metadata' key {key!r} is in a reserved namespace ({', '.join(RESERVED_METADATA_PREFIXES)}); "
                "product settings go in brutor.skill.yaml.", BRUTOR, "metadata"))
        for text in (key, item):
            bad = yaml_strict.first_unprintable(text)
            if bad is not None:
                found.append(Diagnostic("metadata.character",
                                        f"The 'metadata' entry {key[:40]!r} holds the character "
                                        f"U+{ord(text[bad]):04X}, which is not allowed.", BRUTOR, "metadata"))
                break
    return found


def field_diagnostics(fields: SkillFields, *, directory: Optional[str] = None) -> List[Diagnostic]:
    """Every rule the six fields break (the directory rule with `directory`)."""
    found = names.name_diagnostics(fields.name, directory=directory)
    found += _text_field(fields.description, "description", MAX_DESCRIPTION_CHARS, SPEC)
    if fields.license is not None:
        found += _text_field(fields.license, "license", MAX_LICENSE_CHARS, BRUTOR)
    if fields.compatibility is not None:
        found += _text_field(fields.compatibility, "compatibility", MAX_COMPATIBILITY_CHARS, SPEC)
    if fields.metadata is not None:
        found += _metadata_diagnostics(fields.metadata)
    if fields.allowed_tools is not None:
        found += _text_field(fields.allowed_tools, "allowed-tools", MAX_ALLOWED_TOOLS_CHARS, BRUTOR)
    return found


def body_diagnostics(body: object) -> List[Diagnostic]:
    if not isinstance(body, str):
        return [Diagnostic("body.type", "The SKILL.md body must be text.", BRUTOR, "body")]
    # The specification's own minimal example has no body: an empty one conforms.
    found = []
    if len(body) > MAX_BODY_CHARS:
        found.append(Diagnostic("body.length", f"The SKILL.md body must be at most {MAX_BODY_CHARS:,} characters; "
                                               f"it has {len(body):,}.", BRUTOR, "body"))
    if "\x00" in body:
        found.append(Diagnostic("body.character", "The SKILL.md body holds a NUL character.", BRUTOR, "body"))
    if body.splitlines()[:1] == [DELIMITER]:
        found.append(Diagnostic(
            "body.frontmatter", "The SKILL.md body starts with a '---' line, as a second frontmatter would: the "
                                "body is what follows the frontmatter, and the fields are given as fields.",
            BRUTOR, "body"))
    return found


def fields_from_mapping(fm: Mapping[str, object]) -> Tuple[Optional[SkillFields], List[Diagnostic]]:
    """The fields of a parsed frontmatter mapping, and every diagnostic of
    its shape (unknown fields, missing required ones). The fields are None
    when the mapping cannot be read as fields at all."""
    found: List[Diagnostic] = []
    unknown = [key for key in fm if key not in FIELDS]
    for key in unknown:
        found.append(Diagnostic(
            "frontmatter.unknown_field",
            f"The frontmatter field {key!r} is not one of the specification's ({', '.join(FIELDS)}); "
            "product settings go in brutor.skill.yaml.", SPEC, str(key)))
    for required in ("name", "description"):
        if required not in fm:
            found.append(Diagnostic(f"{required}.missing", f"The frontmatter has no '{required}'.", SPEC, required))
    metadata = fm.get("metadata")
    if isinstance(metadata, Mapping) and not metadata:
        metadata = None
    fields = SkillFields(
        name=fm.get("name", ""),  # type: ignore[arg-type]
        description=fm.get("description", ""),  # type: ignore[arg-type]
        license=fm.get("license"),  # type: ignore[arg-type]
        compatibility=fm.get("compatibility"),  # type: ignore[arg-type]
        metadata=metadata,  # type: ignore[arg-type]
        allowed_tools=fm.get("allowed-tools"),  # type: ignore[arg-type]
    )
    return fields, found


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------


def split_frontmatter(text: str) -> Tuple[Optional[str], Optional[str], List[Diagnostic]]:
    """(frontmatter text, body, diagnostics). The first line is `---`; the
    frontmatter ends at the next line that is `---`; the body is everything
    after that line's end, unchanged."""
    if text.startswith("\ufeff"):
        return None, None, [Diagnostic("skill_md.bom", "SKILL.md starts with a byte order mark; save it as UTF-8 "
                                                        "without one.", SPEC, None, SKILL_MD)]
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].rstrip("\r\n") != DELIMITER:
        return None, None, [Diagnostic("frontmatter.missing", "SKILL.md must start with a line '---' that opens its "
                                                              "YAML frontmatter.", SPEC, None, SKILL_MD)]
    offset = len(lines[0])
    for line in lines[1:]:
        if line.rstrip("\r\n") == DELIMITER:
            return text[len(lines[0]):offset], text[offset + len(line):], []
        offset += len(line)
    return None, None, [Diagnostic("frontmatter.unclosed", "SKILL.md's frontmatter is not closed by a line '---'.",
                                   SPEC, None, SKILL_MD)]


def check_skill_md(raw: object, *, directory: Optional[str]) -> Tuple[Optional[SkillMd], List[Diagnostic]]:
    """Read a SKILL.md (bytes or text) and report every rule it breaks.

    Returns (the parsed SKILL.md, []) when it conforms, else (None or a
    partial parse, every diagnostic). `directory` is the name of the
    directory the SKILL.md is in, which the name must equal; None only where
    there is no directory (a skill typed into the admin API)."""
    if isinstance(raw, bytes):
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as e:
            return None, [Diagnostic("skill_md.encoding", f"SKILL.md is not UTF-8 (an invalid byte at offset "
                                                          f"{e.start}).", SPEC, None, SKILL_MD)]
    elif isinstance(raw, str):
        text = raw
    else:
        return None, [Diagnostic("skill_md.encoding", "SKILL.md must be text.", SPEC, None, SKILL_MD)]

    fm_text, body, found = split_frontmatter(text)
    if fm_text is None or body is None:
        return None, found
    try:
        fm = yaml_strict.load(fm_text, max_bytes=MAX_FRONTMATTER_BYTES, path=SKILL_MD)
    except yaml_strict.YamlRefused as e:
        return None, [e.diagnostic]
    if fm is None or fm == "":
        fm = {}
    if not isinstance(fm, dict):
        return None, [Diagnostic("frontmatter.not_mapping", "SKILL.md's frontmatter must be a YAML mapping.",
                                 SPEC, None, SKILL_MD)]
    fields, found = fields_from_mapping(fm)
    assert fields is not None
    # A missing required field is reported once (`<field>.missing`), not
    # again as an empty value.
    missing = {"name", "description"} - set(fm)
    found += [d for d in field_diagnostics(fields, directory=directory) if d.field not in missing]
    found += body_diagnostics(body)
    if found:
        return None, found
    return SkillMd(fields=fields, body=body), []


def parse_skill_md(raw: object, *, directory: Optional[str]) -> SkillMd:
    """`check_skill_md`, raising `FormatRefused` with every diagnostic."""
    parsed, found = check_skill_md(raw, directory=directory)
    if found or parsed is None:
        raise FormatRefused(found)
    return parsed


def fields_dict(fields: SkillFields) -> Dict[str, object]:
    """The fields as the admin API and the database name them."""
    return {
        "name": fields.name,
        "description": fields.description,
        "license": fields.license,
        "compatibility": fields.compatibility,
        "metadata": dict(fields.metadata) if fields.metadata else None,
        "allowed_tools": fields.allowed_tools,
    }
