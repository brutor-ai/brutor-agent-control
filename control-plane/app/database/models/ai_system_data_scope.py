# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Run data scope and cross-run record reach.

* `AISystemDataScope` — per AI System: which tool argument names which kind of
  record, and whether a run's calls outside its declared scope are recorded
  (`audit`) or refused (`enforce`).
* `AISystemRunScope` — what a run declared (`X-Brutor-Run-Scope`). The first
  value of a key binds; written by the core.
* `AISystemRecordAccess` — one evaluated record reference per tool call, with
  the verdict. Written by the core; the raw value is never stored (keyed
  reference). Pruned after 35 days by the core.
* `AISystemReachRule` — a declared limit on distinct records per requester,
  key, agent or system in a window, swept by the core.

Wire contract with `gateway-core/src/services/data_scope.rs` and
`record_reach.rs`: the mode, source, verdict and group-by vocabularies below.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    Index,
    Integer,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB

from app.database import Base

MODE_OFF = "off"
MODE_AUDIT = "audit"
MODE_ENFORCE = "enforce"
MODES = (MODE_OFF, MODE_AUDIT, MODE_ENFORCE)

ON_UNBOUND = ("deny", "allow")

SOURCE_DECLARED = "declared"
SOURCE_SUBJECT = "subject"
SOURCES = (SOURCE_DECLARED, SOURCE_SUBJECT)

VERDICT_IN_SCOPE = "in_scope"
VERDICTS = (
    VERDICT_IN_SCOPE,
    "unbound",
    "conflict",
    "out_of_scope",
    "missing_argument",
    "unscoped_tool",
)
VIOLATION_VERDICTS = ("out_of_scope", "missing_argument", "unscoped_tool", "conflict")

GROUP_BY_FIXED = ("subject", "api_key", "agent", "system")
GROUP_BY_SCOPE_PREFIX = "scope:"
REACH_SEVERITIES = ("low", "medium", "high", "critical")
REACH_MAX_WINDOW_HOURS = 720

_KEY = re.compile(r"^[a-z0-9_-]{1,64}$")
_PATH = re.compile(r"^[A-Za-z0-9_-]+(\[\])?(\.[A-Za-z0-9_-]+(\[\])?)*$")

# Rule names for calls that are not MCP tools (wire contract with the core,
# `services::data_scope::surface`). An MCP tool name cannot hold a ':', so a
# name with one must use a known prefix: `skills:report` would never match.
SURFACE_SKILL = "skill:"
SURFACE_A2A = "a2a:"
# A tool call a model asks for, which the agent may run itself.
SURFACE_MODEL = "model:"
SURFACES = (SURFACE_SKILL, SURFACE_A2A, SURFACE_MODEL)

# An MCP tool is named by its server and its name, `<server id>/<tool>`
# (`services::data_scope::mcp_name`, the target an `mcp_tool` grant names),
# so a rule on one server's tool never judges a tool of the same name on
# another. Each part is a name: no '/', no pattern ('*', '?'), no ':', no
# whitespace or control character; matched exactly (case-sensitive).
_NAME_PART = r"[^/*?:\s\x00-\x1f\x7f-\x9f]+"
_MCP_NAME = re.compile(rf"^{_NAME_PART}/{_NAME_PART}$")

#: Why a rule or unscoped entry on an MCP tool cannot be saved, word for word
#: the core's `data_scope::MCP_NAME_UNQUALIFIED`. Names no value.
MCP_NAME_UNQUALIFIED = (
    "a data-scope rule or unscoped tool on an MCP tool names its server: <server id>/<tool>, "
    "each part a name (no '/', '*', '?', ':' or space)"
)
_SURFACE_NAME = (
    "a name with ':' must be 'skill:<skill name>', 'a2a:<agent card name>' "
    "or 'model:<function name>'"
)

#: The verdicts of a call the core refuses because a name names no server
#: (`data_scope::RULE_UNREADABLE`, `data_scope::NAME_UNQUALIFIED`).
VERDICT_RULE_UNREADABLE = "rule_unreadable"
VERDICT_NAME_UNQUALIFIED = "name_unqualified"

#: The schema's check (`ck_data_scope_mcp_names`): every rule's tool and
#: every unscoped entry is a surface name or `<server id>/<tool>`.
_SQL_PART = "[^/*?:\\\\s[:cntrl:]]+"
_SQL_NAME = f'^(skill|a2a|model):.|^{_SQL_PART}/{_SQL_PART}$'
MCP_NAMES_CHECK = (
    f"NOT jsonb_path_exists(rules, '$[*].tool ? (!(@ like_regex \"{_SQL_NAME}\"))') "
    f"AND NOT jsonb_path_exists(unscoped_tools, '$[*] ? (!(@ like_regex \"{_SQL_NAME}\"))')"
)


def name_problem(name: Any) -> Optional[str]:
    """Why `name` cannot be what a rule or an unscoped entry governs, or None:
    a surface name (`skill:`, `a2a:`, `model:`, then a name) or an MCP
    tool's `<server id>/<tool>`. The sentence names no value."""
    if not isinstance(name, str):
        return MCP_NAME_UNQUALIFIED
    prefix = next((p for p in SURFACES if name.startswith(p)), None)
    if prefix is not None:
        return None if name[len(prefix):] else _SURFACE_NAME
    if _MCP_NAME.match(name):
        return None
    if ":" in name and "/" not in name:
        return _SURFACE_NAME
    return MCP_NAME_UNQUALIFIED


def _check_target(name: Any, where: str) -> None:
    problem = name_problem(name)
    if problem:
        raise ValueError(f"{where}: {problem}")


def _is_surface(name: str) -> bool:
    return any(name.startswith(p) for p in SURFACES)


def _call_parts(name: str) -> Optional[Tuple[str, str]]:
    server, sep, tool = (name or "").partition("/")
    return (server, tool) if sep and server and tool else None


def rule_covers(entry: str, call: str) -> bool:
    """Whether the rule (or unscoped entry) `entry` governs the call named
    `call`, as the core decides it (`data_scope::rule_covers`): a surface
    name as a whole; an MCP name on its server and its tool, each exactly. An
    entry that names no server covers nothing (see `unreadable_reading`)."""
    if _is_surface(entry) or _is_surface(call):
        return entry == call
    if name_problem(entry) is not None:
        return False
    parts = _call_parts(call)
    return parts is not None and tuple(entry.split("/", 1)) == parts


def unreadable_reading(entry: str) -> Optional[str]:
    """The pattern a stored entry that names no server is read as by the
    core (every part it does not state any, spaces and stray '/' dropped),
    or None for a readable entry: the core refuses every call it could
    cover, on every server."""
    if not isinstance(entry, str):
        return "*/*"
    if _is_surface(entry) or name_problem(entry) is None:
        return None

    def any_part(part: str) -> str:
        part = part.strip().strip("/").strip()
        return part or "*"

    server, sep, tool = entry.partition("/")
    if not sep:
        return f"*/{any_part(entry)}"
    return f"{any_part(server)}/{any_part(tool)}"


def unjudgeable(entries: List[Any], call: str) -> Optional[str]:
    """Why the core refuses the call named `call` whatever the mode
    (`data_scope::unjudgeable`): an MCP call naming no server, or a stored
    entry naming no server that could cover it. None when it can be judged."""
    from app.services.run_policy_grammar import glob_match

    if not _is_surface(call) and _call_parts(call) is None:
        return VERDICT_NAME_UNQUALIFIED
    if _is_surface(call):
        return None
    server, tool = _call_parts(call)
    for entry in entries:
        reading = unreadable_reading(entry)
        if reading is None:
            continue
        p_server, _, p_tool = reading.partition("/")
        if glob_match(p_server, server) and glob_match(p_tool, tool):
            return VERDICT_RULE_UNREADABLE
    return None


def stored_entries(rules: Any, unscoped: Any) -> List[Any]:
    """Every name a stored config governs: each rule's tool, then each
    unscoped entry."""
    out: List[Any] = []
    for r in rules or []:
        out.append(r.get("tool") if isinstance(r, dict) else r)
    out.extend(unscoped or [])
    return out


def unreadable_warnings(rules: Any, unscoped: Any) -> List[str]:
    """A sentence for each stored entry that names no server (none can be
    saved; the schema refuses one): what the core does with it. Positional;
    names no value."""
    out: List[str] = []
    for i, r in enumerate(rules or [], start=1):
        tool = r.get("tool") if isinstance(r, dict) else r
        if unreadable_reading(tool) is not None:
            out.append(
                f"Rule {i} names no MCP server: the gateway refuses every call of that tool, "
                "on every server, until the rule names its server."
            )
    for i, t in enumerate(unscoped or [], start=1):
        if unreadable_reading(t) is not None:
            out.append(
                f"Unscoped tool {i} names no MCP server: the gateway refuses every call of that "
                "tool, on every server, until it names its server."
            )
    return out


def mcp_servers_named(config: Dict[str, Any]) -> List[Tuple[str, str]]:
    """`(where, server id)` of every MCP name of a validated config."""
    out: List[Tuple[str, str]] = []
    for i, r in enumerate(config.get("rules") or [], start=1):
        if not _is_surface(r["tool"]):
            out.append((f"Rule {i}", r["tool"].split("/", 1)[0]))
    for i, t in enumerate(config.get("unscoped_tools") or [], start=1):
        if not _is_surface(t):
            out.append((f"Unscoped tool {i}", t.split("/", 1)[0]))
    return out


def validate_config(body: Dict[str, Any]) -> Tuple[Dict[str, Any], List[str]]:
    """Validate a data-scope config. Returns (normalised, warnings); raises
    ValueError with an operator-facing sentence on an error. A sentence
    names a field by its position, never by the value submitted (a 422
    repeats no value)."""
    mode = body.get("mode", MODE_AUDIT)
    if mode not in MODES:
        raise ValueError(f"mode must be one of {list(MODES)}")
    on_unbound = body.get("on_unbound", "deny")
    if on_unbound not in ON_UNBOUND:
        raise ValueError("on_unbound must be 'deny' or 'allow'")
    keys = body.get("keys") or []
    seen = {}
    for i, k in enumerate(keys, start=1):
        key = (k or {}).get("key", "")
        src = (k or {}).get("source", SOURCE_DECLARED)
        if not isinstance(key, str) or not _KEY.match(key):
            raise ValueError(f"key {i} must be lower-case letters, digits, '_' or '-'")
        if src not in SOURCES:
            raise ValueError(f"key {i}: source must be one of {list(SOURCES)}")
        if key in seen:
            raise ValueError(f"key {i} is declared twice")
        seen[key] = src
    if sum(1 for s in seen.values() if s == SOURCE_SUBJECT) > 1:
        raise ValueError("only one key can come from the subject")
    rules = body.get("rules") or []
    norm_rules = []
    for i, r in enumerate(rules, start=1):
        tool, arg, key = (r or {}).get("tool", ""), (r or {}).get("argument", ""), (r or {}).get("key", "")
        if not tool:
            raise ValueError(f"rule {i} needs a tool")
        _check_target(tool, f"rule {i}")
        if not isinstance(arg, str) or not _PATH.match(arg or ""):
            raise ValueError(f"rule {i}: the argument must be a dotted path, e.g. 'customer_id' or 'accounts[].owner'")
        if key not in seen:
            raise ValueError(f"rule {i}: its key is not one of the declared keys")
        norm_rules.append({"tool": tool, "argument": arg, "key": key})
    raw_unscoped = body.get("unscoped_tools") or []
    unscoped: List[str] = []
    for i, t in enumerate(raw_unscoped, start=1):
        if not isinstance(t, str) or not t:
            continue
        _check_target(t, f"unscoped tool {i}")
        unscoped.append(t)
    warnings: List[str] = []
    ruled = {r["tool"] for r in norm_rules}
    both = [i for i, t in enumerate(unscoped, start=1) if t in ruled]
    if both:
        raise ValueError(
            "unscoped tool " + ", ".join(str(i) for i in both) + " cannot both name a record and be unscoped"
        )
    if mode == MODE_ENFORCE and unscoped:
        warnings.append(
            "In enforce mode, a run that declared a scope cannot call "
            + ", ".join(unscoped)
            + ". If the agent needs a list or search tool inside such runs, split the tool or stay in audit."
        )
    if mode != MODE_OFF and not norm_rules and not unscoped:
        warnings.append("No rules: nothing will be checked.")
    if mode == MODE_ENFORCE and on_unbound == "deny":
        warnings.append(
            "Runs that declare no scope will be refused any call a rule covers. "
            "Make sure the agent sends X-Brutor-Run-Scope before switching this on."
        )
    return (
        {
            "mode": mode,
            "on_unbound": on_unbound,
            "keys": [{"key": k, "source": s} for k, s in seen.items()],
            "rules": norm_rules,
            "unscoped_tools": unscoped,
        },
        warnings,
    )


def validate_reach_rule(body: Dict[str, Any], scope_keys: List[str]) -> Dict[str, Any]:
    """Validate a reach rule against the system's declared keys."""
    scope_key = body.get("scope_key", "")
    if scope_key not in scope_keys:
        raise ValueError("scope_key is not a key of this system's data scope")
    group_by = body.get("group_by", "")
    if group_by not in GROUP_BY_FIXED:
        if not group_by.startswith(GROUP_BY_SCOPE_PREFIX) or not _KEY.match(
            group_by[len(GROUP_BY_SCOPE_PREFIX):]
        ):
            raise ValueError(
                "group_by must be subject, api_key, agent, system or scope:<key>"
            )
    window = body.get("window_hours", 24)
    if not isinstance(window, int) or not 1 <= window <= REACH_MAX_WINDOW_HOURS:
        raise ValueError(f"window_hours must be 1 to {REACH_MAX_WINDOW_HOURS}")
    limit = body.get("max_distinct")
    if not isinstance(limit, int) or limit < 1:
        raise ValueError("max_distinct must be a positive whole number")
    severity = body.get("severity", "high")
    if severity not in REACH_SEVERITIES:
        raise ValueError(f"severity must be one of {list(REACH_SEVERITIES)}")
    return {
        "scope_key": scope_key,
        "group_by": group_by,
        "window_hours": window,
        "max_distinct": limit,
        "severity": severity,
        "enabled": bool(body.get("enabled", True)),
    }


class AISystemDataScope(Base):
    __tablename__ = "ai_system_data_scopes"

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(255), nullable=False)
    ai_system_id = Column(String(255), nullable=False)
    mode = Column(String(8), nullable=False, default=MODE_AUDIT, server_default=MODE_AUDIT)
    on_unbound = Column(String(8), nullable=False, default="deny", server_default="deny")
    keys = Column(JSONB, nullable=False, default=list, server_default="[]")
    rules = Column(JSONB, nullable=False, default=list, server_default="[]")
    unscoped_tools = Column(JSONB, nullable=False, default=list, server_default="[]")
    version = Column(Integer, nullable=False, default=1, server_default="1")
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_by = Column(String(255), nullable=True)

    __table_args__ = (
        UniqueConstraint("tenant_id", "ai_system_id", name="uq_ai_system_data_scopes_system"),
        CheckConstraint("mode IN ('off','audit','enforce')", name="ck_data_scope_mode"),
        CheckConstraint("on_unbound IN ('deny','allow')", name="ck_data_scope_on_unbound"),
        CheckConstraint(MCP_NAMES_CHECK, name="ck_data_scope_mcp_names").ddl_if(dialect="postgresql"),
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ai_system_id": self.ai_system_id,
            "mode": self.mode,
            "on_unbound": self.on_unbound,
            "keys": self.keys or [],
            "rules": self.rules or [],
            "unscoped_tools": self.unscoped_tools or [],
            "version": self.version,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "updated_by": self.updated_by,
        }


class AISystemRunScope(Base):
    __tablename__ = "ai_system_run_scopes"

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(255), nullable=False)
    root_task_id = Column(String(255), nullable=False)
    scope_key = Column(String(64), nullable=False)
    scope_values = Column(JSONB, nullable=False)
    source = Column(String(16), nullable=False, default=SOURCE_DECLARED, server_default=SOURCE_DECLARED)
    declared_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        UniqueConstraint("tenant_id", "root_task_id", "scope_key", name="uq_ai_system_run_scopes_key"),
        Index("ix_ai_system_run_scopes_declared", "declared_at"),
    )


#: The record reference of an access (`data_scope.rs::record_ref`): the
#: reference under the version that was encrypting (`record_ref`), the
#: version it cites (`record_ref_kid`), and the reference under every version
#: that decrypted (`record_refs`, by key id, the cited one included). Set
#: together or not at all.
RECORD_ACCESS_REFS_CHECK = (
    "(record_ref IS NULL AND record_ref_kid IS NULL AND record_refs IS NULL) OR "
    "COALESCE(record_ref ~ '^[0-9a-f]{64}$' AND record_ref_kid ~ '^[a-z][a-z0-9-]{2,15}$' "
    "AND jsonb_typeof(record_refs) = 'object' "
    "AND record_refs ->> record_ref_kid = record_ref, false)"
)


def matching_record(rows) -> List[Any]:
    """The record each access of `rows` names, compared across a rotation:
    under the version most rows carry (the one the earliest row carries on a
    tie), or, for a row that lacks it, the version it cites. `None` for a
    row that names no record. The core's `data_scope.rs::MATCHING_KID_SQL`
    and `RECORD_SQL`, for rows with `accessed_at`, `record_ref`,
    `record_ref_kid` and `record_refs`."""
    seen: Dict[str, List[Any]] = {}
    for r in rows:
        for kid in (r.record_refs or {}):
            n, first = seen.get(kid, [0, r.accessed_at])
            seen[kid] = [n + 1, min(first, r.accessed_at)]
    kid = min(seen, key=lambda k: (-seen[k][0], seen[k][1], k)) if seen else None
    out: List[Any] = []
    for r in rows:
        refs = r.record_refs or {}
        if kid is not None and kid in refs:
            out.append(f"{kid}:{refs[kid]}")
        elif r.record_ref_kid is not None and r.record_ref is not None:
            out.append(f"{r.record_ref_kid}:{r.record_ref}")
        else:
            out.append(None)
    return out


def register_record_ref_citation() -> None:
    """An access row cites the `record-ref` version its reference was made
    under: the keyring refuses to retire that version while a row does."""
    from app.services.keyring.citations import Citation, register
    from app.services.keyring.purpose import Purpose

    register(Citation(
        name="ai_system_record_access",
        purpose=Purpose.RECORD_REF,
        count_sql="SELECT count(*) FROM ai_system_record_access WHERE record_ref_kid = :kid",
    ))


class AISystemRecordAccess(Base):
    __tablename__ = "ai_system_record_access"

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(255), nullable=False)
    ai_system_id = Column(String(255), nullable=False)
    root_task_id = Column(String(255), nullable=False)
    correlation_id = Column(String(255), nullable=True)
    tool = Column(String(255), nullable=False)
    scope_key = Column(String(64), nullable=False)
    record_ref = Column(String(64), nullable=True, comment="HMAC reference, never the value")
    record_ref_kid = Column(String(16), nullable=True, comment="The keyring version the reference cites")
    record_refs = Column(JSONB, nullable=True, comment="The reference under every version that decrypted, by key id")
    verdict = Column(String(20), nullable=False)
    mode = Column(String(8), nullable=False)
    subject_id = Column(String(255), nullable=True)
    api_key_id = Column(String(255), nullable=True)
    agent_id = Column(String(255), nullable=True)
    accessed_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())

    __table_args__ = (
        Index("ix_record_access_reach", "tenant_id", "ai_system_id", "scope_key", "accessed_at"),
        Index("ix_record_access_run", "tenant_id", "root_task_id"),
        Index("ix_record_access_accessed", "accessed_at"),
        Index("ix_record_access_subject", "tenant_id", "subject_id"),
        Index("ix_record_access_ref_kid", "record_ref_kid"),
        CheckConstraint(RECORD_ACCESS_REFS_CHECK, name="ck_record_access_refs").ddl_if(dialect="postgresql"),
    )


class AISystemReachRule(Base):
    __tablename__ = "ai_system_reach_rules"

    id = Column(String(64), primary_key=True)
    tenant_id = Column(String(255), nullable=False)
    ai_system_id = Column(String(255), nullable=False)
    scope_key = Column(String(64), nullable=False)
    group_by = Column(String(72), nullable=False)
    window_hours = Column(Integer, nullable=False, default=24, server_default="24")
    max_distinct = Column(Integer, nullable=False)
    severity = Column(String(8), nullable=False, default="high", server_default="high")
    enabled = Column(Boolean, nullable=False, default=True, server_default="true")
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    created_by = Column(String(255), nullable=True)

    __table_args__ = (
        Index("ix_ai_system_reach_rules_system", "tenant_id", "ai_system_id"),
        CheckConstraint("window_hours BETWEEN 1 AND 720", name="ck_reach_window"),
        CheckConstraint("max_distinct >= 1", name="ck_reach_max"),
        CheckConstraint("severity IN ('low','medium','high','critical')", name="ck_reach_severity"),
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "ai_system_id": self.ai_system_id,
            "scope_key": self.scope_key,
            "group_by": self.group_by,
            "window_hours": self.window_hours,
            "max_distinct": self.max_distinct,
            "severity": self.severity,
            "enabled": bool(self.enabled),
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "created_by": self.created_by,
        }


register_record_ref_citation()
