# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The data scope of an AI System: which tool argument names which kind of
record, and whether a call outside the run's declared scope is recorded
(`audit`) or refused (`enforce`).

The write of `PUT /v1/admin/ai-systems/{id}/data-scope` and of configuration
as code (the `AISystem` kind's `dataScope`): one path. The core reads a
change within 30 seconds (it polls; nothing is published). The caller owns
the transaction.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated, Any, Dict, List, Literal, Optional, Tuple

from fastapi import HTTPException
from pydantic import AfterValidator, ConfigDict, Field, WithJsonSchema
from app.core.model_base import BrutorModel
from sqlalchemy.orm import Session
from ulid import ULID

from app.database.models import ai_system_data_scope as scope_model
from app.database.models.ai_system_data_scope import (
    MODE_AUDIT,
    MODES,
    ON_UNBOUND,
    SOURCE_DECLARED,
    SOURCES,
    AISystemDataScope,
    AISystemReachRule,
    mcp_servers_named,
    validate_config,
)
from app.services import admin_audit, mcp_targets


#: A scope key's name; a rule's argument (a dotted path, `[]` for each
#: item of a list); a tool a rule or the unscoped list names (an MCP tool,
#: or `skill:`, `a2a:` or `model:` and a name). The schema's patterns are
#: the model's own (`app/database/models/ai_system_data_scope.py`), and so
#: is each refusal's sentence.
KEY_PATTERN = scope_model._KEY.pattern
ARGUMENT_PATTERN = scope_model._PATH.pattern
#: A surface name (`skill:`, `a2a:`, `model:` and a name) or an MCP tool's
#: `<server id>/<tool>`, each part a name (`scope_model.name_problem`).
TOOL_PATTERN = r"^((skill|a2a|model):.+|[^/*?:\s]+/[^/*?:\s]+)$"


def _key(value: str) -> str:
    if not scope_model._KEY.match(value):
        raise ValueError(f"key {value!r} must be lower-case letters, digits, '_' or '-'")
    return value


def _argument(value: str) -> str:
    if not scope_model._PATH.match(value):
        raise ValueError(f"argument {value!r} must be a dotted path, e.g. 'customer_id' or 'accounts[].owner'")
    return value


def _tool(value: str) -> str:
    if not value:
        raise ValueError("a tool is named")
    problem = scope_model.name_problem(value)
    if problem:
        raise ValueError(problem)
    return value


Key = Annotated[str, AfterValidator(_key), WithJsonSchema({"type": "string", "pattern": KEY_PATTERN})]
Argument = Annotated[str, AfterValidator(_argument), WithJsonSchema({"type": "string", "pattern": ARGUMENT_PATTERN})]
Tool = Annotated[str, AfterValidator(_tool), WithJsonSchema({"type": "string", "minLength": 1, "pattern": TOOL_PATTERN})]


class DataScopeKey(BrutorModel):
    """A kind of record the scope names: `customer`, `account`."""

    model_config = ConfigDict(extra="forbid")
    key: Key = Field(..., description="The key: lower-case letters, digits, '_' or '-'")
    source: Literal[SOURCES] = Field(  # type: ignore[valid-type]
        SOURCE_DECLARED, description="declared: the run declares its values; subject: the caller's own (one key at most)")


class DataScopeRule(BrutorModel):
    """Which argument of a tool names a record of a key."""

    model_config = ConfigDict(extra="forbid")
    tool: Tool = Field(..., description="The tool: an MCP tool as <server id>/<tool>, or skill:<name>, a2a:<card> or model:<function>")
    argument: Argument = Field(..., description="The argument, a dotted path ('customer_id', 'accounts[].owner')")
    key: Key = Field(..., description="The declared key it names")


class DataScopeBody(BrutorModel):
    """A data scope, as the admin API takes it (every field has its default);
    closed, as configuration as code's `dataScope` is."""

    model_config = ConfigDict(extra="forbid")
    mode: Literal[MODES] = MODE_AUDIT  # type: ignore[valid-type]
    on_unbound: Literal[ON_UNBOUND] = "deny"  # type: ignore[valid-type]
    keys: List[DataScopeKey] = Field(default_factory=list)
    rules: List[DataScopeRule] = Field(default_factory=list)
    unscoped_tools: List[Tool] = Field(default_factory=list)


def _admin_name(admin: Any) -> Optional[str]:
    return getattr(admin, "username", None) or getattr(admin, "id", None)


def scope_row(db: Session, tenant_id: str, ai_system_id: str) -> Optional[AISystemDataScope]:
    """The AI System's stored data scope, or None when it has none."""
    return (
        db.query(AISystemDataScope)
        .filter(
            AISystemDataScope.tenant_id == tenant_id,
            AISystemDataScope.ai_system_id == ai_system_id,
        )
        .first()
    )


def check_data_scope(body: Any) -> Tuple[Dict[str, Any], List[str]]:
    """The data scope as it is stored (`mode`, `on_unbound`, `keys`, `rules`,
    `unscoped_tools`) and its warnings; 422 when it is not valid. `body` is
    a `DataScopeBody` or its dict (snake_case)."""
    if not isinstance(body, DataScopeBody):
        try:
            body = DataScopeBody.model_validate(body or {})
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    try:
        return validate_config(body.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


def put_data_scope(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str, system_id: str,
                   body: Any, logger: Any) -> Tuple[AISystemDataScope, List[str]]:
    """Set the AI System's data scope (full replace; its version moves),
    audited. Answers the row and the warnings (a reach rule over a key the
    scope no longer has among them). The caller commits."""

    config, warnings = check_data_scope(body)
    row = scope_row(db, tenant_id, system_id)
    before = admin_audit.snapshot(row)
    if row is None:
        row = AISystemDataScope(id=f"dsc-{ULID()}", tenant_id=tenant_id, ai_system_id=system_id, version=0)
        db.add(row)
    row.mode = config["mode"]
    row.on_unbound = config["on_unbound"]
    row.keys = config["keys"]
    row.rules = config["rules"]
    row.unscoped_tools = config["unscoped_tools"]
    row.version = (row.version or 0) + 1
    row.updated_at = datetime.now(timezone.utc)
    row.updated_by = _admin_name(admin)
    admin_audit.record(request, db, admin, admin_type, action="ai_system_data_scope_update",
                       resource_type="ai_system_data_scope", before=before, after=row)
    # A reach rule over a key that no longer exists would count nothing.
    orphaned = (
        db.query(AISystemReachRule)
        .filter(
            AISystemReachRule.tenant_id == tenant_id,
            AISystemReachRule.ai_system_id == system_id,
            AISystemReachRule.scope_key.notin_([k["key"] for k in config["keys"]] or [""]),
        )
        .count()
    )
    if orphaned:
        warnings.append(f"{orphaned} reach rule(s) count a key this config no longer has.")
    known = {s["server_id"] for s in mcp_targets.tool_servers(db, tenant_id)}
    for where, server_id in mcp_servers_named(config):
        if server_id not in known:
            warnings.append(f"{where} names an MCP server this tenant does not have: it judges nothing "
                            "until a server with that id exists.")
    logger.info(f"data scope set on {system_id}: mode={row.mode} rules={len(row.rules)} v{row.version}")
    return row, warnings


__all__ = ["DataScopeBody", "check_data_scope", "put_data_scope", "scope_row"]
