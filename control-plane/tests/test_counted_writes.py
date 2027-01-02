# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a tenant's counts rise by is written through the session, where an
extension that counts is asked (`app/services/tenant/counted_writes.py`).
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from app.composition import hooks
from app.database.models.idp_server import IdPServer
from app.database.models.resource_group import ResourceGroup
from app.services.tenant import counted_writes

ROOT = Path(__file__).resolve().parents[1]
#: What makes a group count, what holds it back, and what makes a provider count.
COUNTED = {"group_type", "is_active", "lifecycle_stage", "parent_group_id", "paused_by_plan", "plan_keep_order", "workload_kind"}
#: The writers that go round the session on purpose, with the reason.
ROUND_THE_SESSION = {
    "app/services/edition/reset.py": "takes a plan's marks away with the plan",
    "enterprise/brutor_enterprise/multi_tenant/ai_systems/pausing.py": "the one writer of the mark, under the lock of the count, and of the order, which counts nothing",
}


class _Session:
    def __init__(self, **rows):
        from contextlib import nullcontext

        self.new, self.dirty, self.deleted = rows.get("new", []), rows.get("dirty", []), rows.get("deleted", [])
        self.no_autoflush = nullcontext()


@pytest.mark.parametrize("where", ["new", "dirty", "deleted"])
def test_every_registered_hook_is_asked_for_a_group_or_a_provider_and_for_nothing_else(monkeypatch, where):
    asked = []
    registry = hooks.HookRegistry([
        hooks.HookSpec(name, hooks.TENANT_COUNTED_WRITES, lambda db, name=name: asked.append((name, db))) for name in ("a", "b")])
    monkeypatch.setattr(counted_writes, "HOOKS", registry)
    for row in (ResourceGroup(), IdPServer()):
        asked.clear()
        session = _Session(**{where: [object(), row]})
        counted_writes.ask(session)
        assert asked == [("a", session), ("b", session)]
    asked.clear()
    counted_writes.ask(_Session(new=[object()]))
    assert asked == []


def _names(call: ast.Call) -> set:
    """The columns an `.update(...)` or `.values(...)` names."""
    found = {k.arg for k in call.keywords if k.arg}
    for argument in call.args:
        if isinstance(argument, ast.Dict):
            for key in argument.keys:
                if isinstance(key, ast.Constant):
                    found.add(key.value)
                elif isinstance(key, ast.Attribute):
                    found.add(key.attr)
    return found


def _round_the_session(source: str) -> bool:
    """Whether a file updates a counted column of groups or providers with a
    statement: SQL text, or `update()` of the model or its table."""
    if "UPDATE resource_groups" in source or "UPDATE idp_servers" in source:
        return True
    for node in ast.walk(ast.parse(source)):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("update", "values")
                and _names(node) & COUNTED):
            text = ast.unparse(node.func.value)
            if any(word in text for word in ("ResourceGroup", "IdPServer", "groups", "ours")):
                return True
    return False


def test_no_code_writes_a_counted_column_round_the_session():
    assert _round_the_session("db.query(ResourceGroup).filter(x).update({'is_active': True})")
    assert _round_the_session("db.query(ResourceGroup).filter(x).update({ResourceGroup.lifecycle_stage: 'active'})")
    assert _round_the_session("db.execute(update(ResourceGroup).values(is_active=True))")
    assert _round_the_session("db.execute(text('UPDATE resource_groups SET x = 1'))")
    assert not _round_the_session("db.query(LLModel).update({'is_active': True})")
    found = {
        str(path.relative_to(ROOT)) for folder in ("app", "enterprise/brutor_enterprise") if (ROOT / folder).exists()
        for path in (ROOT / folder).rglob("*.py") if _round_the_session(path.read_text(encoding="utf-8"))
    }
    assert found == {name for name in ROUND_THE_SESSION if (ROOT / name).exists()}
