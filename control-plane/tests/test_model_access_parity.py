# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Admin Console's "accessible models" of a user are the models the gateway
lets that user reach.

Models are denied by default: a group reaches only the models bound to it or
to an ancestor along the inheritance chain, which climbs from a group while
the CURRENT group inherits (`inherit_from_parent`) and stops at the first
that does not. The gateway reads that chain with one statement
(`GROUP_CHAIN_CTE` and `reachable_models` in `services/usage.rs`, read here
from the core's committed HEAD, `tests/core_repo.py`) over a person's active
memberships, direct and through an end-user group. The Control Plane's
reading (`LLMAccessService.get_accessible_models`, `ResourceGroup.
get_effective_llm_models`) took every ancestor whenever the starting group
inherited, and counted inactive groups.

Each case runs the gateway's own statement against the database the Control
Plane reads, and compares.
"""

from __future__ import annotations

import os
import re

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.services.llm.model.llm_access_service import LLMAccessService
from tests.admin_endpoint_harness import throwaway_installed_pg_database
from tests.core_repo import core_source

pytestmark = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 and BRUTOR_PG_TEST_URL",
)

T = "t-model-parity"

# group: (parent, inherits, active, models bound)
GROUPS = {
    "rg-p": (None, False, True, ["m-p"]),
    "rg-c": ("rg-p", True, True, []),          # inherits m-p
    "rg-g": ("rg-c", True, True, []),          # grandchild: inherits through rg-c
    "rg-x": ("rg-p", False, True, ["m-x"]),    # opts out: m-x only
    "rg-y": ("rg-x", True, True, []),          # climbs to rg-x, stops there: m-x only
    "rg-e": (None, False, True, []),           # holds nothing
    "rg-off": (None, False, False, ["m-off"]),  # inactive: grants nothing
}
MODELS = ["m-p", "m-x", "m-off"]
USERS = {
    9101: ["rg-g"],
    9102: ["rg-y"],
    9103: ["rg-e"],
    9104: ["rg-off"],
    9105: ["rg-g", "rg-y"],
    9106: ["rg-c", "rg-e"],
}


def _rust_string(body: str) -> str:
    """The text of a Rust string literal written with `\\`-newline
    continuations (which drop the newline and the next line's indentation)."""
    return re.sub(r"\\\n\s*", "", body)


def gateway_statement() -> str:
    source = core_source("services", "usage.rs").read_text()
    cte = re.search(r'const GROUP_CHAIN_CTE: &str = r#"(.*?)"#;', source, re.S)
    assert cte, "GROUP_CHAIN_CTE is not in usage.rs"
    fn = re.search(r"pub async fn reachable_models\(.*?\n}\n", source, re.S)
    assert fn, "reachable_models is not in usage.rs"
    literal = re.search(r'format!\(\s*"\{GROUP_CHAIN_CTE\}(.*?)"\s*\)', fn.group(0), re.S)
    assert literal, "reachable_models no longer reads the chain statement"
    sql = cte.group(1) + " " + _rust_string(literal.group(1))
    for n, name in ((1, "ids"), (2, "parents"), (3, "climbs")):
        sql = re.sub(rf"\${n}::(\w+)\[\]", rf"CAST(:{name} AS \1[])", sql)
    assert "$" not in sql, sql
    return sql


@pytest.fixture(scope="module")
def db():
    for url in throwaway_installed_pg_database("model_access_parity"):
        engine = create_engine(url)
        s = sessionmaker(bind=engine)()
        s.execute(text(
            "INSERT INTO tenants (id, name, display_name, primary_contact_email, is_active, is_default, "
            "is_trial, suspended, features, settings) VALUES (:t, :t, :t, 'p@test.invalid', true, false, "
            "false, false, '{}'::json, '{}'::json)"), {"t": T})
        s.execute(text(
            "INSERT INTO llm_providers (id, tenant_id, key, display_name, enabled, is_system) "
            "VALUES ('prov-parity', :t, 'openai', 'openai', true, false)"), {"t": T})
        for m in MODELS:
            s.execute(text(
                "INSERT INTO llm_model (id, tenant_id, name, provider_id, model_name, mode, "
                "api_url_auto_discovered, thinking_enabled, enabled, health_status) "
                "VALUES (:m, :t, :m, 'prov-parity', :m, 'chat', false, false, true, 'healthy')"),
                {"m": m, "t": T})
        for gid, (parent, inherits, active, _models) in GROUPS.items():
            s.execute(text(
                "INSERT INTO resource_groups (id, tenant_id, hierarchy_level, inherit_from_parent, "
                "name, is_active, is_system) VALUES (:id, :t, 0, :inh, :id, :act, false)"),
                {"id": gid, "t": T, "inh": inherits, "act": active})
        for gid, (parent, *_rest) in GROUPS.items():
            if parent:
                s.execute(text("UPDATE resource_groups SET parent_group_id = :p WHERE id = :id"),
                          {"p": parent, "id": gid})
        for gid, (*_rest, models) in GROUPS.items():
            for m in models:
                s.execute(text(
                    "INSERT INTO resource_group_llm_models (id, resource_group_id, llm_model_id, created_at) "
                    "VALUES (:id, :g, :m, now())"), {"id": f"rglm-{gid}-{m}", "g": gid, "m": m})
        for uid, groups in USERS.items():
            s.execute(text(
                "INSERT INTO end_users (id, tenant_id, username, password_hash, is_verified, is_active, "
                "totp_enabled) VALUES (:id, :t, :u, 'x', true, true, false)"),
                {"id": uid, "t": T, "u": f"user-{uid}"})
            for g in groups:
                s.execute(text(
                    "INSERT INTO resource_group_memberships (tenant_id, user_id, group_id) "
                    "VALUES (:t, :u, :g)"), {"t": T, "u": uid, "g": g})
        s.commit()
        yield s
        s.close()
        engine.dispose()


def gateway_models(db, user_id: int) -> set:
    """The gateway's reading for a person weighed across every membership
    (no preferred group): its active memberships, each a chain start."""
    rows = db.execute(text(
        "SELECT rg.id, rg.parent_group_id, rg.inherit_from_parent FROM resource_groups rg "
        "WHERE rg.tenant_id = :t AND rg.is_active = true AND rg.id IN "
        "(SELECT group_id FROM resource_group_memberships WHERE user_id = :u AND tenant_id = :t)"),
        {"t": T, "u": user_id}).all()
    if not rows:
        return set()
    held = db.execute(text(gateway_statement()), {
        "ids": [r[0] for r in rows], "parents": [r[1] for r in rows], "climbs": [bool(r[2]) for r in rows],
    }).scalars().all()
    return set(held)


EXPECTED = {9101: {"m-p"}, 9102: {"m-x"}, 9103: set(), 9104: set(), 9105: {"m-p", "m-x"}, 9106: {"m-p"}}


@pytest.mark.parametrize("user_id", sorted(USERS))
def test_the_control_plane_names_what_the_gateway_reaches(db, user_id):
    gateway = gateway_models(db, user_id)
    assert gateway == EXPECTED[user_id], "the gateway's chain reads otherwise than this test expects"
    control = {m.id for m in LLMAccessService.get_accessible_models(
        db, T, user_id=str(user_id), enabled_only=False, healthy_only=False)}
    assert control == gateway, f"user {user_id}: control plane {sorted(control)}, gateway {sorted(gateway)}"
