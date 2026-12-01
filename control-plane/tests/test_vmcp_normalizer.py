# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Virtual MCP capabilities normalizer

`normalize_capabilities()` turns the operator's intent (which upstream tools,
resources and prompts a virtual server exposes, with optional exposed names,
description overrides and a name prefix) into the JSON the core reads on every
list and every call.

Tools, resources and prompts get one treatment:
  - an exposed name: the explicit `exposed_name`, else `name_prefix` + the
    upstream name (tools and prompts; a resource's name is its URI, which a
    prefix would make no URI at all), else the upstream name;
  - a resource's exposed name is an absolute URI;
  - `description_override` kept when given, absent otherwise;
  - the upstream definition snapshotted (`tool_def` for a tool, `def` for a
    resource or a prompt);
  - one map per kind, `mappings.<kind>`, exposed name ->
    `{server_id, capability_name}`: what a call of that exposed name is routed
    to and renamed back to;
  - two entries of one kind with one exposed name are refused, naming both
    (one kind's names never collide with another's: a tool and a prompt are
    called by different methods);
  - an upstream of another tenant, or none, is refused;
  - the result normalizes to itself.
"""

from __future__ import annotations

import logging

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.database.models.mcp_server import MCPServer
from app.database.models.mcp_server_tool_fact_trust import MCPServerToolFactTrust
from app.database.models.tenant import Tenant
from app.services.mcp.server.vmcp_normalizer import (
    KINDS,
    VMCPNormalizationError,
    normalize_capabilities,
)


@pytest.fixture
def db():
    engine = create_engine("sqlite://", future=True)
    Base.metadata.create_all(engine, tables=[Tenant.__table__, MCPServer.__table__, MCPServerToolFactTrust.__table__])
    session = sessionmaker(bind=engine, future=True)()
    for tid in ("t1", "t2"):
        session.add(Tenant(id=tid, name=tid, display_name=tid, primary_contact_email=f"{tid}@example.invalid"))
    session.flush()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _upstream(db, server_id, *, tenant="t1", tools=(), resources=(), prompts=()):
    db.add(MCPServer(
        id=server_id, tenant_id=tenant, name=server_id, base_url=f"https://{server_id}.example.invalid",
        capabilities={"tools": list(tools), "resources": list(resources), "prompts": list(prompts)},
    ))
    db.flush()


def _norm(db, **caps):
    return normalize_capabilities(db=db, tenant_id="t1", capabilities_input=caps)


# What each kind looks like upstream: (kind, upstream key, name field, name, snapshot key)
KIND_CASES = [
    ("tools", "name", "search", "tool_def"),
    ("resources", "uri", "file:///docs/readme.md", "def"),
    ("prompts", "name", "summarise", "def"),
]


def _item(name_field, name, **extra):
    return {name_field: name, "description": f"upstream {name}", **extra}


@pytest.fixture
def two_servers(db):
    for sid in ("srv-a", "srv-b"):
        _upstream(
            db, sid,
            tools=[_item("name", "search", inputSchema={"type": "object"})],
            resources=[_item("uri", "file:///docs/readme.md", mimeType="text/markdown")],
            prompts=[_item("name", "summarise", arguments=[{"name": "text"}])],
        )
    return db


def test_the_kinds_are_tools_resources_and_prompts():
    assert KINDS == ("tools", "resources", "prompts")


def test_empty_input_has_every_kind_and_every_map(db):
    out = _norm(db)
    assert out == {
        "tools": [], "resources": [], "prompts": [],
        "mappings": {"tools": {}, "resources": {}, "prompts": {}},
    }


@pytest.mark.parametrize("kind,field,name,snap", KIND_CASES)
class TestEveryKind:
    def test_a_plain_ref_is_exposed_under_its_upstream_name(self, two_servers, kind, field, name, snap):
        out = _norm(two_servers, **{kind: [{"server_id": "srv-a", "capability_name": name}]})
        entry = out[kind][0]
        assert entry["exposed_name"] == name
        assert entry[snap][field] == name
        assert "description_override" not in entry
        assert out["mappings"][kind] == {name: {"server_id": "srv-a", "capability_name": name}}

    def test_an_explicit_exposed_name_is_the_key_of_the_map(self, two_servers, kind, field, name, snap):
        exposed = "file:///vmcp/a/readme.md" if kind == "resources" else "renamed"
        out = _norm(two_servers, **{kind: [{"server_id": "srv-a", "capability_name": name, "exposed_name": exposed}]})
        assert out[kind][0]["exposed_name"] == exposed
        assert out["mappings"][kind] == {exposed: {"server_id": "srv-a", "capability_name": name}}

    def test_a_description_override_is_kept(self, two_servers, kind, field, name, snap):
        out = _norm(two_servers, **{kind: [{"server_id": "srv-a", "capability_name": name,
                                            "description_override": "  For the support team.  "}]})
        assert out[kind][0]["description_override"] == "For the support team."
        # The snapshot stays the upstream's: the override is applied when served.
        assert out[kind][0][snap]["description"] == f"upstream {name}"

    def test_one_exposed_name_twice_is_refused_naming_both_servers(self, two_servers, kind, field, name, snap):
        with pytest.raises(VMCPNormalizationError) as e:
            _norm(two_servers, **{kind: [
                {"server_id": "srv-a", "capability_name": name},
                {"server_id": "srv-b", "capability_name": name},
            ]})
        assert "srv-a" in str(e.value) and "srv-b" in str(e.value) and name in str(e.value)

    def test_a_rename_resolves_the_collision(self, two_servers, kind, field, name, snap):
        other = "file:///vmcp/b/readme.md" if kind == "resources" else f"b_{name}"
        out = _norm(two_servers, **{kind: [
            {"server_id": "srv-a", "capability_name": name},
            {"server_id": "srv-b", "capability_name": name, "exposed_name": other},
        ]})
        assert out["mappings"][kind][other] == {"server_id": "srv-b", "capability_name": name}
        assert out["mappings"][kind][name] == {"server_id": "srv-a", "capability_name": name}

    def test_an_unknown_upstream_is_refused(self, two_servers, kind, field, name, snap):
        with pytest.raises(VMCPNormalizationError, match="srv-gone"):
            _norm(two_servers, **{kind: [{"server_id": "srv-gone", "capability_name": name}]})

    def test_another_tenants_upstream_is_refused(self, two_servers, kind, field, name, snap):
        _upstream(two_servers, "srv-t2", tenant="t2")
        with pytest.raises(VMCPNormalizationError, match="srv-t2"):
            _norm(two_servers, **{kind: [{"server_id": "srv-t2", "capability_name": name}]})

    def test_an_entry_without_server_or_name_is_refused(self, two_servers, kind, field, name, snap):
        for bad in ({"capability_name": name}, {"server_id": "srv-a"}, "not-an-object"):
            with pytest.raises(VMCPNormalizationError):
                _norm(two_servers, **{kind: [bad]})

    def test_an_item_missing_upstream_is_kept_and_logged(self, two_servers, kind, field, name, snap, caplog):
        caplog.set_level(logging.WARNING, logger="brutor-vmcp-normalizer")
        missing = "file:///nope" if kind == "resources" else "nope"
        out = _norm(two_servers, **{kind: [{"server_id": "srv-a", "capability_name": missing}]})
        assert snap not in out[kind][0]
        assert any("not in the upstream's capability snapshot" in r.message for r in caplog.records)

    def test_the_result_normalizes_to_itself(self, two_servers, kind, field, name, snap):
        exposed = "file:///vmcp/x" if kind == "resources" else "x"
        first = _norm(two_servers, name_prefix="acme_", **{kind: [
            {"server_id": "srv-a", "capability_name": name, "exposed_name": exposed, "description_override": "d"},
            {"server_id": "srv-b", "capability_name": name},
        ]})
        second = normalize_capabilities(db=two_servers, tenant_id="t1", capabilities_input=first)
        assert second == first


class TestPrefix:
    def test_the_prefix_names_tools_and_prompts_not_resources(self, two_servers):
        out = _norm(
            two_servers, name_prefix="acme_",
            tools=[{"server_id": "srv-a", "capability_name": "search"}],
            prompts=[{"server_id": "srv-a", "capability_name": "summarise"}],
            resources=[{"server_id": "srv-a", "capability_name": "file:///docs/readme.md"}],
        )
        assert set(out["mappings"]["tools"]) == {"acme_search"}
        assert set(out["mappings"]["prompts"]) == {"acme_summarise"}
        assert set(out["mappings"]["resources"]) == {"file:///docs/readme.md"}
        assert out["name_prefix"] == "acme_"

    def test_an_explicit_name_wins_over_the_prefix(self, two_servers):
        out = _norm(two_servers, name_prefix="acme_",
                    prompts=[{"server_id": "srv-a", "capability_name": "summarise", "exposed_name": "digest"}])
        assert set(out["mappings"]["prompts"]) == {"digest"}

    def test_the_prefix_resolves_nothing_it_makes_collide(self, two_servers):
        with pytest.raises(VMCPNormalizationError, match="acme_summarise"):
            _norm(two_servers, name_prefix="acme_", prompts=[
                {"server_id": "srv-a", "capability_name": "summarise"},
                {"server_id": "srv-b", "capability_name": "x", "exposed_name": "acme_summarise"},
            ])


class TestResources:
    @pytest.mark.parametrize("bad", ["readme", "/docs/readme.md", "://x", "1http://x"])
    def test_an_exposed_resource_name_must_be_an_absolute_uri(self, two_servers, bad):
        with pytest.raises(VMCPNormalizationError, match="absolute URI"):
            _norm(two_servers, resources=[
                {"server_id": "srv-a", "capability_name": "file:///docs/readme.md", "exposed_name": bad}])

    def test_the_resource_snapshot_is_found_by_uri(self, two_servers):
        out = _norm(two_servers, resources=[{"server_id": "srv-a", "capability_name": "file:///docs/readme.md"}])
        assert out["resources"][0]["def"]["mimeType"] == "text/markdown"


class TestKindsAreSeparate:
    def test_a_tool_and_a_prompt_may_share_a_name(self, db):
        _upstream(db, "srv-a", tools=[_item("name", "same")], prompts=[_item("name", "same")])
        out = _norm(db, tools=[{"server_id": "srv-a", "capability_name": "same"}],
                    prompts=[{"server_id": "srv-a", "capability_name": "same"}])
        assert out["mappings"]["tools"]["same"]["server_id"] == "srv-a"
        assert out["mappings"]["prompts"]["same"]["server_id"] == "srv-a"

    def test_no_flat_tool_maps_remain(self, two_servers):
        out = _norm(two_servers, tools=[{"server_id": "srv-a", "capability_name": "search"}])
        assert "source_mapping" not in out and "reverse_name_mapping" not in out and "tool_name_prefix" not in out

    def test_a_retired_input_key_is_refused(self, two_servers):
        with pytest.raises(VMCPNormalizationError, match="tool_name_prefix"):
            _norm(two_servers, tool_name_prefix="acme_")
