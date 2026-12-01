# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A data-scope rule and an unscoped entry on an MCP tool name the server.

A rule keyed by the tool's name alone judged every server's tool of that
name: a rule written for server A's `get_customer` recorded and refused
server B's. A rule now names `<server id>/<tool>` (each part a name, matched
exactly), every write that does not is refused with a 422 that repeats no
value, the schema refuses one besides (`ck_data_scope_mcp_names`), and a
stored one that names no server is read the way the gateway reads it: every
call of the tool, on every server, refused (fail closed). The gateway side is
`gateway-core` `tests/integration/data_scope_server_scope.rs` and the unit
tests of `services/data_scope.rs`.
"""

import os

import pytest

from tests.test_ai_system_response_endpoints import (  # noqa: F401 — fixtures
    add_system,
    harness,
    seed,
)

from app.database.models import ai_system_data_scope as ds
from app.services import run_continuity as rc

A = "mcp-01JDXSERVERA0000000000000"
B = "mcp-01JDXSERVERB0000000000000"
SECRETISH = "get_customer_TOPSECRET42"

KEYS = [{"key": "customer"}, {"key": "account"}]


def _config(rules=(), unscoped=(), mode="enforce"):
    return {
        "mode": mode,
        "keys": KEYS,
        "rules": [{"tool": t, "argument": "customer_id", "key": "customer"} for t in rules],
        "unscoped_tools": list(unscoped),
    }


def _put(h, sid, body, tenant="t1"):
    return h.client.put(f"/v1/admin/ai-systems/{sid}/data-scope", headers=h.login(tenant), json=body)


def _get(h, sid, tenant="t1"):
    return h.client.get(f"/v1/admin/ai-systems/{sid}/data-scope", headers=h.login(tenant))


def _add_server(session, server_id, name, tools, tenant="t1"):
    from app.database.models.mcp_server import MCPServer

    session.add(MCPServer(
        id=server_id, tenant_id=tenant, name=name, base_url=f"http://{name}.invalid",
        capabilities={"tools": [{"name": t, "description": t} for t in tools]},
    ))


# ── What a name may be ────────────────────────────────────────────────────

GOOD = [
    f"{A}/get_customer",
    "skills-default/skills__load",
    "mcp-1/get.customer_v2",
    "MCP-1/Get_Customer",
    "skill:report-builder",
    "a2a:billing agent",
    "model:write_file",
]

BAD_MCP = [
    "get_customer",       # no server: the flaw
    "/get_customer",      # empty server
    f"{A}/",              # empty tool
    "/",
    "//",
    "",
    f"{A}//get_customer",  # extra slash
    f"{A}/get/customer",
    f" {A}/get_customer",  # whitespace
    f"{A}/get_customer ",
    f"{A}/get customer",
    f"{A}/\tget_customer",
    f"{A}/get_\x00customer",  # control character
    "*/get_customer",     # a pattern: a rule names one server's tool
    f"{A}/*",
    f"{A}/get_*",
    "mcp-?/get_customer",
    f"{A}/get:customer",
    "ms:a/get_customer",
]


@pytest.mark.parametrize("name", GOOD)
def test_a_server_qualified_or_surface_name_is_accepted(name):
    assert ds.name_problem(name) is None
    config, _ = ds.validate_config(_config(rules=[name]))
    assert config["rules"][0]["tool"] == name, "saved as given, case kept"


@pytest.mark.parametrize("name", BAD_MCP)
def test_an_mcp_name_without_its_server_or_malformed_is_refused(name):
    assert ds.name_problem(name) is not None
    with pytest.raises(ValueError):
        ds.validate_config(_config(rules=[name]))
    if name:  # an empty unscoped entry is dropped, as before
        with pytest.raises(ValueError):
            ds.validate_config(_config(unscoped=[name]))


def test_the_refusal_names_the_position_never_the_value():
    with pytest.raises(ValueError) as e:
        ds.validate_config(_config(rules=[f"{A}/ok", SECRETISH]))
    assert str(e.value).startswith("rule 2: ")
    assert ds.MCP_NAME_UNQUALIFIED in str(e.value)
    assert SECRETISH not in str(e.value)
    with pytest.raises(ValueError) as e:
        ds.validate_config(_config(unscoped=[f"{A}/ok", SECRETISH]))
    assert str(e.value).startswith("unscoped tool 2: ") and SECRETISH not in str(e.value)
    # The other refusals of a config repeat no value either.
    for body in (
        {**_config(), "keys": [{"key": "Bad_" + SECRETISH}]},
        {**_config(), "rules": [{"tool": f"{A}/x", "argument": SECRETISH + "..", "key": "customer"}]},
        {**_config(), "rules": [{"tool": f"{A}/x", "argument": "a", "key": SECRETISH}]},
        {**_config(rules=[f"{A}/{SECRETISH}"], unscoped=[f"{A}/{SECRETISH}"])},
        {**_config(), "rules": [{"tool": "skills:" + SECRETISH, "argument": "a", "key": "customer"}]},
    ):
        with pytest.raises(ValueError) as e:
            ds.validate_config(body)
        assert SECRETISH not in str(e.value), body


def test_the_sentence_is_the_gateways_word_for_word():
    from pathlib import Path

    core = Path(__file__).resolve().parents[2] / "core-gateway" / "src" / "services" / "data_scope.rs"
    if not core.exists():
        pytest.skip("the core is not beside this checkout")
    src = core.read_text()
    start = src.index("pub const MCP_NAME_UNQUALIFIED: &str = ")
    literal = src[start:src.index(";", start)]
    joined = "".join(
        part.strip().lstrip('"').rstrip('"').rstrip("\\")
        for part in literal.split("= ", 1)[1].splitlines()
    )
    assert " ".join(joined.split()) == ds.MCP_NAME_UNQUALIFIED
    assert f'"{ds.VERDICT_RULE_UNREADABLE}"' in src and f'"{ds.VERDICT_NAME_UNQUALIFIED}"' in src


# ── The admin API ─────────────────────────────────────────────────────────


class TestAdminApi:
    def test_an_unqualified_rule_is_a_422_that_repeats_nothing(self, harness):
        seed(harness, lambda s: add_system(s, "sys"))
        r = _put(harness, "sys", _config(rules=[SECRETISH]))
        assert r.status_code == 422, r.text
        assert "names its server" in r.text
        assert SECRETISH not in r.text
        r = _put(harness, "sys", _config(unscoped=[SECRETISH]))
        assert r.status_code == 422 and SECRETISH not in r.text
        assert _get(harness, "sys").json()["configured"] is False, "nothing was saved"

    def test_the_picker_lists_each_server_with_its_tools(self, harness):
        def world(s):
            add_system(s, "sys")
            _add_server(s, A, "crm", ["get_customer", "list_customers"])
            _add_server(s, B, "billing", ["get_customer"])
            _add_server(s, "mcp-other-tenant", "elsewhere", ["x"], tenant="t2")

        seed(harness, world)
        servers = _get(harness, "sys").json()["mcp_tool_servers"]
        assert [(s["server_id"], [t["name"] for t in s["tools"]]) for s in servers] == [
            (B, ["get_customer"]),
            (A, ["get_customer", "list_customers"]),
        ]
        body = _put(harness, "sys", _config(rules=[f"{A}/get_customer"])).json()
        assert [s["server_id"] for s in body["mcp_tool_servers"]] == [B, A]

    def test_a_rule_on_a_server_the_tenant_lacks_is_saved_with_a_warning(self, harness):
        def world(s):
            add_system(s, "sys")
            _add_server(s, A, "crm", ["get_customer"])

        seed(harness, world)
        r = _put(harness, "sys", _config(rules=[f"{A}/get_customer", "mcp-gone/get_customer"],
                                         unscoped=["mcp-gone/list"]))
        assert r.status_code == 200, r.text
        warnings = r.json()["warnings"]
        assert any(w.startswith("Rule 2 names an MCP server this tenant does not have") for w in warnings)
        assert any(w.startswith("Unscoped tool 1 names an MCP server") for w in warnings)
        assert not any(w.startswith("Rule 1 names") for w in warnings)

    def test_rules_for_the_same_tool_on_two_servers_are_two_rules(self, harness):
        seed(harness, lambda s: add_system(s, "sys"))
        body = {
            "mode": "enforce",
            "keys": KEYS,
            "rules": [
                {"tool": f"{A}/get_customer", "argument": "customer_id", "key": "customer"},
                {"tool": f"{B}/get_customer", "argument": "account_id", "key": "account"},
            ],
            "unscoped_tools": [f"{B}/list"],
        }
        r = _put(harness, "sys", body)
        assert r.status_code == 200, r.text
        assert [x["tool"] for x in r.json()["rules"]] == [f"{A}/get_customer", f"{B}/get_customer"]
        # A tool unscoped on one server can name a record on another.
        r = _put(harness, "sys", {**body, "unscoped_tools": [f"{A}/list", f"{B}/get_customer_list"]})
        assert r.status_code == 200, r.text

    def test_a_stored_unqualified_row_is_shown_as_refusing_on_every_server(self, harness):
        from app.database.models.ai_system_data_scope import AISystemDataScope

        def world(s):
            add_system(s, "sys")
            # The schema refuses this row on Postgres; SQLite has no check, so
            # the test can store what an operator could no longer save.
            s.add(AISystemDataScope(
                id="dsc-bare", tenant_id="t1", ai_system_id="sys", mode="audit",
                keys=[{"key": "customer", "source": "declared"}],
                rules=[{"tool": f"{A}/ok", "argument": "a", "key": "customer"},
                       {"tool": SECRETISH, "argument": "a", "key": "customer"}],
                unscoped_tools=["list_customers"], version=1,
            ))

        seed(harness, world)
        warnings = _get(harness, "sys").json()["warnings"]
        assert warnings == [
            "Rule 2 names no MCP server: the gateway refuses every call of that tool, "
            "on every server, until the rule names its server.",
            "Unscoped tool 1 names no MCP server: the gateway refuses every call of that "
            "tool, on every server, until it names its server.",
        ]


# ── How a stored config is read (the gateway's reading) ───────────────────


def test_a_rule_covers_its_own_servers_tool_only():
    assert ds.rule_covers(f"{A}/get_customer", f"{A}/get_customer")
    assert not ds.rule_covers(f"{A}/get_customer", f"{B}/get_customer")
    assert not ds.rule_covers(f"{A}/get_customer", f"{A.lower()}/get_customer".upper())
    assert not ds.rule_covers(f"{A}/get_customer", f"{A}/Get_Customer")
    assert not ds.rule_covers("get_customer", f"{A}/get_customer"), "a bare rule covers nothing"
    assert not ds.rule_covers(f"{A}/get_customer", "get_customer")
    assert ds.rule_covers("skill:report", "skill:report")
    assert not ds.rule_covers("skill:report", f"{A}/skill:report")


@pytest.mark.parametrize(
    "entry, reading",
    [("get_customer", "*/get_customer"), (f"{A}/", f"{A}/*"), ("", "*/*"), ("/x", "*/x"),
     (f" {A} / x ", f"{A}/x"), (f"{A}//x", f"{A}/x"), (f"{A}/x*", f"{A}/x*"), (f"{A}/x", None),
     ("skill:x", None)],
)
def test_a_stored_name_without_its_server_reads_as_the_tool_on_every_server(entry, reading):
    assert ds.unreadable_reading(entry) == reading


def test_an_unjudgeable_call_is_refused_whatever_the_server():
    entries = [f"{A}/get_customer", "delete_record"]
    assert ds.unjudgeable(entries, f"{A}/delete_record") == ds.VERDICT_RULE_UNREADABLE
    assert ds.unjudgeable(entries, f"{B}/delete_record") == ds.VERDICT_RULE_UNREADABLE
    assert ds.unjudgeable(entries, f"{B}/get_customer") is None
    assert ds.unjudgeable(entries, "get_customer") == ds.VERDICT_NAME_UNQUALIFIED
    assert ds.unjudgeable(entries, "skill:delete_record") is None


class TestRunContinuity:
    CONFIG = {"mode": "enforce", "rules": [f"{A}/get_credit_report", "skill:score"], "unscoped_tools": []}

    def test_a_protected_action_is_one_servers_tool(self):
        assert rc.is_protected(self.CONFIG, rc.STEP_ACTION, f"{A}/get_credit_report")
        assert not rc.is_protected(self.CONFIG, rc.STEP_ACTION, f"{B}/get_credit_report")
        assert rc.is_protected(self.CONFIG, rc.STEP_ACTION, "skill:score")
        assert rc.protected_names(self.CONFIG) == [f"{A}/get_credit_report", "skill:score"]

    def test_what_names_no_server_is_protected_on_every_server(self):
        bare = {**self.CONFIG, "rules": ["get_credit_report"]}
        assert rc.is_protected(bare, rc.STEP_ACTION, f"{B}/get_credit_report")
        assert not rc.is_protected(bare, rc.STEP_ACTION, f"{B}/list_branches")
        assert rc.protected_names(bare) == ["*/get_credit_report"]
        # A step named by the tool alone cannot be matched to a server's rule.
        assert rc.is_protected(self.CONFIG, rc.STEP_ACTION, "get_credit_report")
        # Audit protects nothing; a model call is no protected action.
        assert not rc.is_protected({**bare, "mode": "audit"}, rc.STEP_ACTION, f"{B}/get_credit_report")
        assert not rc.is_protected(bare, rc.STEP_ACTION, "model:get_credit_report")


# ── The schema refuses what the API refuses ───────────────────────────────

pg = pytest.mark.skipif(
    os.environ.get("BRUTOR_PG_TESTS") != "1",
    reason="needs Postgres; set BRUTOR_PG_TESTS=1 and BRUTOR_PG_TEST_URL",
)


@pytest.fixture(scope="module")
def pg_url():
    from tests.admin_endpoint_harness import throwaway_installed_pg_database

    yield from throwaway_installed_pg_database("final_dscope")


@pg
@pytest.mark.parametrize("rules, unscoped", [
    ([{"tool": "get_customer"}], []),
    ([], ["list_customers"]),
    ([{"tool": f"{A}/"}], []),
    ([], [f"*/x"]),
    ([{"tool": f"{A}/x y"}], []),
    ([{"tool": f"{A}//x"}], []),
    ([{"tool": "skills:r"}], []),
])
def test_the_schema_refuses_a_name_without_its_server(pg_url, rules, unscoped):
    import json

    import sqlalchemy as sa

    engine = sa.create_engine(pg_url)
    with engine.connect() as c:
        with pytest.raises(sa.exc.IntegrityError, match="ck_data_scope_mcp_names"):
            c.execute(sa.text(
                "INSERT INTO ai_system_data_scopes (id, tenant_id, ai_system_id, rules, unscoped_tools) "
                "VALUES ('d-bad', 't', 's', CAST(:r AS jsonb), CAST(:u AS jsonb))"
            ), {"r": json.dumps(rules), "u": json.dumps(unscoped)})
    engine.dispose()


@pg
def test_the_schema_takes_qualified_and_surface_names(pg_url):
    import json

    import sqlalchemy as sa

    engine = sa.create_engine(pg_url)
    with engine.begin() as c:
        c.execute(sa.text(
            "INSERT INTO ai_system_data_scopes (id, tenant_id, ai_system_id, rules, unscoped_tools) "
            "VALUES ('d-good', 't', 's', CAST(:r AS jsonb), CAST(:u AS jsonb))"
        ), {"r": json.dumps([{"tool": t} for t in GOOD]), "u": json.dumps([f"{B}/list", "a2a:dir"])})
        c.execute(sa.text("DELETE FROM ai_system_data_scopes WHERE id = 'd-good'"))
    engine.dispose()
