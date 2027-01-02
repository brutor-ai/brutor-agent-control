# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The System area between tenants.

What a tenant administrator does there stays in its own tenant, whatever
tenant id its request carries. Each test asks as tenant `t1`'s full-permission
administrator (the default Tenant Admin role holds every permission these
routes ask) and looks at tenant `t2` afterwards. The same requests of an
administrator in an installation without a system administrator keep working.
"""

from __future__ import annotations

from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.api.v1.endpoints.admin import audit_chain, system_logs_ws, system_ops
from app.api.v1.endpoints.admin.audit_chain import create_audit_chain_router
from app.api.v1.endpoints.admin.system_alerts import create_system_alerts_router
from app.api.v1.endpoints.admin.system_ops import create_system_ops_router
from app.api.v1.endpoints.admin.system_servers import create_system_servers_admin_router
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdmin
from app.database.models.llm_provider import LlmProvider
from app.database.models.runtime_log_level import RuntimeLogLevel
from app.database.models.search_provider_config import SearchProviderConfig
from app.database.models.system_alert import SystemAlert
from app.database.models.system_operation_log import SystemOperationLog
from app.database.models.tenant import Tenant
from app.services.system_ops import logs, replica_ack
from tests import app_factory
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.principal_matrix import community_principals

SYSTEM = "/v1/admin/system"

enterprise_only = pytest.mark.skipif(
    app_factory.edition_under_test() != app_factory.ENTERPRISE,
    reason="an installation without a system administrator",
)


@pytest.fixture()
def h():
    log = BrutorLogger("system-area")
    for url in throwaway_pg_database("system_area"):
        harness = build_admin_harness(
            [create_system_ops_router(log), system_logs_ws.create_system_logs_ws_router(log)], database_url=url)
        # The operation log stores the caller's address: Postgres takes a real one only.
        harness.client = TestClient(harness.app, client=("127.0.0.1", 50000))
        yield harness
        harness.close()


@pytest.fixture()
def untouched(monkeypatch):
    """What the shared operations did, by name (they do nothing here)."""
    did: list = []

    def recycle(db, kind, *, logger=None):
        did.append(f"recycle {kind}")
        return {"status": "recycled", "detail": "stub"}

    def collect(channel, wire):
        did.append(f"notify {channel}")
        return SimpleNamespace(summary=lambda: {"outcome": "applied", "applied": 1, "replicas": 1})

    def vacuum(db, *, table, **_kw):
        did.append(f"vacuum {table}")
        return {"table": table, "duration_ms": 1, "audit_id": "a", "completed_at": "2026-12-23T00:00:00+00:00"}

    monkeypatch.setattr(system_ops, "recycle_pool", recycle)
    monkeypatch.setattr(system_ops, "run_db_vacuum", vacuum)
    monkeypatch.setattr(replica_ack, "collect_sync", collect)
    return did


def _mode(h, tenant: str) -> str:
    with h.Factory() as s:
        return s.get(Tenant, tenant).maintenance_mode or "off"


def _trail(h, tenant: str) -> list:
    with h.Factory() as s:
        return [r.action for r in s.query(SystemOperationLog).filter(SystemOperationLog.tenant_id == tenant)]


# --- the tenant a body names -------------------------------------------------

NAMES_A_TENANT = [
    ("PATCH", "/maintenance", {"mode": "paused"}),
    ("POST", "/maintenance/restart-rolling", {"reason": "probe"}),
    ("POST", "/maintenance/db-vacuum", {"table": "usage_logs"}),
]


@pytest.mark.parametrize("method,path,body", NAMES_A_TENANT, ids=lambda v: v if isinstance(v, str) else "")
def test_a_tenant_administrator_names_no_other_tenant_in_the_body(h, method, path, body):
    r = h.client.request(method, SYSTEM + path, json={**body, "tenant_id": "t2"}, headers=h.headers("t1"))
    assert r.status_code == 403, r.text
    assert _mode(h, "t2") == "off"
    assert _trail(h, "t2") == []


def test_a_tenant_administrator_sets_its_own_maintenance_mode(h):
    for body in ({"mode": "read_only"}, {"mode": "off", "tenant_id": "t1"}):
        r = h.client.patch(f"{SYSTEM}/maintenance", json=body, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert r.json()["tenant_id"] == "t1" and _mode(h, "t1") == body["mode"]
    assert _mode(h, "t2") == "off"


def test_a_single_tenant_enterprise_keeps_its_own_maintenance_and_no_others(h):
    """The Enterprise code without a system administrator registered."""
    headers = h.headers("t1")
    with community_principals():
        r = h.client.patch(f"{SYSTEM}/maintenance", json={"mode": "read_only", "tenant_id": "t1"}, headers=headers)
        assert r.status_code == 200 and _mode(h, "t1") == "read_only", r.text
        r = h.client.patch(f"{SYSTEM}/maintenance", json={"mode": "paused", "tenant_id": "t2"}, headers=headers)
        assert r.status_code == 403 and _mode(h, "t2") == "off", r.text


@enterprise_only
def test_the_system_administrator_names_the_tenant(h):
    r = h.client.patch(f"{SYSTEM}/maintenance?tenant_id=t1", json={"mode": "read_only", "tenant_id": "t2"},
                       headers=h.sys_headers())
    assert r.status_code == 200, r.text
    assert (_mode(h, "t1"), _mode(h, "t2")) == ("off", "read_only")


# --- what the whole installation shares ---------------------------------------

# Routes that act on, or show, one thing every tenant shares: the operator's
# (`require_installation_operator`). With a body the route accepts.
OPERATOR_ROUTES = [
    ("POST", "/logs/tail/ticket", None),
    ("GET", "/logs/levels", None),
    ("GET", "/connections", None),
    ("GET", "/tasks", None),
    ("POST", "/logs/levels", {"module": "database", "level": "info", "scope": "self"}),
    ("POST", "/connections/recycle", {"kind": "postgres"}),
    ("POST", "/connections/recycle", {"kind": "redis"}),
    ("POST", "/maintenance/db-vacuum", {"table": "usage_logs"}),
    ("POST", "/maintenance/restart-rolling", {"reason": "probe"}),
]


@enterprise_only
@pytest.mark.parametrize("method,path,body", OPERATOR_ROUTES, ids=lambda v: v if isinstance(v, str) else "")
def test_what_the_installation_shares_is_refused_to_a_tenant_administrator(h, untouched, method, path, body):
    r = h.client.request(method, SYSTEM + path, json=body, headers=h.headers("t1"))
    assert r.status_code == 403, r.text
    assert "System administrator" in r.json()["detail"]
    assert _trail(h, "t1") == [] and untouched == []


@enterprise_only
@pytest.mark.parametrize("method,path,body", OPERATOR_ROUTES, ids=lambda v: v if isinstance(v, str) else "")
def test_the_system_administrator_operates_what_the_installation_shares(h, untouched, method, path, body):
    r = h.client.request(method, f"{SYSTEM}{path}?tenant_id=t1", json=body, headers=h.sys_headers())
    assert r.status_code in (200, 201, 202), r.text


@pytest.mark.skipif(app_factory.edition_under_test() == app_factory.ENTERPRISE,
                    reason="an installation with a system administrator")
@pytest.mark.parametrize("method,path,body", OPERATOR_ROUTES, ids=lambda v: v if isinstance(v, str) else "")
def test_without_a_system_administrator_the_tenants_administrator_is_the_operator(h, untouched, method, path, body):
    r = h.client.request(method, SYSTEM + path, json=body, headers=h.headers("t1"))
    assert r.status_code in (200, 201, 202), r.text


def test_a_single_tenant_enterprise_keeps_its_operator(h, untouched):
    """The Enterprise code without a system administrator registered: the
    question is whether one exists, not which edition runs."""
    headers = h.headers("t1")
    with community_principals():
        for method, path, body in OPERATOR_ROUTES:
            r = h.client.request(method, SYSTEM + path, json=body, headers=headers)
            assert r.status_code in (200, 201, 202), f"{method} {path}: {r.text}"


@enterprise_only
def test_a_ticket_opens_no_log_for_a_tenant_administrator(h, monkeypatch):
    """The stream asks again when it opens: a ticket that a tenant
    administrator holds (minted before the upgrade, say) opens nothing."""
    from starlette.websockets import WebSocketDisconnect

    monkeypatch.setattr(system_logs_ws, "SessionLocal", h.Factory)
    from app.core.admin_user.services.unified_auth_service import UnifiedAuthService

    token = h.headers("t1")["Authorization"].split(" ", 1)[1]
    with h.Factory() as s:
        admin = s.query(TenantAdmin).filter(TenantAdmin.tenant_id == "t1").first()
        ticket = system_logs_ws.mint_stream_ticket(
            s, stream=system_logs_ws.STREAM_SYSTEM_LOGS_TAIL, admin=admin, admin_type="tenant", tenant_id="t1",
            claims=UnifiedAuthService().token_claims(token, s),
        )
        s.commit()
    with pytest.raises(WebSocketDisconnect) as closed:
        with h.client.websocket_connect(f"{SYSTEM}/logs/tail?ticket={ticket}") as ws:
            ws.receive_json()
    assert closed.value.code == 1008


# --- the loggers a level may be set for ----------------------------------------


def _operator(h) -> tuple:
    if app_factory.edition_under_test() == app_factory.ENTERPRISE:
        return h.sys_headers(), "?tenant_id=t1"
    return h.headers("t1"), ""


@pytest.mark.parametrize("module", ["sqlalchemy.engine", "sqlalchemy", "root", "", "database "])
@pytest.mark.parametrize("scope", ["self", "all"])
def test_a_level_is_set_for_a_listed_logger_only(h, module, scope):
    import logging

    headers, query = _operator(h)
    before = logging.getLogger(module).level
    r = h.client.post(f"{SYSTEM}/logs/levels{query}", json={"module": module, "level": "debug", "scope": scope},
                      headers=headers)
    assert r.status_code in (400, 422), r.text
    assert logging.getLogger(module).level == before
    with h.Factory() as s:
        assert s.query(RuntimeLogLevel).count() == 0
        assert s.query(SystemOperationLog).count() == 0


def test_a_level_stored_for_another_logger_is_not_applied(h):
    """A level an earlier release stored for `sqlalchemy.engine` would switch
    the statement log on at every start."""
    import logging

    engine_log = logging.getLogger("sqlalchemy.engine")
    before = engine_log.level
    with h.Factory() as s:
        for module in ("sqlalchemy.engine", "database"):
            s.add(RuntimeLogLevel(module=module, level="debug", set_by="x", set_at=datetime.now(timezone.utc)))
        s.commit()
        try:
            assert logs.apply_persisted_log_levels(s) == {"database": "debug"}
            assert engine_log.level == before
            assert [r["module"] for r in logs.get_log_levels(s)] == list(logs.KNOWN_LOG_MODULES)
        finally:
            engine_log.setLevel(before)
            logging.getLogger("database").setLevel(logging.NOTSET)


def test_no_sql_parameter_reaches_a_log(caplog):
    """The product's engine settings: neither the statement log nor a failed
    statement's error names the values."""
    import logging

    from sqlalchemy import create_engine, text
    from sqlalchemy.exc import DBAPIError

    from app.database.database_config import DatabaseConfig

    config = DatabaseConfig(url="postgresql://u:p@127.0.0.1:1/x").get_engine_config()
    engine = create_engine("sqlite://", hide_parameters=config.get("hide_parameters", False))
    with caplog.at_level(logging.INFO, logger="sqlalchemy.engine"), engine.connect() as conn:
        conn.execute(text("SELECT 1 WHERE 'a' = :v"), {"v": "marker-of-tenant-b"})
        with pytest.raises(DBAPIError) as failed:
            conn.execute(text("SELECT * FROM missing WHERE a = :v"), {"v": "marker-of-tenant-b"})
    assert "SELECT 1 WHERE" in caplog.text
    assert "marker-of-tenant-b" not in caplog.text and "marker-of-tenant-b" not in str(failed.value)


# --- the search provider of the built-in servers --------------------------------


@pytest.fixture()
def search():
    for url in throwaway_pg_database("system_area_search"):
        harness = build_admin_harness([create_system_servers_admin_router(BrutorLogger("search-config"))],
                                      extra_tenants=("default",), database_url=url)
        yield harness
        harness.close()


SEARCH = "/v1/admin/system-servers/search-config"


def _providers(h) -> dict:
    with h.Factory() as s:
        return {row.tenant_id: row.provider for row in s.query(SearchProviderConfig)}


def test_a_tenant_administrator_configures_its_own_search_provider(search):
    r = search.client.put(SEARCH, json={"provider": "google"}, headers=search.headers("t1"))
    assert r.status_code == 200 and r.json()["tenant_id"] == "t1", r.text
    assert _providers(search) == {"t1": "google"}
    assert search.client.delete(f"{SEARCH}/api-key", headers=search.headers("t1")).status_code == 200


@enterprise_only
def test_the_system_administrator_names_the_tenant_whose_search_provider_it_sets(search):
    """It named one in `?tenant_id=` and the `default` tenant's was changed."""
    sys = search.sys_headers()
    for method, path in (("GET", SEARCH), ("PUT", SEARCH), ("DELETE", f"{SEARCH}/api-key")):
        r = search.client.request(method, path, json={"provider": "google"}, headers=sys)
        assert r.status_code == 400, f"{method}: {r.text}"
    assert _providers(search) == {}
    r = search.client.put(f"{SEARCH}?tenant_id=t2", json={"provider": "google"}, headers=sys)
    assert r.status_code == 200, r.text
    assert _providers(search) == {"t2": "google"}


# --- what the area shows and changes beside the tenant's own ----------------------


@pytest.fixture()
def area():
    log = BrutorLogger("system-area")

    def seed(s):
        now = datetime.now(timezone.utc)
        for t in ("t1", "t2"):
            s.add(LlmProvider(id=f"prov-{t}", tenant_id=t, key="openai", display_name=f"Provider of {t}"))
        for alert, tenant in (("of-t1", "t1"), ("of-t2", "t2"), ("of-the-installation", None)):
            s.add(SystemAlert(id=alert, tenant_id=tenant, severity="high", category="internal_error", source="test",
                              title=alert, message="m", status="active", occurrence_count=1, dedup_key=alert,
                              first_seen_at=now, last_seen_at=now))

    for url in throwaway_pg_database("system_area_shown"):
        harness = build_admin_harness([
            create_system_ops_router(log), create_audit_chain_router(log), create_system_alerts_router(log),
        ], database_url=url)
        harness.client = TestClient(harness.app, client=("127.0.0.1", 50000))
        harness.seed(seed)
        yield harness
        harness.close()


def test_the_connections_page_lists_the_providers_of_the_tenant_that_is_named(area):
    headers, query = _operator(area)
    r = area.client.get(f"{SYSTEM}/connections{query}", headers=headers)
    assert r.status_code == 200, r.text
    labels = [p["label"] for p in r.json()["pools"] if p["kind"].startswith("llm_provider:")]
    assert labels == ["LLM · Provider of t1"]


CHAINS = [("GET", "/v1/admin/audit/chains"), ("POST", "/v1/admin/audit/chains/c-1/verify")]


@pytest.mark.parametrize("method,path", CHAINS)
def test_the_audit_chains_are_the_operators(area, monkeypatch, method, path):
    """A chain interleaves every tenant's calls: its ranges are their traffic."""
    asked: list = []

    def core(*_a, **_k):
        asked.append(path)
        raise ConnectionError("no core in this test")

    monkeypatch.setattr(audit_chain, "first_party_client", core)
    tenants = area.client.request(method, path, headers=area.headers("t1"))
    if app_factory.edition_under_test() == app_factory.ENTERPRISE:
        assert tenants.status_code == 403 and asked == [], tenants.text
        operator = area.client.request(method, f"{path}?tenant_id=t1", headers=area.sys_headers())
        assert operator.status_code == 503 and asked == [path]
    else:
        assert tenants.status_code == 503 and asked == [path]


ALERTS = "/v1/admin/system-alerts"


def _alert_status(h, alert: str) -> str:
    with h.Factory() as s:
        return s.get(SystemAlert, alert).status


@enterprise_only
def test_an_alert_of_the_installation_is_not_a_tenants_to_read_or_silence(area):
    listed = area.client.get(ALERTS, headers=area.headers("t1"))
    assert [a["id"] for a in listed.json()["alerts"]] == ["of-t1"] and listed.json()["total"] == 1
    for alert in ("of-the-installation", "of-t2"):
        for action in ("acknowledge", "resolve"):
            r = area.client.post(f"{ALERTS}/{alert}/{action}", json={}, headers=area.headers("t1"))
            assert r.status_code == 404, r.text
        assert _alert_status(area, alert) == "active"
    assert area.client.post(f"{ALERTS}/of-t1/resolve", json={}, headers=area.headers("t1")).status_code == 200
    sys = area.sys_headers()
    assert [a["id"] for a in area.client.get(ALERTS, headers=sys).json()["alerts"]] == ["of-the-installation"]
    assert area.client.post(f"{ALERTS}/of-the-installation/resolve", json={}, headers=sys).status_code == 200


def test_without_a_system_administrator_the_installations_alerts_are_the_tenants(area):
    headers = area.headers("t1")
    with community_principals():
        listed = area.client.get(ALERTS, headers=headers).json()["alerts"]
        assert {a["id"] for a in listed} == {"of-t1", "of-the-installation"}
        assert area.client.post(f"{ALERTS}/of-the-installation/resolve", json={}, headers=headers).status_code == 200
