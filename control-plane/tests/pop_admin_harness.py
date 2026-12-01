# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The admin harness of the proof-of-possession tests: the identity provider,
agent identity, identity policy and AI System routes on one app (SQLite, or
Postgres with BRUTOR_PG_TESTS=1), with what they need to say about SPIFFE
issuers, trust bundle sources, agents and the gateway's internal routes.

`core` is a stub of the gateway's internal identity routes
(`core_identity_client._TRANSPORT`): each path answers what the test sets,
and every request it received is kept (method, path, tenant, body).
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

import httpx
import pytest

from app.api.v1.endpoints.admin import agent_identities as agent_routes
from app.api.v1.endpoints.admin import idp_servers as idp_routes
from app.api.v1.endpoints.admin.agent_identities import create_agent_identities_router
from app.api.v1.endpoints.admin.ai_system_contracts import create_ai_system_contracts_router
from app.api.v1.endpoints.admin.idp_servers import create_idp_admin_router
from app.api.v1.endpoints.admin.identity_policy import create_identity_policy_router
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.idp_server import IdPServer
from app.database.models.idp_trust_bundle_source import IdPTrustBundleSource
from app.services import core_identity_client
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests import x509_test_certificates as certs

IDPS = "/v1/admin/idps"
AGENTS = "/v1/admin/agent-identities"


def routers(extra: Tuple[Any, ...] = ()) -> list:
    log = BrutorLogger("test-pop")
    return [
        create_idp_admin_router(log),
        create_agent_identities_router(log),
        create_identity_policy_router(log),
        create_ai_system_contracts_router(log),
        *extra,
    ]


def harness_fixture(prefix: str, extra: Callable[[], tuple] = lambda: ()):
    """A module fixture generator: the harness on SQLite, or on its own
    Postgres database with BRUTOR_PG_TESTS=1."""
    for url in throwaway_pg_database(prefix):
        h = build_admin_harness(routers(extra()), database_url=url, logger_name=f"test-{prefix}")
        try:
            yield h
        finally:
            h.close()


@dataclass
class CoreStub:
    """What the gateway's internal identity routes answer, by path."""

    answers: Dict[str, Tuple[int, Any]] = field(default_factory=dict)
    raises: Optional[Exception] = None
    received: List[Dict[str, Any]] = field(default_factory=list)

    def set(self, path: str, body: Any, status: int = 200) -> None:
        self.answers[path] = (status, body)

    def handler(self, request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content) if request.content else None
        self.received.append(
            {"method": request.method, "path": request.url.path, "tenant": request.headers.get("x-tenant-id"), "body": body}
        )
        if self.raises is not None:
            raise self.raises
        status, answer = self.answers.get(request.url.path, (404, {"error": {"message": "not here"}}))
        if isinstance(answer, (bytes, str)):
            return httpx.Response(status, content=answer)
        return httpx.Response(status, json=answer)


@pytest.fixture
def core(monkeypatch):
    """The stub gateway, reachable at BRUTOR_GATEWAY_INTERNAL_URL."""
    stub = CoreStub()
    monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", "http://core.test")
    monkeypatch.setattr(core_identity_client, "_TRANSPORT", httpx.MockTransport(stub.handler))
    core_identity_client.forget_pop_capabilities()
    yield stub
    core_identity_client.forget_pop_capabilities()


@pytest.fixture
def no_core(monkeypatch):
    """A gateway that cannot be reached: the suite's dead address
    (`tests/hermetic.py`), with no answer kept from another test."""
    monkeypatch.setattr(core_identity_client, "_TRANSPORT", None)
    core_identity_client.forget_pop_capabilities()
    yield
    core_identity_client.forget_pop_capabilities()


@pytest.fixture
def published(monkeypatch):
    """The cache invalidations the routes publish: (type, tenant, id, action)."""
    events: List[Tuple[str, str, str, str]] = []

    async def record(request, resource_type, tenant_id, resource_id, action="update"):
        events.append((resource_type, tenant_id, resource_id, action))
        return True

    monkeypatch.setattr(agent_routes, "invalidate_proxy_cache", record)
    monkeypatch.setattr(idp_routes, "invalidate_proxy_cache", record)
    return events


_n = {"n": 0}


def unique() -> str:
    _n["n"] += 1
    return f"{os.getpid()}{_n['n']:05d}"


def spiffe_idp(h, tenant: str = "t1", *, trust_domain: Optional[str] = None, jwks: bool = False, **over) -> dict:
    """A SPIFFE issuer of `tenant`: verified through trust bundle sources
    (issuer `spiffe://<td>`, no JWKS URI) unless `jwks`."""
    td = trust_domain or f"td{unique()}.example"
    body: Dict[str, Any] = {
        "name": f"SPIFFE {td}",
        "issuer": f"https://oidc.{td}" if jwks else f"spiffe://{td}",
        "type": "manual",
        "protocol": "oidc",
        "enabled": True,
        "workload_kind": "spiffe",
        "spiffe_trust_domain": td,
    }
    if jwks:
        body.update({"jwks_uri": f"https://oidc.{td}/keys", "workload_audiences": ["brutor"]})
    body.update(over)
    r = h.client.post(IDPS, json=body, headers=h.headers(tenant))
    assert r.status_code == 201, r.text
    return r.json()["idp"]


def add_source(h, idp_id: str, tenant: str = "t1", **body) -> dict:
    r = h.client.post(f"{IDPS}/{idp_id}/trust-bundle-sources", json=body, headers=h.headers(tenant))
    assert r.status_code == 201, r.text
    return r.json()


def pem_source(h, idp_id: str, tenant: str = "t1", root: Optional[certs.Minted] = None, label: str = "static") -> dict:
    root = root or certs.authority()
    return add_source(h, idp_id, tenant, kind="pem", label=label, pem=root.pem)


def agent(h, tenant: str = "t1", **over) -> dict:
    body = {"name": f"agent-{unique()}", **over}
    r = h.client.post(AGENTS, json=body, headers=h.headers(tenant))
    assert r.status_code == 201, r.text
    return r.json()


def audit_rows(h, tenant: str, action: str) -> List[TenantAdminAuditLog]:
    s = h.Factory()
    try:
        rows = (
            s.query(TenantAdminAuditLog)
            .filter(TenantAdminAuditLog.tenant_id == tenant, TenantAdminAuditLog.action == action)
            .order_by(TenantAdminAuditLog.timestamp)
            .all()
        )
        for row in rows:
            s.expunge(row)
        return rows
    finally:
        s.close()


def idp_row(h, idp_id: str) -> IdPServer:
    s = h.Factory()
    try:
        row = s.get(IdPServer, idp_id)
        if row is not None:
            s.expunge(row)
        return row
    finally:
        s.close()


def source_rows(h, idp_id: str) -> List[IdPTrustBundleSource]:
    s = h.Factory()
    try:
        rows = s.query(IdPTrustBundleSource).filter(IdPTrustBundleSource.idp_server_id == idp_id).all()
        for row in rows:
            s.expunge(row)
        return rows
    finally:
        s.close()


def refusal(r) -> dict:
    detail = r.json()["detail"]
    assert isinstance(detail, dict), r.text
    return detail
