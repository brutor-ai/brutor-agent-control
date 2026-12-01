# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An MCP server with auth type `oauth_client_credentials` is called with a
service token the gateway obtains itself, with the server's OAuth App Client.

The server names that client (`service_oauth_client_id`). Saving the server
is refused, with a 4xx that says why, unless the client is usable for the
grant: of the same tenant, active, confidential with a stored secret, its
allowed grants naming `client_credentials`, its identity provider enabled,
offering the grant and with a token endpoint. The server's identity provider
is the client's. Any other auth type refuses the field, and switching away
clears it (and the token the gateway held for the server).

The client cannot then be made unusable under the server: deleting it,
deactivating it, dropping the grant or the secret is refused with 409 naming
the servers. The control plane never obtains a token; it reports what the
gateway holds (`GET /v1/admin/oauth-tokens/service-tokens`) without the
token or its ciphertext.
"""

from __future__ import annotations

import itertools
from datetime import datetime, timedelta, timezone

import pytest

from app.api.v1.endpoints.admin.mcp_servers import create_mcp_server_router
from app.api.v1.endpoints.admin.oauth_app_clients import create_admin_oauth_app_clients_router
from app.api.v1.endpoints.admin.oauth_tokens import create_admin_oauth_tokens_router
from app.core.logging_system import BrutorLogger
from app.database.models.idp_server import IdPServer
from app.database.models.mcp_server import MCPServer
from app.database.models.mcp_service_token import MCPServiceToken
from app.database.models.oauth_app_client import OAuthAppClient
from app.services.mcp.server.mcp_server_manager import MCPServerManager
from tests.admin_endpoint_harness import build_admin_harness

SERVERS = "/v1/admin/mcp-servers"
CLIENTS = "/v1/admin/oauth-app-clients"
SERVICE_TOKENS = "/v1/admin/oauth-tokens/service-tokens"
CC = "oauth_client_credentials"
SEALED_TOKEN = "sealed-service-token-ciphertext"
LOG = BrutorLogger("test-service-client")
_ids = itertools.count()


class FakeEncryption:
    def seal_row(self, row, value):
        return f"enc::{value[::-1]}"

    def open_row(self, row, value):
        return value.removeprefix("enc::")[::-1]


@pytest.fixture()
def h():
    harness = build_admin_harness(
        [
            create_mcp_server_router(MCPServerManager(LOG), LOG),
            create_admin_oauth_app_clients_router(FakeEncryption(), LOG),
            create_admin_oauth_tokens_router(LOG, FakeEncryption()),
        ],
        logger_name="test-service-client",
    )

    def seed(s):
        for tenant in ("t1", "t2"):
            s.add(IdPServer(
                id=f"idp-{tenant}", tenant_id=tenant, name=f"IdP of {tenant}", type="oidc_discoverable",
                issuer=f"https://idp.{tenant}.example", token_endpoint=f"https://idp.{tenant}.example/token",
                supports_client_credentials=True, enabled=True,
            ))
        s.add(IdPServer(
            id="idp-t1-b", tenant_id="t1", name="Second IdP", type="oidc_discoverable",
            issuer="https://b.t1.example", token_endpoint="https://b.t1.example/token",
            supports_client_credentials=True, enabled=True,
        ))
        s.add(IdPServer(
            id="idp-no-cc", tenant_id="t1", name="No grant IdP", type="oidc_discoverable",
            issuer="https://nocc.t1.example", token_endpoint="https://nocc.t1.example/token",
            supports_client_credentials=False, enabled=True,
        ))
        s.add(IdPServer(
            id="idp-no-endpoint", tenant_id="t1", name="Endpointless IdP", type="oidc_discoverable",
            issuer="https://noep.t1.example", token_endpoint=None, supports_client_credentials=True, enabled=True,
        ))
        s.add(IdPServer(
            id="idp-disabled", tenant_id="t1", name="Disabled IdP", type="oidc_discoverable",
            issuer="https://off.t1.example", token_endpoint="https://off.t1.example/token",
            supports_client_credentials=True, enabled=False,
        ))
        s.flush()
        _client(s, "oac-good")
        _client(s, "oac-good-2")
        _client(s, "oac-b", idp="idp-t1-b")
        _client(s, "oac-t2", tenant="t2", idp="idp-t2")
        _client(s, "oac-inactive", active=False)
        _client(s, "oac-public", client_type="public", secret=None)
        _client(s, "oac-pws", client_type="public_with_secret")
        _client(s, "oac-no-secret", secret=None)
        _client(s, "oac-no-grant", grants=["authorization_code"])
        _client(s, "oac-idp-no-cc", idp="idp-no-cc")
        _client(s, "oac-idp-no-endpoint", idp="idp-no-endpoint")
        _client(s, "oac-idp-disabled", idp="idp-disabled")

    harness.seed(seed)
    yield harness
    harness.close()


def _client(s, ident, *, tenant="t1", idp="idp-t1", active=True, client_type="confidential",
            secret="enc::terces", grants=("client_credentials",)):
    s.add(OAuthAppClient(
        id=ident, tenant_id=tenant, name=f"client {ident}", app_type="service", idp_id=idp,
        client_id=f"cid-{ident}", encrypted_client_secret=secret, redirect_uri="https://gw.example/cb",
        scopes=["mcp.read", "mcp.write"], client_type=client_type, supports_pkce=False,
        allowed_grant_types=list(grants), is_active=active, token_audience="https://api.example",
    ))


def _create(h, tenant="t1", **over):
    body = {
        "name": "svc", "base_url": f"https://svc{next(_ids)}.example", "mcp_endpoint_path": "/mcp",
        "auth_type": CC, "service_oauth_client_id": "oac-good", **over,
    }
    body = {k: v for k, v in body.items() if v is not ...}
    return h.client.post(f"{SERVERS}?discover_capabilities=false", json=body, headers=h.headers(tenant))


def _server(r) -> dict:
    assert r.status_code in (200, 201), r.text
    body = r.json()
    return body.get("server", body)


def _update(h, server_id, tenant="t1", **body):
    return h.client.patch(f"{SERVERS}/{server_id}", json=body, headers=h.headers(tenant))


def _row(h, server_id):
    with h.Factory() as s:
        row = s.get(MCPServer, server_id)
        return None if row is None else (row.auth_type, row.service_oauth_client_id, row.idp_id, row.auth_token)


def _count(h):
    with h.Factory() as s:
        return s.query(MCPServer).count()


def _message(r) -> str:
    detail = r.json()["detail"]
    if isinstance(detail, dict):
        return detail["message"]
    if isinstance(detail, list):
        return " ".join(item["msg"] for item in detail)
    return detail


def _refused(r, *words, status=422):
    assert r.status_code == status, r.text
    message = _message(r)
    for word in words:
        assert word in message, (word, message)


def _hold_token(h, server_id, client="oac-good", expires_in=3600, tenant="t1"):
    def add(s):
        s.add(MCPServiceToken(
            mcp_server_id=server_id, tenant_id=tenant, oauth_client_id=client, client_fingerprint="a" * 64,
            encrypted_access_token=SEALED_TOKEN, token_type="Bearer", scope="mcp.read mcp.write",
            expires_at=datetime.now(timezone.utc) + timedelta(seconds=expires_in),
        ))

    h.seed(add)


def _token_held(h, server_id) -> bool:
    with h.Factory() as s:
        return s.get(MCPServiceToken, server_id) is not None


# ---------------------------------------------------------------------------
# Creating a server
# ---------------------------------------------------------------------------

class TestCreate:
    def test_a_usable_client_is_accepted_and_the_server_takes_its_identity_provider(self, h):
        r = _create(h)
        server = _server(r)
        assert r.status_code == 201
        assert server["auth_type"] == CC
        assert server["service_oauth_client_id"] == "oac-good"
        assert server["idp_id"] == "idp-t1"
        assert server["has_auth_token"] is False
        assert _row(h, server["id"]) == (CC, "oac-good", "idp-t1", None)
        detail = _server(h.client.get(f"{SERVERS}/{server['id']}", headers=h.headers("t1")))
        assert detail["service_oauth_client_id"] == "oac-good"
        listed = h.client.get(SERVERS, headers=h.headers("t1")).json()["servers"][server["id"]]
        assert listed["service_oauth_client_id"] == "oac-good"
        assert "terces" not in r.text and "enc::" not in r.text

    def test_the_same_identity_provider_named_explicitly_is_accepted(self, h):
        assert _create(h, idp_id="idp-t1").status_code == 201

    @pytest.mark.parametrize(
        "client, words",
        [
            ("oac-nobody", ("oac-nobody", "not found")),
            ("oac-t2", ("oac-t2", "not found")),
            ("oac-inactive", ("not active",)),
            ("oac-public", ("confidential",)),
            ("oac-pws", ("confidential",)),
            ("oac-no-secret", ("secret",)),
            ("oac-no-grant", ("client_credentials", "allowed grant")),
            ("oac-idp-no-cc", ("No grant IdP", "client credentials")),
            ("oac-idp-no-endpoint", ("Endpointless IdP", "token endpoint")),
            ("oac-idp-disabled", ("Disabled IdP", "disabled")),
        ],
    )
    def test_an_unusable_client_is_refused_and_nothing_is_saved(self, h, client, words):
        before = _count(h)
        r = _create(h, service_oauth_client_id=client)
        _refused(r, *words)
        assert r.json()["detail"]["code"] == "service_oauth_client_unusable"
        assert _count(h) == before

    def test_the_auth_type_without_a_client_is_refused(self, h):
        _refused(_create(h, service_oauth_client_id=...), "service_oauth_client_id", CC)
        _refused(_create(h, service_oauth_client_id=None), "service_oauth_client_id", CC)

    @pytest.mark.parametrize("auth_type", ["none", "bearer", "oauth"])
    def test_another_auth_type_refuses_a_client(self, h, auth_type):
        _refused(_create(h, auth_type=auth_type), "service_oauth_client_id", CC)

    def test_a_different_identity_provider_is_refused(self, h):
        _refused(_create(h, idp_id="idp-t1-b"), "idp-t1-b", "idp-t1")

    def test_a_static_token_is_refused_for_the_auth_type(self, h):
        r = _create(h, auth_token="static-token-value")
        assert r.status_code == 422, r.text
        assert "static-token-value" not in r.text

    def test_an_unknown_auth_type_is_refused(self, h):
        _refused(_create(h, auth_type="client_credentials", service_oauth_client_id=...), "auth_type")


# ---------------------------------------------------------------------------
# Updating a server
# ---------------------------------------------------------------------------

class TestUpdate:
    def _plain(self, h, **over):
        return _server(_create(h, auth_type="none", service_oauth_client_id=..., **over))["id"]

    def _service(self, h, client="oac-good"):
        return _server(_create(h, service_oauth_client_id=client))["id"]

    def test_switching_to_the_auth_type_takes_the_client_and_its_identity_provider(self, h):
        sid = self._plain(h)
        r = _update(h, sid, auth_type=CC, service_oauth_client_id="oac-b")
        assert r.status_code == 200, r.text
        assert _row(h, sid) == (CC, "oac-b", "idp-t1-b", None)
        assert r.json()["server"]["service_oauth_client_id"] == "oac-b"

    def test_switching_to_the_auth_type_without_a_client_is_refused(self, h):
        sid = self._plain(h)
        _refused(_update(h, sid, auth_type=CC), "service_oauth_client_id")
        assert _row(h, sid)[0] == "none"

    def test_switching_away_clears_the_client_and_the_held_token(self, h):
        sid = self._service(h)
        _hold_token(h, sid)
        r = _update(h, sid, auth_type="oauth")
        assert r.status_code == 200, r.text
        assert _row(h, sid)[:2] == ("oauth", None)
        assert r.json()["server"]["service_oauth_client_id"] is None
        assert not _token_held(h, sid)

    def test_switching_away_with_a_client_is_refused(self, h):
        sid = self._service(h)
        _refused(_update(h, sid, auth_type="none", service_oauth_client_id="oac-good"), "service_oauth_client_id")
        assert _row(h, sid)[:2] == (CC, "oac-good")

    def test_a_client_on_a_server_of_another_auth_type_is_refused(self, h):
        sid = self._plain(h)
        _refused(_update(h, sid, service_oauth_client_id="oac-good"), "service_oauth_client_id", CC)

    @pytest.mark.parametrize("client", ["oac-t2", "oac-inactive", "oac-public", "oac-no-grant", "oac-idp-no-cc"])
    def test_changing_to_an_unusable_client_is_refused_and_the_server_stays(self, h, client):
        sid = self._service(h)
        _hold_token(h, sid)
        r = _update(h, sid, service_oauth_client_id=client)
        assert r.status_code == 422, r.text
        assert _row(h, sid)[:3] == (CC, "oac-good", "idp-t1")
        assert _token_held(h, sid)

    def test_changing_the_client_drops_the_held_token_and_follows_its_identity_provider(self, h):
        sid = self._service(h)
        _hold_token(h, sid)
        r = _update(h, sid, service_oauth_client_id="oac-b")
        assert r.status_code == 200, r.text
        assert _row(h, sid)[:3] == (CC, "oac-b", "idp-t1-b")
        assert not _token_held(h, sid)

    def test_an_update_that_names_the_same_client_keeps_the_token(self, h):
        sid = self._service(h)
        _hold_token(h, sid)
        assert _update(h, sid, service_oauth_client_id="oac-good", name="renamed").status_code == 200
        assert _token_held(h, sid)

    def test_another_identity_provider_on_a_service_server_is_refused(self, h):
        sid = self._service(h)
        _refused(_update(h, sid, idp_id="idp-t1-b"), "idp-t1-b")
        assert _row(h, sid)[2] == "idp-t1"

    def test_clearing_the_client_of_a_service_server_is_refused(self, h):
        sid = self._service(h)
        _refused(_update(h, sid, service_oauth_client_id=None), "service_oauth_client_id")


# ---------------------------------------------------------------------------
# The client a server uses
# ---------------------------------------------------------------------------

class TestTheClientAServerUses:
    def _used(self, h, client="oac-good"):
        return _server(_create(h, service_oauth_client_id=client))

    @pytest.mark.parametrize("force", ["false", "true"])
    def test_it_cannot_be_deleted_and_the_refusal_names_the_servers(self, h, force):
        server = self._used(h)
        r = h.client.delete(f"{CLIENTS}/oac-good?force={force}", headers=h.headers("t1"))
        assert r.status_code == 409, r.text
        detail = r.json()["detail"]
        assert detail["code"] == "in_use"
        assert [row["id"] for row in detail["used_by"]["mcp_servers"]] == [server["id"]]
        assert server["name"] in detail["message"]
        with h.Factory() as s:
            assert s.get(OAuthAppClient, "oac-good") is not None

    def test_once_no_server_uses_it_it_can_be_deleted(self, h):
        server = self._used(h)
        assert _update(h, server["id"], auth_type="none").status_code == 200
        assert h.client.delete(f"{CLIENTS}/oac-good", headers=h.headers("t1")).status_code == 200

    @pytest.mark.parametrize(
        "change, words",
        [
            ({"is_active": False}, ("deactivate",)),
            ({"allowed_grant_types": ["authorization_code"]}, ("client_credentials",)),
            ({"client_secret": ""}, ("secret",)),
        ],
    )
    def test_it_cannot_be_made_unusable(self, h, change, words):
        server = self._used(h)
        r = h.client.patch(f"{CLIENTS}/oac-good", json=change, headers=h.headers("t1"))
        assert r.status_code == 409, r.text
        detail = r.json()["detail"]
        assert detail["code"] == "in_use" and server["name"] in detail["message"]
        for word in words:
            assert word in detail["message"], (word, detail["message"])
        with h.Factory() as s:
            row = s.get(OAuthAppClient, "oac-good")
            assert row.is_active and "client_credentials" in row.allowed_grant_types and row.has_secret()

    def test_a_change_that_keeps_it_usable_is_accepted(self, h):
        self._used(h)
        r = h.client.patch(
            f"{CLIENTS}/oac-good", json={"scopes": ["mcp.read"], "token_audience": "https://other.example"},
            headers=h.headers("t1"),
        )
        assert r.status_code == 200, r.text
        assert r.json()["token_audience"] == "https://other.example"


# ---------------------------------------------------------------------------
# OAuth App Clients and the grant
# ---------------------------------------------------------------------------

def _client_body(**over):
    return {
        "name": "service account", "app_type": "service", "idp_id": "idp-t1", "client_id": "svc-acct",
        "client_secret": "a-client-secret", "redirect_uri": "https://gw.example/cb", "scopes": ["mcp.read"],
        "client_type": "confidential", "supports_pkce": False, "allowed_grant_types": ["client_credentials"],
        **over,
    }


class TestAppClients:
    def test_a_confidential_client_with_the_grant_and_an_audience_is_created(self, h):
        r = h.client.post(CLIENTS, json=_client_body(token_audience="https://api.example/mcp"),
                          headers=h.headers("t1"))
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["allowed_grant_types"] == ["client_credentials"]
        assert body["token_audience"] == "https://api.example/mcp"
        assert "a-client-secret" not in r.text
        listed = h.client.get(CLIENTS, headers=h.headers("t1")).json()["clients"]
        assert {c["id"]: c["token_audience"] for c in listed}[body["id"]] == "https://api.example/mcp"

    def test_an_empty_audience_is_none(self, h):
        r = h.client.post(CLIENTS, json=_client_body(token_audience=""), headers=h.headers("t1"))
        assert r.status_code == 201, r.text
        assert r.json()["token_audience"] is None

    @pytest.mark.parametrize("audience", ["api.example", "/relative", "not a uri", "https://"])
    def test_an_audience_that_is_not_an_absolute_uri_is_refused(self, h, audience):
        r = h.client.post(CLIENTS, json=_client_body(token_audience=audience), headers=h.headers("t1"))
        assert r.status_code == 422, r.text
        assert "token_audience" in r.text

    @pytest.mark.parametrize(
        "over, word",
        [
            ({"client_type": "public", "client_secret": None}, "confidential"),
            ({"client_type": "public_with_secret"}, "confidential"),
            ({"client_secret": None}, "secret"),
        ],
    )
    def test_the_grant_needs_a_confidential_client_with_a_secret(self, h, over, word):
        r = h.client.post(CLIENTS, json=_client_body(**over), headers=h.headers("t1"))
        assert r.status_code == 400, r.text
        assert word in _message(r)

    def test_an_unknown_grant_is_refused(self, h):
        r = h.client.post(CLIENTS, json=_client_body(allowed_grant_types=["password"]), headers=h.headers("t1"))
        assert r.status_code == 422, r.text
        assert "password" in r.text

    def test_the_grant_cannot_be_added_to_a_public_client(self, h):
        r = h.client.patch(f"{CLIENTS}/oac-public", json={"allowed_grant_types": ["client_credentials"]},
                         headers=h.headers("t1"))
        assert r.status_code == 400, r.text
        assert "confidential" in _message(r)

    def test_the_audience_can_be_changed_and_cleared(self, h):
        r = h.client.patch(f"{CLIENTS}/oac-good-2", json={"token_audience": "urn:example:api"}, headers=h.headers("t1"))
        assert r.status_code == 200 and r.json()["token_audience"] == "urn:example:api", r.text
        r = h.client.patch(f"{CLIENTS}/oac-good-2", json={"token_audience": ""}, headers=h.headers("t1"))
        assert r.status_code == 200 and r.json()["token_audience"] is None, r.text


# ---------------------------------------------------------------------------
# What the gateway holds, said without the token
# ---------------------------------------------------------------------------

class TestServiceTokenStatus:
    def test_each_service_server_is_listed_with_its_token_status_and_no_token(self, h):
        held = _server(_create(h, name="held"))["id"]
        expired = _server(_create(h, name="expired", service_oauth_client_id="oac-good-2"))["id"]
        waiting = _server(_create(h, name="waiting", service_oauth_client_id="oac-b"))["id"]
        _server(_create(h, name="plain", auth_type="none", service_oauth_client_id=...))
        _hold_token(h, held)
        _hold_token(h, expired, client="oac-good-2", expires_in=-60)
        r = h.client.get(SERVICE_TOKENS, headers=h.headers("t1"))
        assert r.status_code == 200, r.text
        assert SEALED_TOKEN not in r.text and "encrypted" not in r.text
        rows = {row["mcp_server_id"]: row for row in r.json()["service_tokens"]}
        assert set(rows) == {held, expired, waiting}
        assert rows[held]["status"] == "active" and rows[held]["mcp_server_name"] == "held"
        assert rows[held]["oauth_client_id"] == "oac-good" and rows[held]["oauth_client_name"] == "client oac-good"
        assert rows[held]["scope"] == "mcp.read mcp.write" and rows[held]["token_type"] == "Bearer"
        assert rows[held]["expires_at"] and rows[held]["obtained_at"]
        assert rows[expired]["status"] == "expired"
        assert rows[waiting]["status"] == "not_obtained" and rows[waiting]["expires_at"] is None
        assert rows[waiting]["oauth_client_id"] == "oac-b"

    def test_another_tenants_servers_are_not_listed(self, h):
        sid = _server(_create(h, "t2", service_oauth_client_id="oac-t2"))["id"]
        _hold_token(h, sid, client="oac-t2", tenant="t2")
        r = h.client.get(SERVICE_TOKENS, headers=h.headers("t1"))
        assert sid not in r.text
        r = h.client.get(SERVICE_TOKENS, headers=h.headers("t2"))
        assert [row["mcp_server_id"] for row in r.json()["service_tokens"]] == [sid]
