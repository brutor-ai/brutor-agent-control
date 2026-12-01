# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Service accounts and their tokens, and an identity provider's initial access
tokens, are paged lists. `GET /v1/admin/service-accounts` read the first 500
accounts; an account's detail carried its newest 200 tokens and a provider's
DCR settings its newest 200 initial access tokens, each saying nothing of the
rest. Now the account list takes `limit` and `offset` and answers the `total`;
the tokens are their own paged lists (`GET .../service-accounts/{id}/tokens`,
`GET .../idps/{idp_id}/dcr/initial-access-tokens`), and neither the detail
nor the settings carry a cut list. Out-of-range values are a 422. SQLite, and
Postgres with `BRUTOR_PG_TESTS=1`.
"""

from __future__ import annotations

import pytest

from tests.page_walk import refuses_out_of_range, walk

SA = "/v1/admin/service-accounts"
DCR = "/v1/admin/idps/idp-1/dcr"


@pytest.fixture()
def h():
    from app.api.v1.endpoints.admin.service_accounts import create_service_account_router
    from app.api.v1.endpoints.auth.dcr_admin import create_dcr_admin_router
    from app.database.models.idp_server import IdPServer
    from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

    for url in throwaway_pg_database("srvpage3_token_pages"):
        harness = build_admin_harness(
            [create_service_account_router(), create_dcr_admin_router()], database_url=url
        )
        harness.seed(lambda s: s.add(IdPServer(
            id="idp-1", tenant_id="t1", name="idp-1", issuer="https://idp-1.example.invalid",
            type="oidc_discoverable", protocol="oidc", enabled=True, dcr_mode="initial_access_token",
        )))
        yield harness
        harness.close()


def _account(h, name, tenant="t1"):
    r = h.client.post(SA, headers=h.headers(tenant), json={"name": name, "permissions": ["admin:user:read"]})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_every_service_account_is_reachable_page_by_page(h):
    ids = {_account(h, f"bot-{i}") for i in range(5)}
    _account(h, "other-bot", tenant="t2")
    keys, total = walk(h.client, SA, h.headers("t1"), items="service_accounts", limit=2)
    assert total == 5 and set(keys) == ids
    body = h.client.get(SA, headers=h.headers("t1")).json()
    assert (body["limit"], body["offset"]) == (100, 0) and body["not_grantable"]
    refuses_out_of_range(h.client, SA, h.headers("t1"), max_limit=500)


def test_every_token_of_an_account_is_reachable_page_by_page(h):
    account = _account(h, "ci-bot")
    issued = set()
    for i in range(5):
        r = h.client.post(f"{SA}/{account}/tokens", headers=h.headers("t1"), json={"name": f"deploy-{i}"})
        assert r.status_code == 201, r.text
        issued.add(r.json()["id"])
    keys, total = walk(h.client, f"{SA}/{account}/tokens", h.headers("t1"), items="tokens", limit=2)
    assert total == 5 and set(keys) == issued
    detail = h.client.get(f"{SA}/{account}", headers=h.headers("t1")).json()
    assert "tokens" not in detail, "the detail carries no cut list of tokens"
    refuses_out_of_range(h.client, f"{SA}/{account}/tokens", h.headers("t1"), max_limit=500)
    other = h.client.get(f"{SA}/{account}/tokens", headers=h.headers("t2"))
    assert other.status_code == 404


def test_every_initial_access_token_is_reachable_page_by_page(h):
    issued = set()
    for i in range(5):
        r = h.client.post(f"{DCR}/initial-access-tokens", headers=h.headers("t1"), json={"label": f"t-{i}"})
        assert r.status_code == 201, r.text
        issued.add(r.json()["id"])
    keys, total = walk(h.client, f"{DCR}/initial-access-tokens", h.headers("t1"), items="tokens", limit=2)
    assert total == 5 and set(keys) == issued
    settings = h.client.get(DCR, headers=h.headers("t1")).json()
    assert "initial_access_tokens" not in settings, "the settings carry no cut list of tokens"
    refuses_out_of_range(h.client, f"{DCR}/initial-access-tokens", h.headers("t1"), max_limit=500)
    assert h.client.get(f"{DCR}/initial-access-tokens", headers=h.headers("t2")).status_code == 404
