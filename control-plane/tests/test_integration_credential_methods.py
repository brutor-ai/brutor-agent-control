# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The three ways a partner authenticates, and their ceilings.

* The CHECKs of `integration_credentials`, on a database the migrations
  installed: the shared `row` cases (a 90-day secret accepted, a 91-day one
  refused, 365 days for a binding, never an expiry at creation), and each
  method's fields and only those.
* The ceilings the admin routes hold before the database does: a 91-day secret
  refused, a rotation overlap that holds and then ends.
* The partner token verifier (`app/services/integrations/oidc_auth.py`)
  beyond the shared cases: the issuer's keys and their cache, a key's stated
  algorithm and use, an issuer's lower lifetime ceiling, a token from the
  future, another tenant's issuer.
"""

from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import IntegrityError

from tests.admin_endpoint_harness import throwaway_installed_pg_database, throwaway_pg_database
from tests.integration_partner_world import CASES, TENANT, detail, parse_time, partner_harness, sign_token

ROW_CASES = [c for c in CASES["auth_cases"] if "row" in c]


@pytest.fixture(scope="module")
def installed():
    """A database the migrations installed, with the tenant, the source and
    the identity providers the rows name."""
    for url in throwaway_installed_pg_database("pc_p7k3_checks"):
        if url is None:
            yield None
            return
        engine = create_engine(url, future=True)
        from sqlalchemy.orm import Session

        from app.database.models.idp_server import IdPServer
        from app.database.models.integration_source import IntegrationSource
        from app.database.models.tenant import Tenant

        with Session(engine) as s:
            s.add(Tenant(id="default-k3", name="default-k3", display_name="D", organization_name="D",
                         primary_contact_email="a@d.example", is_active=True, is_default=False, is_trial=False,
                         suspended=False, billing_plan="self_hosted", features={}))
            s.flush()
            s.add(IntegrationSource(tenant_id="default-k3", source_name="acme-sec", updated_by="admin",
                                    allowed_kinds=["other"]))
            s.add(IdPServer(id="idp-partner-oidc", tenant_id="default-k3", name="oidc",
                            issuer="https://issuer.partner.example", type="manual", protocol="oidc",
                            workload_kind="generic_oidc", jwks_uri="https://issuer.partner.example/jwks"))
            s.add(IdPServer(id="idp-partner-spiffe", tenant_id="default-k3", name="spiffe",
                            issuer="spiffe://partner.example", type="manual", protocol="oidc",
                            workload_kind="spiffe", spiffe_trust_domain="partner.example",
                            jwks_uri="https://partner.example/jwks"))
            s.commit()
        yield engine
        engine.dispose()


def _insert(engine, row):
    columns = dict(row, tenant_id="default-k3")
    names = ", ".join(columns)
    marks = ", ".join(f":{k}" for k in columns)
    values = {k: (parse_time(v) if k.endswith("_at") and isinstance(v, str) else v) for k, v in columns.items()}
    with engine.begin() as c:
        c.execute(text("DELETE FROM integration_credentials"))
        c.execute(text(f"INSERT INTO integration_credentials ({names}) VALUES ({marks})"), values)


@pytest.mark.parametrize("case", ROW_CASES, ids=[c["name"] for c in ROW_CASES])
def test_the_window_check(installed, case):
    if installed is None:
        pytest.skip("the CHECKs are Postgres DDL: set BRUTOR_PG_TESTS=1 (Postgres)")
    if case["expect"]["insert"] == "accepted":
        _insert(installed, case["row"])
        return
    with pytest.raises(IntegrityError) as refused:
        _insert(installed, case["row"])
    assert case["expect"]["constraint"] in str(refused.value)


SECRET_ROW = next(c for c in ROW_CASES if c["name"] == "a_90_day_secret_row_is_accepted_by_the_check")["row"]
OIDC_ROW = next(c for c in ROW_CASES if c["name"] == "a_365_day_oidc_row_is_accepted_by_the_check")["row"]


@pytest.mark.parametrize("change,constraint", [
    ({"oidc_subject": "s"}, "ck_integration_credentials_method_fields"),
    ({"key_hash": None}, "ck_integration_credentials_method_fields"),
    ({"mtls_spiffe_id": "spiffe://partner.example/x"}, "ck_integration_credentials_method_fields"),
    ({"previous_key_hash": "ab" * 32}, "ck_integration_credentials_overlap"),
    ({"suspended_at": "2026-11-23T12:00:00Z"}, "ck_integration_credentials_suspension"),
    ({"suspended_reason": "bored", "suspended_at": "2026-11-23T12:00:00Z"}, "ck_integration_credentials_suspension"),
    ({"auth_method": "password"}, "ck_integration_credentials_method"),
    ({"source_name": "Acme"}, "ck_integration_credentials_source_name"),
])
def test_each_method_holds_its_own_fields_only(installed, change, constraint):
    if installed is None:
        pytest.skip("the CHECKs are Postgres DDL: set BRUTOR_PG_TESTS=1 (Postgres)")
    row = dict(SECRET_ROW, **change)
    with pytest.raises(IntegrityError) as refused:
        _insert(installed, row)
    assert constraint in str(refused.value) or "fk_integration_credentials_source" in str(refused.value)


def test_an_oidc_row_without_its_audience_is_refused(installed):
    if installed is None:
        pytest.skip("the CHECKs are Postgres DDL: set BRUTOR_PG_TESTS=1 (Postgres)")
    with pytest.raises(IntegrityError) as refused:
        _insert(installed, dict(OIDC_ROW, oidc_audience=None))
    assert "ck_integration_credentials_method_fields" in str(refused.value)


# ---------------------------------------------------------------------------
# The ceilings at the routes
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def harness():
    for url in throwaway_pg_database("pc_p7k3_methods"):
        with partner_harness(url) as h:
            yield h


ADMIN_PRIOR = CASES["admin_route_cases"][0]["prior"]
BASE = "/v1/admin/integration-credentials"


def _fresh(h, clock="2026-11-23T12:00:00Z"):
    h.reset(clock)
    h.seed_world({"idp_servers": [
        {"id": "idp-partner-oidc", "kind": "jwt", "issuer": "https://issuer.partner.example", "jwks": "available",
         "algorithms": ["ES256", "RS256"]},
        {"id": "idp-partner-spiffe", "kind": "spiffe", "trust_domain": "partner.example"},
    ]})
    for source in ADMIN_PRIOR["sources"]:
        h.seed_source(source)


def test_a_secret_of_91_days_is_refused_at_the_route(harness):
    _fresh(harness)
    at_ceiling = (harness.clock.at + timedelta(days=90)).isoformat()
    over = (harness.clock.at + timedelta(days=90, seconds=1)).isoformat()
    ok = harness.client.post(BASE, json={"name": "a", "source_name": "acme-sec", "auth_method": "secret",
                                         "expires_at": at_ceiling}, headers=harness.h.headers(TENANT))
    assert ok.status_code == 201
    refused = harness.client.post(BASE, json={"name": "b", "source_name": "acme-sec", "auth_method": "secret",
                                              "expires_at": over}, headers=harness.h.headers(TENANT))
    assert refused.status_code == 422 and detail(refused)["code"] == "integration_expiry_invalid"


def test_a_naive_expiry_is_refused(harness):
    _fresh(harness)
    response = harness.client.post(BASE, json={"name": "n", "source_name": "acme-sec", "auth_method": "secret",
                                               "expires_at": "2026-12-01T00:00:00"}, headers=harness.h.headers(TENANT))
    assert response.status_code == 422


def test_a_rotation_overlap_holds_and_then_ends(harness):
    h = harness
    _fresh(h)
    created = h.client.post(BASE, json={"name": "rot", "source_name": "acme-sec", "auth_method": "secret"},
                            headers=h.h.headers(TENANT)).json()
    old = created["secret"]
    rotated = h.client.post(f"{BASE}/{created['id']}/rotate", json={"overlap_hours": 2},
                            headers=h.h.headers(TENANT)).json()
    new = rotated["secret"]
    assert new != old

    def post(secret, external_id):
        return h.client.post("/v1/integrations/findings", json={
            "external_id": external_id, "ai_system_id": "rg-none", "kind": "other", "severity": "info",
            "title": "t"}, headers={"Authorization": f"Bearer {secret}", "X-Tenant-ID": TENANT})

    # Inside the overlap both secrets authenticate (the payload is then refused for its target).
    assert post(old, "r-1").status_code == 422
    assert post(new, "r-2").status_code == 422
    h.clock.at += timedelta(hours=2)
    assert post(old, "r-3").status_code == 401
    assert post(new, "r-4").status_code == 422


def test_a_second_rotation_ends_the_first_overlap(harness):
    h = harness
    _fresh(h)
    created = h.client.post(BASE, json={"name": "rot2", "source_name": "acme-sec", "auth_method": "secret"},
                            headers=h.h.headers(TENANT)).json()
    first = created["secret"]
    h.client.post(f"{BASE}/{created['id']}/rotate", json={"overlap_hours": 24}, headers=h.h.headers(TENANT))
    h.client.post(f"{BASE}/{created['id']}/rotate", json={"overlap_hours": 24}, headers=h.h.headers(TENANT))
    response = h.client.post("/v1/integrations/findings", json={}, headers={
        "Authorization": f"Bearer {first}", "X-Tenant-ID": TENANT})
    assert response.status_code == 401


# ---------------------------------------------------------------------------
# The partner token verifier
# ---------------------------------------------------------------------------

GOOD = next(c for c in CASES["auth_cases"] if c["name"] == "oidc_a_good_token_is_accepted")


def _token_case(h, **claims):
    case = copy.deepcopy(GOOD)
    h.reset(case["clock"])
    h.seed_world(case["world"])
    case["request"]["token"]["claims"].update(claims)
    return case


def _post(h, case, external_id="acme-0001"):
    request = copy.deepcopy(case["request"])
    request["body"]["external_id"] = external_id
    return h.post_public(request)


def test_a_token_issued_in_the_future_is_refused(harness):
    t = int(parse_time(GOOD["clock"]).timestamp())
    case = _token_case(harness, iat=t + 61, nbf=t, exp=t + 600)
    assert _post(harness, case).status_code == 401


def test_a_token_without_iat_or_with_no_lifetime_is_refused(harness):
    t = int(parse_time(GOOD["clock"]).timestamp())
    case = _token_case(harness)
    del case["request"]["token"]["claims"]["iat"]
    assert _post(harness, case).status_code == 401
    case = _token_case(harness, iat=t, exp=t)
    assert _post(harness, case, "acme-0002").status_code == 401


def test_an_issuers_lower_lifetime_ceiling_holds(harness):
    from app.database.models.idp_server import IdPServer

    t = int(parse_time(GOOD["clock"]).timestamp())
    case = _token_case(harness, iat=t - 10, nbf=t - 10, exp=t + 590)

    def lower(s):
        s.query(IdPServer).filter(IdPServer.id == "idp-partner-oidc").update({"max_token_lifetime_s": 300})

    harness.h.seed(lower)
    assert _post(harness, case).status_code == 401


def test_a_key_for_encryption_or_of_another_algorithm_is_not_used(harness, monkeypatch):
    from app.services.integrations import oidc_auth
    from tests import integration_partner_world as world

    case = _token_case(harness)

    def keys(uri):
        document = world.jwks(["ES256"])
        document["keys"][0]["use"] = "enc"
        return document

    monkeypatch.setattr(oidc_auth.JWKS, "fetch", keys)
    assert _post(harness, case).status_code == 401
    oidc_auth.JWKS.forget()

    def other_alg(uri):
        document = world.jwks(["ES256"])
        document["keys"][0]["alg"] = "ES384"
        return document

    monkeypatch.setattr(oidc_auth.JWKS, "fetch", other_alg)
    assert _post(harness, case, "acme-0002").status_code == 401


def test_a_key_that_states_no_algorithm_verifies_its_own_key_type(harness, monkeypatch):
    from app.services.integrations import oidc_auth
    from tests import integration_partner_world as world

    case = _token_case(harness)

    def keys(uri):
        document = world.jwks(["ES256"])
        del document["keys"][0]["alg"]
        return document

    monkeypatch.setattr(oidc_auth.JWKS, "fetch", keys)
    assert _post(harness, case).status_code == 201


def test_the_keys_are_cached_and_an_unknown_key_id_refetches_at_most_every_30_seconds(harness, monkeypatch):
    from app.services.integrations import oidc_auth
    from tests import integration_partner_world as world

    calls = []

    def keys(uri):
        calls.append(uri)
        return world.jwks(["ES256"])

    monkeypatch.setattr(oidc_auth.JWKS, "fetch", keys)
    clock = [5000.0]
    monkeypatch.setattr(oidc_auth.time, "monotonic", lambda: clock[0])
    case = _token_case(harness)
    oidc_auth.JWKS.forget()
    assert _post(harness, case, "c-1").status_code == 201
    case["request"]["token"]["claims"]["jti"] = "jti-0002"
    assert _post(harness, case, "c-2").status_code == 201
    assert len(calls) == 1
    unknown = copy.deepcopy(case)
    unknown["request"]["token"]["header"]["kid"] = "rotated-k9"
    unknown["request"]["token"]["claims"]["jti"] = "jti-0003"
    assert _post(harness, unknown, "c-3").status_code == 401
    assert len(calls) == 2
    unknown["request"]["token"]["claims"]["jti"] = "jti-0004"
    assert _post(harness, unknown, "c-4").status_code == 401
    assert len(calls) == 2
    clock[0] += 31
    unknown["request"]["token"]["claims"]["jti"] = "jti-0005"
    assert _post(harness, unknown, "c-5").status_code == 401
    assert len(calls) == 3


def test_an_unavailable_issuer_is_never_cached_and_never_an_accept(harness, monkeypatch):
    from app.services.integrations import oidc_auth
    from tests import integration_partner_world as world

    state = {"up": False}

    def keys(uri):
        if not state["up"]:
            raise oidc_auth.IssuerUnavailable("down")
        return world.jwks(["ES256"])

    monkeypatch.setattr(oidc_auth.JWKS, "fetch", keys)
    case = _token_case(harness)
    oidc_auth.JWKS.forget()
    down = _post(harness, case)
    assert down.status_code == 503 and down.headers["retry-after"] == "30"
    state["up"] = True
    assert _post(harness, case).status_code == 201


def test_another_tenants_issuer_is_no_candidate(harness):
    from app.database.models.idp_server import IdPServer
    from app.database.models.integration_credential import IntegrationCredential

    case = _token_case(harness)

    def move(s):
        s.query(IntegrationCredential).filter(IntegrationCredential.auth_method == "oidc").delete()
        s.query(IdPServer).filter(IdPServer.id == "idp-partner-oidc").update({"tenant_id": "t1"})

    harness.h.seed(move)
    assert _post(harness, case).status_code == 401


def test_the_jwks_is_fetched_through_the_outbound_policy(monkeypatch):
    """The JWKS URI is an administrator's: it is fetched by the outbound
    policy's client, without following redirects, and a failure or a bad
    document is `IssuerUnavailable`, never keys."""
    import contextlib

    import httpx

    from app.services.integrations import oidc_auth as module

    fetch = module._fetch_jwks
    seen = {}
    answers = iter([
        httpx.Response(200, json={"keys": [{"kty": "EC"}]}),
        httpx.Response(500),
        httpx.Response(200, content=b"not json"),
        httpx.Response(200, json={"no": "keys"}),
    ])

    class Client:
        def get(self, uri, headers=None):
            seen["uri"] = uri
            return next(answers)

    @contextlib.contextmanager
    def outbound_client(**kwargs):
        seen.update(kwargs)
        yield Client()

    import app.services.outbound_http as outbound_http

    monkeypatch.setattr(outbound_http, "outbound_client", outbound_client)
    assert module.JWKS.fetch is fetch or module.JWKS.fetch.__name__ == "fetch"
    assert fetch("https://issuer.example/jwks") == {"keys": [{"kty": "EC"}]}
    assert seen["follow_redirects"] is False and seen["uri"] == "https://issuer.example/jwks"
    for _ in range(3):
        with pytest.raises(module.IssuerUnavailable):
            fetch("https://issuer.example/jwks")


def test_only_asymmetric_algorithms_are_accepted():
    from app.services.integrations import oidc_auth

    assert set(oidc_auth.ALGORITHMS) == {"RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "EdDSA"}
    assert not any(a.startswith("HS") or a == "none" for a in oidc_auth.ALGORITHMS)
    assert not oidc_auth._key_accepts({"kty": "oct", "k": "x"}, "RS256")


def test_a_token_is_never_logged(harness, caplog):
    case = _token_case(harness)
    token = sign_token(case["request"]["token"])
    with caplog.at_level("DEBUG"):
        _post(harness, case)
    assert token not in caplog.text
