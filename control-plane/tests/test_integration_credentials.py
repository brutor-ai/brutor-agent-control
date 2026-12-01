# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The integration credential and source admin routes, held against the shared
`admin_route_cases`, and what the cases leave to the route: permissions, the
tenant, the secret shown once and never again, the audit trail.
"""

from __future__ import annotations

import hashlib
import re

import pytest

from app.core.admin_user.permissions import Permission
from tests.admin_endpoint_harness import throwaway_pg_database
from tests.integration_partner_world import CASES, TENANT, detail, iso, parse_time, partner_harness

BASE = "/v1/admin/integration-credentials"
SOURCES = "/v1/admin/integration-sources"


@pytest.fixture(scope="module")
def harness():
    for url in throwaway_pg_database("pc_p7k3_credentials"):
        with partner_harness(url) as h:
            yield h


def _seed_prior(h, prior):
    h.seed_world({"idp_servers": prior.get("idp_servers", [])})
    for source in prior.get("sources", []):
        h.seed_source(source)
    h.seed_credentials(prior.get("credentials", []))


def _admin_actions(h):
    return [a.action for a in h.audit() if a.action.startswith("integration_")]


ROUTE_CASES = CASES["admin_route_cases"]


@pytest.mark.parametrize("case", ROUTE_CASES, ids=[c["name"] for c in ROUTE_CASES])
def test_admin_route_cases(harness, case):
    from app.database.models.integration_source import IntegrationSource

    h = harness
    h.reset(case["clock"])
    _seed_prior(h, case["prior"])
    method, path = case["request"]["route"].split(" ", 1)
    response = h.client.request(method, path, json=case["request"]["body"], headers=h.h.headers(TENANT))
    expect = case["expect"]
    assert response.status_code == expect["status"], response.text[:600]
    if "code" in expect:
        assert detail(response)["code"] == expect["code"], response.text
    if "field" in expect:
        assert detail(response)["field"] == expect["field"], response.text
    body = response.json() if response.content else {}
    for name in ("expires_at", "previous_key_expires_at", "rotated_at", "suspended_at"):
        if name in expect:
            assert iso(parse_time(body[name])) == expect[name], (name, body[name])
    if "suspended_reason" in expect:
        assert body["suspended_reason"] == expect["suspended_reason"]
    if "oidc_audience" in expect:
        assert body["oidc_audience"] == expect["oidc_audience"]
    if "secret_pattern" in expect:
        assert re.fullmatch(expect["secret_pattern"], body["secret"]), body["secret"][:12]
        credential = h.credential(body["id"])
        assert credential.key_hash == hashlib.sha256(body["secret"].encode()).hexdigest()
    if "key_prefix_length" in expect:
        assert len(body["key_prefix"]) == expect["key_prefix_length"]
        assert body["secret"].startswith(body["key_prefix"])
    if "source_created" in expect:
        s = h.session()
        try:
            row = s.query(IntegrationSource).filter(
                IntegrationSource.tenant_id == TENANT,
                IntegrationSource.source_name == expect["source_created"]["source_name"],
            ).one()
            for name, value in expect["source_created"].items():
                assert getattr(row, name) == value, (name, getattr(row, name), value)
        finally:
            s.close()
    if "audit" in expect:
        assert _admin_actions(h) == expect["audit"]
    elif expect["status"] >= 400:
        assert _admin_actions(h) == []


# ---------------------------------------------------------------------------
# What the cases leave to the routes
# ---------------------------------------------------------------------------

PRIOR = ROUTE_CASES[0]["prior"]


def _fresh(h):
    h.reset("2026-11-23T12:00:00Z")
    _seed_prior(h, PRIOR)


def test_the_secret_is_shown_once_and_never_again(harness):
    h = harness
    _fresh(h)
    created = h.client.post(BASE, json={"name": "once", "source_name": "acme-sec", "auth_method": "secret"},
                            headers=h.h.headers(TENANT))
    assert created.status_code == 201
    secret = created.json()["secret"]
    listed = h.client.get(BASE, headers=h.h.headers(TENANT))
    assert listed.status_code == 200
    assert secret not in listed.text
    assert "key_hash" not in listed.text and hashlib.sha256(secret.encode()).hexdigest() not in listed.text
    for record in h.audit():
        assert secret not in str(record.details)
        assert hashlib.sha256(secret.encode()).hexdigest() not in str(record.details)


def test_the_list_says_each_credentials_state(harness):
    h = harness
    _fresh(h)
    states = {c["id"]: c["state"] for c in h.client.get(BASE, headers=h.h.headers(TENANT)).json()["credentials"]}
    assert set(states.values()) <= {"active", "expiring", "expired", "suspended", "revoked"}
    assert states["int-01JTESTSEC0000000000000000"] == "active"


def test_read_only_reads_and_does_not_manage(harness):
    h = harness
    _fresh(h)
    reader = h.h.limited_headers(TENANT, [Permission.INTEGRATION_CREDENTIALS_READ])
    assert h.client.get(BASE, headers=reader).status_code == 200
    assert h.client.get(SOURCES, headers=reader).status_code == 200
    refused = h.client.post(BASE, json={"name": "x", "source_name": "acme-sec", "auth_method": "secret"},
                            headers=reader)
    assert refused.status_code == 403
    assert h.client.patch(f"{SOURCES}/acme-sec", json={"max_severity": "critical"}, headers=reader).status_code == 403
    nobody = h.h.limited_headers(TENANT, [Permission.PROXY_LOGS_READ])
    assert h.client.get(BASE, headers=nobody).status_code == 403
    assert h.client.get(SOURCES, headers=nobody).status_code == 403


def test_the_read_only_role_holds_read_and_not_manage():
    from app.constants.tenant import TenantDefaultRole
    from app.core.admin_user.permissions import PERMISSION_READ_ONLY
    from app.services.tenant.tenant_provisioning import TenantProvisioner

    from app.core.logging_system import BrutorLogger

    roles = TenantProvisioner(logger=BrutorLogger("test")).get_default_tenant_roles()
    read_only = roles[TenantDefaultRole.READ_ONLY_USER.value]["permissions"]
    assert Permission.INTEGRATION_CREDENTIALS_READ.value in read_only
    assert Permission.INTEGRATION_CREDENTIALS_MANAGE.value not in read_only
    assert PERMISSION_READ_ONLY[Permission.INTEGRATION_CREDENTIALS_READ] is True
    assert PERMISSION_READ_ONLY[Permission.INTEGRATION_CREDENTIALS_MANAGE] is False


def test_another_tenants_administrator_finds_nothing(harness):
    h = harness
    _fresh(h)
    other = h.h.headers("t1")
    assert h.client.get(BASE, headers=other).json()["credentials"] == []
    response = h.client.post(f"{BASE}/int-01JTESTSEC0000000000000000/rotate", json={}, headers=other)
    assert response.status_code == 404
    assert h.client.patch(f"{SOURCES}/acme-sec", json={"max_severity": "critical"}, headers=other).status_code == 404


def test_a_method_takes_only_its_own_fields(harness):
    h = harness
    _fresh(h)
    response = h.client.post(BASE, json={"name": "mix", "source_name": "acme-sec", "auth_method": "secret",
                                         "oidc_subject": "s"}, headers=h.h.headers(TENANT))
    assert response.status_code == 422
    assert detail(response)["code"] == "integration_auth_method_invalid"
    assert detail(response)["field"] == "oidc_subject"
    response = h.client.post(BASE, json={"name": "nosub", "source_name": "acme-sec", "auth_method": "oidc",
                                         "oidc_idp_server_id": "idp-partner-oidc"}, headers=h.h.headers(TENANT))
    assert response.status_code == 422 and detail(response)["field"] == "oidc_subject"


def test_an_mtls_id_must_name_a_workload_in_the_trust_domain(harness):
    h = harness
    _fresh(h)
    for spiffe in ("spiffe://partner.example", "spiffe://partner.example/a/../b", "not-a-spiffe-id"):
        response = h.client.post(BASE, json={"name": f"m-{len(spiffe)}", "source_name": "acme-sec",
                                             "auth_method": "mtls", "mtls_idp_server_id": "idp-partner-spiffe",
                                             "mtls_spiffe_id": spiffe}, headers=h.h.headers(TENANT))
        assert response.status_code == 422 and detail(response)["code"] == "integration_spiffe_id_invalid"


def test_a_secret_is_rotated_and_a_binding_renewed_not_the_other_way(harness):
    h = harness
    _fresh(h)
    response = h.client.post(f"{BASE}/int-01JTESTSEC0000000000000000/renew", json={}, headers=h.h.headers(TENANT))
    assert response.status_code == 409 and detail(response)["code"] == "integration_credential_not_renewable"


def test_a_revoked_credential_is_neither_rotated_nor_renewed(harness):
    h = harness
    _fresh(h)
    assert h.client.delete(f"{BASE}/int-01JTESTSEC0000000000000000", headers=h.h.headers(TENANT)).status_code == 204
    response = h.client.post(f"{BASE}/int-01JTESTSEC0000000000000000/rotate", json={}, headers=h.h.headers(TENANT))
    assert response.status_code == 409 and detail(response)["code"] == "integration_credential_not_active"
    assert h.client.delete(f"{BASE}/int-01JTESTWKD0000000000000000", headers=h.h.headers(TENANT)).status_code == 204
    response = h.client.post(f"{BASE}/int-01JTESTWKD0000000000000000/renew", json={}, headers=h.h.headers(TENANT))
    assert response.status_code == 409 and detail(response)["code"] == "integration_credential_not_active"
    listed = {c["id"]: c for c in h.client.get(BASE, headers=h.h.headers(TENANT)).json()["credentials"]}
    assert listed["int-01JTESTSEC0000000000000000"]["state"] == "revoked"
    assert listed["int-01JTESTSEC0000000000000000"]["revoked_by"] == "admin_default"


def test_reinstating_needs_a_reason_and_records_it(harness):
    h = harness
    _fresh(h)
    from datetime import datetime, timezone

    def suspend(s):
        from app.database.models.integration_credential import IntegrationCredential

        row = s.query(IntegrationCredential).filter(IntegrationCredential.id == "int-01JTESTSEC0000000000000000").one()
        row.suspended_at = datetime(2026, 11, 23, 11, 0, tzinfo=timezone.utc)
        row.suspended_reason = "rate_abuse"

    h.h.seed(suspend)
    url = f"{BASE}/int-01JTESTSEC0000000000000000/reinstate"
    assert h.client.post(url, json={}, headers=h.h.headers(TENANT)).status_code == 422
    assert h.client.post(url, json={"reason": ""}, headers=h.h.headers(TENANT)).status_code == 422
    response = h.client.post(url, json={"reason": "partner fixed its retry loop"}, headers=h.h.headers(TENANT))
    assert response.status_code == 200 and response.json()["state"] == "active"
    entry = [a for a in h.audit() if a.action == "integration_credential.reinstate"][-1]
    assert entry.details["reason"] == "partner fixed its retry loop"


SEC = "int-01JTESTSEC0000000000000000"
WKD = "int-01JTESTWKD0000000000000000"


def test_an_administrator_suspends_with_a_reason_and_it_is_audited(harness):
    h = harness
    _fresh(h)
    url = f"{BASE}/{SEC}/suspend"
    assert h.client.post(url, json={}, headers=h.h.headers(TENANT)).status_code == 422
    assert h.client.post(url, json={"reason": ""}, headers=h.h.headers(TENANT)).status_code == 422
    assert h.client.post(url, json={"reason": "x", "suspended_reason": "rate_abuse"},
                         headers=h.h.headers(TENANT)).status_code == 422
    assert [a for a in h.audit() if a.action == "integration_credential.suspend"] == []
    response = h.client.post(url, json={"reason": "leaked in a ticket"}, headers=h.h.headers(TENANT))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["state"] == "suspended"
    assert body["suspended_reason"] == "administrator"
    assert iso(parse_time(body["suspended_at"])) == "2026-11-23T12:00:00Z"
    assert "secret" not in body and "key_hash" not in body
    entry = [a for a in h.audit() if a.action == "integration_credential.suspend"][-1]
    assert entry.details["reason"] == "leaked in a ticket"
    assert entry.details["suspended_reason"] == "administrator"
    assert entry.resource_id == SEC
    listed = {c["id"]: c for c in h.client.get(BASE, headers=h.h.headers(TENANT)).json()["credentials"]}
    assert listed[SEC]["state"] == "suspended"


def test_a_suspended_credential_is_not_suspended_twice_and_keeps_its_first_reason(harness):
    h = harness
    _fresh(h)
    from datetime import datetime, timezone

    def by_abuse(s):
        from app.database.models.integration_credential import IntegrationCredential

        row = s.query(IntegrationCredential).filter(IntegrationCredential.id == SEC).one()
        row.suspended_at = datetime(2026, 11, 23, 11, 0, tzinfo=timezone.utc)
        row.suspended_reason = "rejected_abuse"

    h.h.seed(by_abuse)
    response = h.client.post(f"{BASE}/{SEC}/suspend", json={"reason": "again"}, headers=h.h.headers(TENANT))
    assert response.status_code == 409
    assert detail(response)["code"] == "integration_credential_already_suspended"
    assert h.credential(SEC).suspended_reason == "rejected_abuse"
    assert [a for a in h.audit() if a.action == "integration_credential.suspend"] == []


def test_a_revoked_credential_is_not_suspended(harness):
    h = harness
    _fresh(h)
    assert h.client.delete(f"{BASE}/{WKD}", headers=h.h.headers(TENANT)).status_code == 204
    response = h.client.post(f"{BASE}/{WKD}/suspend", json={"reason": "x"}, headers=h.h.headers(TENANT))
    assert response.status_code == 409 and detail(response)["code"] == "integration_credential_not_active"


def test_suspending_needs_manage_and_the_tenant(harness):
    h = harness
    _fresh(h)
    url = f"{BASE}/{SEC}/suspend"
    reader = h.h.limited_headers(TENANT, [Permission.INTEGRATION_CREDENTIALS_READ])
    assert h.client.post(url, json={"reason": "x"}, headers=reader).status_code == 403
    assert h.client.post(url, json={"reason": "x"}, headers=h.h.headers("t1")).status_code == 404
    assert h.credential(SEC).suspended_at is None
    manager = h.h.limited_headers(TENANT, [Permission.INTEGRATION_CREDENTIALS_MANAGE])
    assert h.client.post(url, json={"reason": "x"}, headers=manager).status_code == 200


def test_suspend_then_reinstate_round_trip(harness):
    h = harness
    _fresh(h)
    assert h.client.post(f"{BASE}/{SEC}/suspend", json={"reason": "x"}, headers=h.h.headers(TENANT)).status_code == 200
    response = h.client.post(f"{BASE}/{SEC}/reinstate", json={"reason": "y"}, headers=h.h.headers(TENANT))
    assert response.status_code == 200 and response.json()["state"] == "active"
    assert response.json()["suspended_reason"] is None
    assert _admin_actions(h)[-2:] == ["integration_credential.suspend", "integration_credential.reinstate"]


def test_a_source_change_names_its_widening(harness):
    h = harness
    _fresh(h)
    response = h.client.patch(f"{SOURCES}/acme-sec", json={"max_severity": "critical", "affects_health": True},
                              headers=h.h.headers(TENANT))
    assert response.status_code == 200, response.text
    assert response.json()["max_severity"] == "critical" and response.json()["affects_health"] is True
    entry = [a for a in h.audit() if a.action == "integration_source.update"][-1]
    assert entry.details["widened"] == ["max_severity_critical", "affects_health"]
    assert entry.details["changes"]["max_severity"] == {"before": "warning", "after": "critical"}


def test_an_unknown_source_member_is_refused_and_named(harness):
    h = harness
    _fresh(h)
    response = h.client.patch(f"{SOURCES}/acme-sec", json={"source_name": "x"}, headers=h.h.headers(TENANT))
    assert response.status_code == 422
    assert detail(response)["code"] == "integration_source_policy_invalid" and detail(response)["field"] == "source_name"
    assert h.client.patch(f"{SOURCES}/nobody", json={}, headers=h.h.headers(TENANT)).status_code == 404


@pytest.mark.parametrize("body, field", [
    ({"burst_per_minute": "5"}, "burst_per_minute"),        # a number as text is not coerced
    ({"max_open_items": True}, "max_open_items"),           # nor a boolean taken for a number
    ({"suspend_on_abuse": 1}, "suspend_on_abuse"),          # nor a number for a boolean
    ({"max_severity": "warning", "nope": 1, "burst_per_minute": 0}, "nope"),  # the first wrong one, in order
])
def test_a_wrong_member_is_refused_with_its_code_and_changes_nothing(harness, body, field):
    h = harness
    _fresh(h)
    before = h.client.get(SOURCES, headers=h.h.headers(TENANT)).json()["sources"]
    response = h.client.patch(f"{SOURCES}/acme-sec", json=body, headers=h.h.headers(TENANT))
    assert response.status_code == 422, response.text
    assert detail(response)["code"] == "integration_source_policy_invalid" and detail(response)["field"] == field
    assert h.client.get(SOURCES, headers=h.h.headers(TENANT)).json()["sources"] == before


def test_a_body_that_is_not_an_object_is_refused(harness):
    h = harness
    _fresh(h)
    response = h.client.patch(f"{SOURCES}/acme-sec", json=["max_severity"], headers=h.h.headers(TENANT))
    assert response.status_code == 422, response.text


def test_the_change_body_is_the_typed_policy_document():
    """The route's body is `IntegrationSourceChange`, which lists every member
    and refuses any other: the OpenAPI document states exactly what a change
    may name."""
    from app.api.v1.models.admin.integration_source import IntegrationSourceChange
    from app.services.integrations.source_policy import POLICY_FIELDS
    from tests.admin_route_walk import admin_routes
    from tests.app_factory import create_app

    assert set(IntegrationSourceChange.model_fields) == set(POLICY_FIELDS)
    assert IntegrationSourceChange.model_config.get("extra") == "forbid"
    [route] = [r for method, path, r in admin_routes(create_app())
               if (method, path) == ("PATCH", f"{SOURCES}/{{source_name}}")]
    [body] = route.dependant.body_params
    assert body.field_info.annotation is IntegrationSourceChange


def test_allowed_kinds_are_stored_sorted_each_once(harness):
    h = harness
    _fresh(h)
    response = h.client.patch(f"{SOURCES}/acme-sec", json={"allowed_kinds": ["other", "credential_leak"]},
                              headers=h.h.headers(TENANT))
    assert response.json()["allowed_kinds"] == ["credential_leak", "other"]
    twice = h.client.patch(f"{SOURCES}/acme-sec", json={"allowed_kinds": ["other", "other"]},
                           headers=h.h.headers(TENANT))
    assert twice.status_code == 422 and detail(twice)["field"] == "allowed_kinds"


def test_the_sources_list_counts(harness):
    h = harness
    _fresh(h)
    sources = h.client.get(SOURCES, headers=h.h.headers(TENANT)).json()["sources"]
    acme = next(s for s in sources if s["source_name"] == "acme-sec")
    assert acme["credentials"] == 3
    assert acme["open_items"] == 0 and acme["findings_last_24h"] == 0 and acme["rate_limited_last_24h"] == 0


def test_every_credential_change_is_published_to_the_gateways(harness, monkeypatch):
    """The gateways' mTLS listener keeps a tenant's credential lookups for
    30 s; each change of a credential (created, rotated, renewed, suspended,
    reinstated, revoked) tells them, after the commit, so the next finding
    is judged on the row as it is."""
    from app.api.v1.endpoints.admin import integration_credentials as routes

    sent = []

    async def _record(_request, kind, tenant_id, resource_id, action="update"):
        sent.append((kind, tenant_id, resource_id, action))

    monkeypatch.setattr(routes, "invalidate_proxy_cache", _record)
    h = harness
    h.reset("2026-11-23T12:00:00Z")
    prior = next(c for c in ROUTE_CASES if c["name"] == "create_mtls_outside_the_trust_domain_is_refused")["prior"]
    _seed_prior(h, prior)
    headers = h.h.headers(TENANT)
    created = h.client.post(
        BASE,
        json={
            "name": "edr notifier",
            "source_name": "acme-sec",
            "auth_method": "mtls",
            "mtls_idp_server_id": "idp-partner-spiffe",
            "mtls_spiffe_id": "spiffe://partner.example/ns/edr/sa/notifier",
        },
        headers=headers,
    )
    assert created.status_code == 201, created.text
    cid = created.json()["id"]
    for path, body in (
        (f"{BASE}/{cid}/renew", {}),
        (f"{BASE}/{cid}/suspend", {"reason": "an incident under review"}),
        (f"{BASE}/{cid}/reinstate", {"reason": "the incident is closed"}),
    ):
        response = h.client.post(path, json=body, headers=headers)
        assert response.status_code == 200, (path, response.text)
    assert h.client.delete(f"{BASE}/{cid}", headers=headers).status_code == 204
    actions = ["create", "update", "update", "update", "delete"]
    assert sent == [("integration_credential", TENANT, cid, action) for action in actions]
    # A refused change publishes nothing.
    sent.clear()
    assert h.client.post(f"{BASE}/{cid}/renew", json={}, headers=headers).status_code >= 400
    assert sent == []
