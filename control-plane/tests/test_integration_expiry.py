# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Rotation reminders and expiry of integration credentials
(`app/services/integrations/expiry.py`), held against the shared
`expiry_cases`: 15, 14, 4, 3 and 0 days before expiry, a revoked credential,
a rotation and a renewal (through the admin routes), and the end of a
rotation overlap. Then what the cases leave: a run is idempotent, an expiry
is raised once, used token ids are pruned, the task is on the detector's
scheduler.
"""

from __future__ import annotations

from datetime import timedelta

import pytest

from tests.admin_endpoint_harness import throwaway_pg_database
from tests.integration_partner_world import CASES, TENANT, iso, parse_time, partner_harness

PLACEHOLDERS = {"<sha256 of the new secret>", "<first 16 characters of the new secret>"}
TIMES = ("previous_key_expires_at", "created_at", "rotated_at", "expires_at", "revoked_at", "suspended_at",
         "last_used_at")


@pytest.fixture(scope="module")
def harness():
    for url in throwaway_pg_database("pc_p7k3_expiry"):
        with partner_harness(url) as h:
            yield h


def _seed(h, case):
    h.reset(case["now"])
    h.seed_world({"idp_servers": [
        {"id": "idp-partner-oidc", "kind": "jwt", "issuer": "https://issuer.partner.example"},
        {"id": "idp-partner-spiffe", "kind": "spiffe", "trust_domain": "partner.example"},
    ]})
    policy = dict(CASES["constants"]["default_source_policy"], source_name="acme-sec", display_name="Acme Security")
    h.seed_source(policy)
    h.seed_credentials([case["credential"]])
    for item in case["prior_items"]:
        h.seed_item(fingerprint=item["fingerprint"], category=item["category"], severity=item["severity"],
                    state=item["state"], title=item["title"],
                    evidence={"action": item["action"]} if "action" in item else None)


def _act(h, case):
    from app.services.integrations import expiry

    event = case.get("event")
    credential_id = case["credential"]["id"]
    if event is None:
        s = h.session()
        try:
            expiry.run_once(s, parse_time(case["now"]))
        finally:
            s.close()
        return None
    url = f"/v1/admin/integration-credentials/{credential_id}/{event['action']}"
    body = {"overlap_hours": event["overlap_hours"]} if event["action"] == "rotate" else {}
    response = h.client.post(url, json=body, headers=h.h.headers(TENANT))
    assert response.status_code == 200, response.text
    return response.json()


EXPIRY = CASES["expiry_cases"]


@pytest.mark.parametrize("case", EXPIRY, ids=[c["name"] for c in EXPIRY])
def test_expiry_cases(harness, case):
    from app.services import integration_credentials as credentials

    h = harness
    _seed(h, case)
    answered = _act(h, case)
    expect = case["expect"]
    credential = h.credential(case["credential"]["id"])
    for name, value in expect["credential_after"].items():
        if name == "state":
            assert credentials.state(credential, parse_time(case["now"])) == value
            continue
        got = getattr(credential, name)
        if name in TIMES:
            got = iso(got)
        if value in PLACEHOLDERS:
            assert got and got != case["credential"][name]
            if name == "key_prefix":
                assert answered["secret"].startswith(got)
            continue
        assert got == value, (name, got, value)
    for want in expect["items"]:
        items = h.items(want["fingerprint"])
        assert len(items) == 1, want["fingerprint"]
        item = items[0]
        for name, value in want.items():
            if name == "action":
                assert (item.evidence or {}).get("action") == value
            elif name == "notified":
                from tests.integration_partner_world import _has_event

                assert _has_event(h, item.id) or case["prior_items"]
            else:
                assert getattr(item, name) == value, (name, getattr(item, name), value)
    fingerprints = {i["fingerprint"] for i in expect["items"]}
    from app.database.models.assurance_inbox import AssuranceInboxItem

    s = h.session()
    try:
        assert {i.fingerprint for i in s.query(AssuranceInboxItem).filter(AssuranceInboxItem.tenant_id == TENANT)} \
            == fingerprints
    finally:
        s.close()
    audits = [
        {"action": a.action, "actor": (a.details or {}).get("actor") if a.admin_id is None else "admin",
         "target": a.resource_id}
        for a in h.audit() if a.action.startswith("integration_credential.")
    ]
    assert audits == expect["audit"]


def _case(name):
    return next(c for c in EXPIRY if c["name"] == name)


def test_a_run_is_idempotent_and_an_expiry_raised_once(harness):
    from app.services.integrations import expiry

    h = harness
    case = _case("at_expiry_the_reminder_is_resolved_and_an_expired_item_raised")
    _seed(h, case)
    now = parse_time(case["now"])
    s = h.session()
    try:
        first = expiry.run_once(s, now)
        second = expiry.run_once(s, now + timedelta(hours=1))
        third = expiry.run_once(s, now + timedelta(days=2))
    finally:
        s.close()
    assert first["expired"] == 1 and second["expired"] == 0 and third["expired"] == 0
    assert len(h.items(f"integration:expired:{case['credential']['id']}")) == 1
    assert [a.action for a in h.audit()].count("integration_credential.expire") == 1


def test_a_reminder_is_not_counted_again_every_hour(harness):
    from app.services.integrations import expiry

    h = harness
    case = _case("14_days_before_expiry_raises_a_warning")
    _seed(h, case)
    now = parse_time(case["now"])
    s = h.session()
    try:
        for hour in range(5):
            expiry.run_once(s, now + timedelta(hours=hour))
    finally:
        s.close()
    item = h.items(f"integration:expiring:{case['credential']['id']}")[0]
    assert item.occurrence_count == 1 and item.severity == "warning"


def test_the_reminder_escalates_then_expires(harness):
    from app.services.integrations import expiry

    h = harness
    case = _case("14_days_before_expiry_raises_a_warning")
    _seed(h, case)
    credential_id = case["credential"]["id"]
    expires = parse_time(case["credential"]["expires_at"])
    s = h.session()
    try:
        expiry.run_once(s, expires - timedelta(days=14))
        expiry.run_once(s, expires - timedelta(days=3))
        assert h.items(f"integration:expiring:{credential_id}")[0].severity == "critical"
        h.clock.at = expires
        expiry.run_once(s, expires)
    finally:
        s.close()
    reminder = h.items(f"integration:expiring:{credential_id}")[0]
    assert reminder.state == "resolved" and reminder.disposition == "expired"
    assert reminder.resolved_by == "system:integration-guard"
    expired = h.items(f"integration:expired:{credential_id}")[0]
    assert expired.state == "open" and expired.severity == "warning" and expired.source is None
    assert expired.health_exempt is False and expired.ai_system_id is None


def test_used_token_ids_are_pruned_five_minutes_after_their_expiry(harness):
    from app.database.models.integration_token_use import IntegrationTokenUse
    from app.services.integrations import expiry

    h = harness
    case = _case("15_days_before_expiry_raises_nothing")
    _seed(h, case)
    now = parse_time(case["now"])
    h.seed_credentials([{**case["credential"], "id": "int-01JTESTWKD0000000000000000", "name": "oidc",
                         "auth_method": "oidc", "key_hash": None, "key_prefix": None,
                         "oidc_idp_server_id": "idp-partner-oidc", "oidc_subject": "s",
                         "oidc_audience": "brutor-integrations:default"}])
    h.seed_token_uses([
        {"tenant_id": TENANT, "credential_id": "int-01JTESTWKD0000000000000000", "jti": "old",
         "expires_at": iso(now - timedelta(minutes=6))},
        {"tenant_id": TENANT, "credential_id": "int-01JTESTWKD0000000000000000", "jti": "recent",
         "expires_at": iso(now - timedelta(minutes=4))},
    ])
    s = h.session()
    try:
        totals = expiry.run_once(s, now)
        assert totals["token_uses_pruned"] == 1
        assert {u.jti for u in s.query(IntegrationTokenUse)} == {"recent"}
    finally:
        s.close()


def test_the_task_is_registered_on_the_detectors_scheduler():
    import inspect

    from app.services.identity_detection import scheduler
    from app.services.integrations import expiry

    source = inspect.getsource(scheduler.identity_detection_loop)
    assert "integration_expiry.LEASE_NAME" in source and "integration_expiry.run_if_due" in source
    assert expiry.INTERVAL == timedelta(hours=1)


def test_run_if_due_runs_hourly(monkeypatch):
    from app.services.integrations import expiry

    runs = []
    monkeypatch.setattr(expiry, "run_once", lambda: runs.append(1) or {})
    monkeypatch.setattr(expiry, "_last_run", None)
    clock = [1000.0]
    monkeypatch.setattr(expiry.time, "monotonic", lambda: clock[0])
    expiry.run_if_due()
    clock[0] += 3599
    expiry.run_if_due()
    clock[0] += 2
    expiry.run_if_due()
    assert len(runs) == 2
