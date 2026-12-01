# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The identity findings, end to end, against the shared cases.

`tests/fixtures/identity_findings_cases.json` (a byte-identical copy of the
shared cases; its hash is pinned below) states, per case, a fixed clock, the
AI System a credential is attributed to (stage, lowered floor, the
`network_findings_include_workload` member, its entry into production), the
credential, its network and client sightings exactly as stored, its audit
rows, the detector's cursor, the Inbox items already there and an incident
window, and the items one tick must raise (fingerprint, severity, created,
incremented or created and linked to a resolved one, the evidence exactly)
with the `identity` drift rows written on creation.

Each case is written into a real schema as the gateway and the console would
leave it (an API key in the system's group, or an agent identity that is a
member of it; a gate exception or the tenant setting for a lowered floor; a
lifecycle transition for the entry into production), the detector runs one
tick at the case's clock, and what it wrote is compared with the case.
SQLite, and Postgres with BRUTOR_PG_TESTS=1.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import text

from app.database.models.agent_identity import AgentIdentity, ResourceGroupAgentMember
from app.database.models.ai_system_drift import AISystemDriftEvent
from app.database.models.ai_system_drift_resolution import AISystemIncidentWindow
from app.database.models.ai_system_gate_exception import AISystemGateException
from app.database.models.ai_system_lifecycle_event import AISystemLifecycleEvent
from app.database.models.api_key import APIKey
from app.database.models.assurance_inbox import AssuranceInboxEvent, AssuranceInboxItem
from app.database.models.credential_sighting import (
    CredentialClientSighting,
    CredentialNetworkSighting,
    IdentityDetectionCursor,
)
from app.database.models.idp_server import IdPServer
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.tenant import Tenant
from app.services.identity_detection import detector, findings
from tests.test_identity_policy_routes import DEV_DEFAULT, harness_on

FIXTURE = Path(__file__).parent / "fixtures" / "identity_findings_cases.json"
#: The shared cases' hash, as recorded with them: this copy is byte-identical.
FIXTURE_SHA256 = "1e96c6360ae396729f2433c6ec2974d59cb0ebcfe06f4c3a73723f648fd258a3"
TENANT = "t1"


def _cases():
    return json.loads(FIXTURE.read_text())


CASES = _cases()


def _t(value):
    return None if value is None else datetime.fromisoformat(value.replace("Z", "+00:00"))


@pytest.fixture(scope="module", params=["sqlite", "postgres"])
def hm(request):
    yield from harness_on(request.param, "identity_findings_cases")


def _table_rows_of_tenant():
    """Child tables first: what one case writes, deleted after it."""
    return (
        AssuranceInboxEvent, AISystemDriftEvent, AssuranceInboxItem, AISystemIncidentWindow,
        CredentialNetworkSighting, CredentialClientSighting, IdentityDetectionCursor, ProxyLog,
        APIKey, ResourceGroupAgentMember, AgentIdentity, AISystemLifecycleEvent, AISystemGateException,
    )


@pytest.fixture()
def h(hm):
    yield hm

    def clean(s):
        for model in _table_rows_of_tenant():
            s.query(model).filter(model.tenant_id == TENANT).delete(synchronize_session=False)
        s.query(ResourceGroup).filter(ResourceGroup.tenant_id == TENANT, ResourceGroup.id.like("sys-%")).delete(
            synchronize_session=False)
        s.query(IdPServer).filter(IdPServer.id.in_(["idp-corp", "idp-spiffe"])).delete(synchronize_session=False)
        s.query(Tenant).filter(Tenant.id == TENANT).update({Tenant.network_bound_keys_in_production: None})

    hm.seed(clean)


class TestTheCases:
    def test_the_copy_is_the_shared_cases(self):
        assert hashlib.sha256(FIXTURE.read_bytes()).hexdigest() == FIXTURE_SHA256
        assert CASES["schema"] == "brutor/identity-findings-cases/1"
        assert len(CASES["cases"]) == 75

    def test_the_constants_are_the_detectors(self):
        c = CASES["constants"]
        assert c["concurrent_window_minutes"] * 60 == findings.CONCURRENT_WINDOW.total_seconds()
        assert c["sightings_overlap_minutes"] * 60 == detector.OVERLAP.total_seconds()
        assert c["logs_overlap_minutes"] * 60 == detector.LOGS_OVERLAP.total_seconds()
        assert c["evidence_list_cap"] == findings.EVIDENCE_LIMIT
        assert c["proxy_log_ids_cap"] == findings.PROXY_LOG_IDS_LIMIT
        assert c["fingerprint_max"] == findings.FINGERPRINT_MAX
        for name, by_stage in c["severity"].items():
            assert findings.severity(name, production=False) == by_stage["development"], name
            assert findings.severity(name, production=True) == by_stage["production"], name
        from app.constants.identity import PRODUCTION_STAGES

        assert tuple(c["production_stages"]) == PRODUCTION_STAGES


def _seed_case(h, case):
    system, cred = case["ai_system"], case["credential"]
    clock = _t(case["clock"])
    sid = system["id"]

    def fn(s):
        if sid is not None:
            policy = None
            if system["network_findings_include_workload"]:
                policy = dict(DEV_DEFAULT, network_findings_include_workload=True)
            s.add(ResourceGroup(
                id=sid, tenant_id=TENANT, name=f"name-{sid}", hierarchy_level=0, inherit_resources=True,
                is_active=True, is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent",
                lifecycle_stage=system["stage"], identity_policy=policy,
                created_at=clock - timedelta(days=400),
            ))
            s.flush()
            if system["production_since"] is not None:
                s.add(AISystemLifecycleEvent(
                    id=f"lce-{sid}", tenant_id=TENANT, ai_system_id=sid, from_stage="approved",
                    to_stage=system["stage"] if system["stage"] == "active" else "active",
                    recorded_by="admin_t1", created_at=_t(system["production_since"]),
                ))
                if system["stage"] != "active":
                    # A later move within production is not an entry into it.
                    s.add(AISystemLifecycleEvent(
                        id=f"lce-{sid}-2", tenant_id=TENANT, ai_system_id=sid, from_stage="active",
                        to_stage=system["stage"], recorded_by="admin_t1",
                        created_at=_t(system["production_since"]) + timedelta(days=1),
                    ))
            if system["lowered_by_exception"]:
                now = datetime.now(timezone.utc)
                s.add(AISystemGateException(
                    id=f"gex-{sid}", tenant_id=TENANT, ai_system_id=sid, requirement="workload_identity_enforced",
                    granted_level="bound_key", justification="A partner network without workload identity yet",
                    granted_by="admin_t1", granted_at=now - timedelta(days=1), expires_at=now + timedelta(days=30),
                ))
        if system["lowered_by_tenant_setting"]:
            s.query(Tenant).filter(Tenant.id == TENANT).update({Tenant.network_bound_keys_in_production: {
                "min_ipv4_prefix_length": 28, "min_ipv6_prefix_length": 64,
                "enabled_at": "2026-11-01T00:00:00+00:00", "enabled_by": "admin_t1"}})
        if case["incident_window"] is not None and sid is not None:
            w = case["incident_window"]
            s.add(AISystemIncidentWindow(
                id="iw-case", tenant_id=TENANT, ai_system_id=sid, starts_at=_t(w["start"]), ends_at=_t(w["end"]),
                cause_category="other", reason="An outage over the whole period", declared_by="admin_t1",
            ))
        ref = cred["credential_ref"]
        if cred["credential_class"] == "key":
            s.add(APIKey(
                id=cred["api_key_id"], tenant_id=TENANT, name=f"key {cred['api_key_id']}",
                key_hash=f"hash-{cred['api_key_id']}", key_prefix="sk_x", scope="global", group_id=sid,
                allowed_cidrs=["203.0.113.0/28"] if cred["bound"] else None,
                expires_at=clock + timedelta(days=30) if cred["bound"] else None,
            ))
        else:
            if ref.startswith("token:"):
                idp, _, subject = ref[len("token:"):].partition(":")
                s.add(IdPServer(id=idp, tenant_id=TENANT, name=idp, issuer=f"https://{idp}.example",
                                jwks_uri=f"https://{idp}.example/keys", type="manual", protocol="oidc",
                                workload_kind="generic_oidc", workload_audiences=["brutor"]))
            else:
                idp, subject = "idp-spiffe", ref[len("x509:"):]
                s.add(IdPServer(id=idp, tenant_id=TENANT, name=idp, issuer="spiffe://prod.example.org",
                                type="manual", protocol="oidc", workload_kind="spiffe",
                                spiffe_trust_domain="prod.example.org"))
            s.flush()
            s.add(AgentIdentity(id=cred["agent_identity_id"], tenant_id=TENANT, name="agent",
                                idp_server_id=idp, idp_subject=subject))
            s.flush()
            if sid is not None:
                s.add(ResourceGroupAgentMember(tenant_id=TENANT, agent_id=cred["agent_identity_id"], group_id=sid))
        for row in case["network_sightings"]:
            s.add(CredentialNetworkSighting(**{
                **row, "tenant_id": TENANT,
                **{k: _t(row[k]) for k in ("first_seen", "last_seen", "noticed_at", "returned_at", "expected_at")},
            }))
        for row in case["client_sightings"]:
            s.add(CredentialClientSighting(**{
                **row, "tenant_id": TENANT,
                **{k: _t(row[k]) for k in ("first_seen", "last_seen", "noticed_at", "expected_at")},
            }))
        for row in case["proxy_logs"]:
            s.add(ProxyLog(
                id=row["id"], tenant_id=TENANT, proxy_type="llm", http_method="POST",
                endpoint="/v1/chat/completions", success=row["credential_policy_outcome"] != "refused",
                end_user_session_id="sess", timestamp=_t(row["timestamp"]),
                # Landed after the previous tick (the cursor), before this one.
                created_at=clock,
                credential_kind=row["credential_kind"], credential_ref=row["credential_ref"],
                credential_assurance=row["credential_assurance"],
                credential_policy_outcome=row["credential_policy_outcome"], error_type=row["error_type"],
                resource_group_id=sid,
            ))
        s.add(IdentityDetectionCursor(
            tenant_id=TENANT, sightings_cursor=_t(case["cursor"]["sightings_cursor"]),
            logs_cursor=_t(case["cursor"]["logs_cursor"]), rescanned_at=clock - timedelta(hours=1),
            updated_at=clock,
        ))
        # The items already there: raised a day before the clock, resolved
        # then when resolved, so every fact of the case is after them.
        before = clock - timedelta(days=1)
        for i, p in enumerate(case["prior_items"]):
            resolved = p["state"] == "resolved"
            s.add(AssuranceInboxItem(
                id=f"inbox-prior-{i}", tenant_id=TENANT, ai_system_id=sid, category=findings.CATEGORY,
                severity=p["severity"], fingerprint=p["fingerprint"], title="prior", evidence=p["evidence"],
                occurrence_count=p["count"], first_seen_at=before - timedelta(minutes=i), last_seen_at=before,
                state=p["state"], disposition=p["disposition"],
                resolution_note="prior" if resolved else None,
                resolved_at=before if resolved else None, resolved_by="admin_t1" if resolved else None,
                acknowledged_at=before if p["state"] == "acknowledged" else None,
                acknowledged_by="admin_t1" if p["state"] == "acknowledged" else None,
            ))

    h.seed(fn)


def _run(h, case):
    s = h.Factory()
    try:
        counts = detector.detect_tenant(s, TENANT, now=_t(case["clock"]))
        s.commit()
        return counts
    finally:
        s.close()


def _written(h):
    s = h.Factory()
    try:
        items = {i.id: i.to_dict() for i in s.query(AssuranceInboxItem).filter(AssuranceInboxItem.tenant_id == TENANT)}
        created = {
            e.item_id: e.detail for e in s.query(AssuranceInboxEvent).filter(
                AssuranceInboxEvent.tenant_id == TENANT, AssuranceInboxEvent.event == "created")
        }
        drift = [
            {"ai_system_id": d.ai_system_id, "drift_class": d.drift_class, "metric_key": d.metric_key,
             "evidence": d.cause_evidence}
            for d in s.query(AISystemDriftEvent).filter(AISystemDriftEvent.tenant_id == TENANT)
            .order_by(AISystemDriftEvent.detected_at, AISystemDriftEvent.id)
        ]
        return items, created, drift
    finally:
        s.close()


def _order(name):
    return findings.IDENTITY_FINDINGS.index(name)


@pytest.mark.parametrize("case", CASES["cases"], ids=[c["name"] for c in CASES["cases"]])
def test_the_case(h, case):
    _seed_case(h, case)
    counts = _run(h, case)
    assert counts["refused"] == 0, counts
    items, created, drift = _written(h)
    prior = {f"inbox-prior-{i}": p for i, p in enumerate(case["prior_items"])}
    got = []
    for item_id, item in items.items():
        if item_id in prior:
            p = prior[item_id]
            if item["occurrence_count"] == p["count"]:
                # Untouched: as seeded.
                assert item["evidence"] == p["evidence"], case["name"]
                assert item["severity"] == p["severity"], case["name"]
                continue
            assert item["occurrence_count"] == p["count"] + 1, case["name"]
            action = "increment"
        else:
            assert item["occurrence_count"] == 1, case["name"]
            link = (created.get(item_id) or {}).get("previous_item_id")
            action = "create_linked" if link else "create"
            if link:
                assert prior[link]["state"] == "resolved" and prior[link]["fingerprint"] == item["fingerprint"]
        got.append({"fingerprint": item["fingerprint"], "category": item["category"], "severity": item["severity"],
                    "action": action, "evidence": item["evidence"]})
    got.sort(key=lambda i: _order(i["evidence"]["finding"]))
    assert got == case["expect"]["items"], case["name"]
    want_drift = sorted(case["expect"]["drift_rows"], key=lambda d: _order(d["metric_key"]))
    assert sorted(drift, key=lambda d: _order(d["metric_key"])) == want_drift, case["name"]
    for item in got:
        assert item["evidence"]["finding"].startswith("identity."), case["name"]


@pytest.mark.parametrize("case", CASES["cases"], ids=[c["name"] for c in CASES["cases"]])
def test_a_second_tick_at_the_same_clock_raises_nothing_more(h, case):
    """The windows overlap: reading the same facts again must count once."""
    _seed_case(h, case)
    _run(h, case)
    first, _, drift = _written(h)
    counts = _run(h, case)
    again, _, drift_again = _written(h)
    assert counts["raised"] == 0 and counts["incremented"] == 0, (case["name"], counts)
    assert {k: v["occurrence_count"] for k, v in again.items()} == {k: v["occurrence_count"] for k, v in first.items()}
    assert drift_again == drift


def test_the_cases_read_only_their_tenant(hm):
    """Nothing a case writes survives it (each case starts from an empty tenant)."""
    s = hm.Factory()
    try:
        for model in _table_rows_of_tenant():
            assert s.query(model).filter(model.tenant_id == TENANT).count() == 0, model.__tablename__
        assert s.execute(text("SELECT count(*) FROM resource_groups WHERE id LIKE 'sys-%'")).scalar() == 0
    finally:
        s.close()


class TestTheDriftRow:
    """An identity drift row is a fact: no incident window excuses it, and
    the detector raises its own, finer Inbox item (closing the drift row
    resolves no item of the drift category)."""

    def test_identity_is_a_fact_class_and_self_raised(self):
        from app.services.ai_system_judgement_exclusion import FACT_DRIFT_CLASSES
        from app.services.drift_inbox_link import SELF_RAISED_DRIFT_CLASSES

        assert "identity" in FACT_DRIFT_CLASSES
        assert "identity" in SELF_RAISED_DRIFT_CLASSES

    def test_an_incident_window_over_the_finding_does_not_excuse_it(self, h):
        case = next(c for c in CASES["cases"]
                    if c["name"] == "an_incident_window_over_the_period_excuses_no_identity_finding")
        _seed_case(h, case)
        _run(h, case)
        from app.services.ai_system_judgement_exclusion import finding_exclusion

        s = h.Factory()
        try:
            rows = s.query(AISystemDriftEvent).filter(AISystemDriftEvent.tenant_id == TENANT).all()
            assert rows and all(r.drift_class == "identity" for r in rows)
            for row in rows:
                assert finding_exclusion(s, row) is None, row.metric_key
        finally:
            s.close()

    def test_closing_the_drift_row_resolves_no_drift_item(self, h):
        case = next(c for c in CASES["cases"] if c["name"] == "concurrent_networks_fires_as_critical_in_production")
        _seed_case(h, case)
        _run(h, case)
        from app.services.drift_inbox_link import disposition_inbox_item

        s = h.Factory()
        try:
            row = s.query(AISystemDriftEvent).filter(AISystemDriftEvent.tenant_id == TENANT).first()
            assert disposition_inbox_item(s, row, kind="false_positive", by="admin_t1", note="n") is None
            assert s.query(AssuranceInboxItem).filter(
                AssuranceInboxItem.tenant_id == TENANT, AssuranceInboxItem.state == "resolved").count() == 0
        finally:
            s.close()
