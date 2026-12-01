# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A source's trust policy is applied on every path:

* the cap: a finding never carries more than the source's highest severity,
  first post or repost;
* the allowed kinds: a kind outside them is 403 `finding_kind_not_allowed`;
* `health_exempt`: stamped on every item of a source whose policy does not
  affect health, re-stamped on its open items (only) when the policy changes;
* health and review debt skip exempt items: an exempt critical left open past
  the review SLA neither measures nor degrades the system, and the report's
  SLA holds; an item of a source that affects health does both.

The guard is proven against a plant: the review-debt query counting an exempt
critical (`logs/plant-source-policy.log`).
"""

from __future__ import annotations

import copy
from datetime import timedelta

import pytest

from app.constants.integrations import FINDING_KINDS, FINDING_SEVERITIES
from tests.admin_endpoint_harness import throwaway_pg_database
from tests.integration_partner_world import CASES, TENANT, partner_harness

TEMPLATE = next(c for c in CASES["auth_cases"] if c["name"] == "a_current_secret_is_accepted")
RANK = {"info": 0, "warning": 1, "critical": 2}


@pytest.fixture(scope="module")
def harness():
    for url in throwaway_pg_database("pc_p7k3_policy"):
        with partner_harness(url) as h:
            yield h


def _world(h, **policy):
    world = copy.deepcopy(TEMPLATE["world"])
    world["source_policy"].update(policy)
    h.reset(TEMPLATE["clock"])
    h.seed_world(world)
    return world


def _post(h, **body):
    request = copy.deepcopy(TEMPLATE["request"])
    request["body"].update(body)
    return h.post_public(request)


@pytest.mark.parametrize("cap", FINDING_SEVERITIES)
@pytest.mark.parametrize("posted", FINDING_SEVERITIES)
def test_the_cap_holds_for_every_pair(harness, cap, posted):
    _world(harness, max_severity=cap)
    response = _post(harness, severity=posted)
    assert response.status_code == 201
    stored = posted if RANK[posted] <= RANK[cap] else cap
    assert response.json()["severity"] == stored
    assert response.json()["severity_capped"] is (stored != posted)
    item = harness.items("external_finding:acme-sec:acme-0001")[0]
    assert item.severity == stored


def test_a_repost_is_capped_too(harness):
    _world(harness, max_severity="warning")
    assert _post(harness, severity="info").status_code == 201
    again = _post(harness, severity="critical")
    assert again.status_code == 200 and again.json()["severity"] == "warning" and again.json()["severity_capped"]
    assert harness.items("external_finding:acme-sec:acme-0001")[0].severity == "warning"


@pytest.mark.parametrize("kind", FINDING_KINDS)
def test_only_the_allowed_kinds_are_posted(harness, kind):
    allowed = [k for k in FINDING_KINDS if k != kind]
    _world(harness, allowed_kinds=allowed)
    refused = _post(harness, kind=kind)
    assert refused.status_code == 403 and refused.json()["detail"]["code"] == "finding_kind_not_allowed"
    assert harness.finding("acme-0001") is None
    accepted = _post(harness, kind=allowed[0])
    assert accepted.status_code == 201


@pytest.mark.parametrize("affects", [False, True])
def test_every_item_is_stamped_from_the_policy(harness, affects):
    _world(harness, affects_health=affects, max_severity="critical")
    response = _post(harness, severity="critical")
    assert response.json()["affects_health"] is affects
    item = harness.items("external_finding:acme-sec:acme-0001")[0]
    assert item.health_exempt is (not affects)
    assert item.source == "external:acme-sec"


def test_a_change_restamps_open_items_and_leaves_resolved_ones(harness):
    _world(harness)
    for i, state in enumerate(("open", "acknowledged", "resolved")):
        harness.seed_item(item_id=f"inbox-{state}", fingerprint=f"external_finding:acme-sec:x-{i}",
                          category="external_finding", severity="warning", state=state,
                          source="external:acme-sec", health_exempt=True)
    harness.seed_item(item_id="inbox-native", fingerprint="native", category="identity", severity="warning",
                      state="open")
    response = harness.client.patch("/v1/admin/integration-sources/acme-sec", json={"affects_health": True},
                                    headers=harness.h.headers(TENANT))
    assert response.status_code == 200
    from app.database.models.assurance_inbox import AssuranceInboxItem

    s = harness.session()
    try:
        exempt = {i.id: i.health_exempt for i in s.query(AssuranceInboxItem)}
    finally:
        s.close()
    assert exempt == {"inbox-open": False, "inbox-acknowledged": False, "inbox-resolved": True,
                      "inbox-native": False}
    audit = [a for a in harness.audit() if a.action == "integration_source.update"][-1]
    assert audit.details["items_restamped"] == 2


# ---------------------------------------------------------------------------
# Health and review debt
# ---------------------------------------------------------------------------


def review_debt_of(harness, *, affects_health: bool):
    """An open critical of the source, first seen past the review SLA: the
    review score and the report's SLA of its AI System."""
    from app.services.assurance_inbox import AssuranceInboxService

    _world(harness, affects_health=affects_health, max_severity="critical")
    assert _post(harness, severity="critical", ai_system_id="rg-loans-ai").status_code == 201
    harness.clock.at += timedelta(days=8)
    s = harness.session()
    try:
        inbox = AssuranceInboxService()
        score = inbox.review_score(s, tenant_id=TENANT, ai_system_id="rg-loans-ai")
        section = inbox.human_review_section(s, tenant_id=TENANT, ai_system_id="rg-loans-ai", period_hours=24 * 30)
    finally:
        s.close()
    return score, section


def test_an_exempt_critical_neither_measures_nor_degrades(harness):
    score, section = review_debt_of(harness, affects_health=False)
    assert score is None
    assert section["overdue_critical"] == 0 and section["sla_met"] is True
    assert section["open"] == 1


def test_an_exempt_critical_owes_no_review_on_a_measured_system(harness):
    """The system has a native item (it is measured); the partner's exempt
    critical, open past the SLA, still owes no review."""
    from app.services.assurance_inbox import AssuranceInboxService

    _world(harness, affects_health=False, max_severity="critical")
    harness.seed_item(fingerprint="native:measured", category="identity", severity="info", state="resolved")
    from app.database.models.assurance_inbox import AssuranceInboxItem

    def attribute(s):
        s.query(AssuranceInboxItem).filter(AssuranceInboxItem.fingerprint == "native:measured").update(
            {"ai_system_id": "rg-loans-ai"})

    harness.h.seed(attribute)
    assert _post(harness, severity="critical", ai_system_id="rg-loans-ai").status_code == 201
    harness.clock.at += timedelta(days=8)
    s = harness.session()
    try:
        assert AssuranceInboxService().review_score(s, tenant_id=TENANT, ai_system_id="rg-loans-ai") == 1.0
    finally:
        s.close()


def test_a_critical_of_a_source_that_affects_health_degrades(harness):
    score, section = review_debt_of(harness, affects_health=True)
    assert score == 0.5
    assert section["overdue_critical"] == 1 and section["sla_met"] is False


def test_the_policy_defaults_are_the_safe_ones():
    from app.constants import integrations as c

    assert c.DEFAULT_MAX_SEVERITY == "warning" and c.DEFAULT_AFFECTS_HEALTH is False
    assert c.DEFAULT_SUSPEND_ON_ABUSE is True
    assert list(c.FINDING_KINDS) == sorted(c.FINDING_KINDS)
    assert CASES["constants"]["default_source_policy"]["allowed_kinds"] == list(c.FINDING_KINDS)
    assert CASES["constants"]["default_source_policy"]["max_findings_per_hour_per_credential"] == \
        c.DEFAULT_MAX_FINDINGS_PER_HOUR_PER_CREDENTIAL
