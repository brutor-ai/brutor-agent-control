# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`POST /v1/integrations/findings` and `POST /v1/internal/integrations/findings`
held against the shared cases (`tests/fixtures/external_finding_cases.json`):
every authentication case of the control plane's routes, every payload case,
every rate and abuse case, every source-policy case and every untrusted-text
case. On in-memory SQLite, and on a throwaway Postgres when BRUTOR_PG_TESTS=1.

An mTLS case goes through a stand-in of the core's mTLS listener built from
the contract's forward format (`tests/integration_partner_world.py`): what the
core alone decides (the handshake, the bundle, the SPIFFE ID, the variable)
is the core's own test; what it forwards is answered here. The stand-in
forwards a revoked or expired credential's request too, so the control
plane's own re-check is held.
"""

from __future__ import annotations

import copy
import hashlib

import pytest

from tests.admin_endpoint_harness import throwaway_pg_database
from tests.integration_partner_world import (
    CASES,
    SECRET_BY_HASH,
    TENANT,
    detail,
    hold_answer,
    hold_finding,
    hold_item,
    iso,
    partner_harness,
)


@pytest.fixture(scope="module")
def harness():
    for url in throwaway_pg_database("pc_p7k3_ingest"):
        with partner_harness(url) as h:
            yield h


def _ids(cases):
    return [c["name"] for c in cases]


def _posting_credential(case):
    expect = case.get("expect") or {}
    creds = case["world"].get("credentials") or []
    return expect.get("credential_id") or (creds[0]["id"] if creds else None)


def _send(h, case):
    request = case["request"]
    if request.get("route") == "core_mtls":
        core_answer, response = h.core_mtls(case["world"], request)
        return core_answer, response
    return None, h.post_public(request)


def _prepare(h, case):
    h.reset(case["clock"])
    h.seed_world(case["world"], case["name"])
    credential_id = _posting_credential(case)
    h.seed_prior(case["world"], credential_id)
    if case.get("abuse_counters_of_credential"):
        h.note_abuse(credential_id, case["abuse_counters_of_credential"])
    if case["name"] == "burst_of_another_credential_does_not_count":
        # Credential B has made its 60 requests this minute; the request is A's.
        other = case["world"]["credentials"][1]["id"]
        h.charge_burst(other, 60, case["world"]["source_policy"]["burst_per_minute"])
    return credential_id


def _hold_success(h, case, response):
    expect = case["expect"]
    hold_answer(response, expect)
    body = response.json()
    external_id = (case["request"].get("body") or case["request"].get("body_recipe", {}).get("json") or {}).get(
        "external_id"
    )
    if "finding" in expect:
        hold_finding(h, external_id, expect["finding"])
    if "item" in expect:
        hold_item(h, expect["item"], answer=body)
    if expect.get("new_item") is False:
        fingerprint = f"external_finding:acme-sec:{external_id}"
        assert len(h.items(fingerprint)) == 1
    if "credential_id" in expect:
        assert h.finding(external_id).credential_id == expect["credential_id"]


def _hold_refusal(h, case, response):
    expect = case["expect"]
    hold_answer(response, expect)
    if "item" in expect:
        hold_item(h, expect["item"])


def _next_request(h, case, *, secret=None):
    """A valid finding a moment later (the burst minute over)."""
    h.forget_burst()
    request = copy.deepcopy(case["request"])
    request["body"] = {
        "external_id": "acme-next-0001", "credential_ref": "api_key:key-01JTESTKEY",
        "kind": "credential_leak", "severity": "warning", "title": "Key seen in a public paste",
    }
    request.pop("body_recipe", None)
    if secret is not None:
        request["headers"]["Authorization"] = f"Bearer {secret}"
    return h.post_public(request)


def _hold_abuse(h, case, response):
    expect = case["expect"]
    hold_answer(response, expect["answer"])
    credential_id = expect["credential_after"]["id"]
    credential = h.credential(credential_id)
    assert iso(credential.suspended_at) == expect["credential_after"]["suspended_at"]
    assert credential.suspended_reason == expect["credential_after"]["suspended_reason"]
    audits = [
        {"action": a.action, "actor": (a.details or {}).get("actor"), "target": a.resource_id}
        for a in h.audit() if a.action.startswith("integration_credential.")
    ]
    assert audits == expect["audit"]
    if "item" in expect:
        hold_item(h, expect["item"])
    nxt = _next_request(h, case)
    assert nxt.status_code == expect["next_request"]["status"], nxt.text[:400]
    if expect["next_request"].get("code"):
        assert detail(nxt)["code"] == expect["next_request"]["code"]
    other = expect.get("other_credential_of_the_source")
    if other:
        row = next(c for c in case["world"]["credentials"] if c["id"] == other["id"])
        response = _next_request(h, case, secret=SECRET_BY_HASH[row["key_hash"]])
        assert response.status_code == other["next_request_status"], response.text[:400]
        assert h.credential(other["id"]).suspended_at is None


def run_ingest_case(h, case):
    _prepare(h, case)
    core_answer, response = _send(h, case)
    expect = case["expect"]
    if core_answer is not None:
        # The core answers this itself; the stand-in is the contract's.
        assert {k: core_answer.get(k) for k in ("status", "code")} == {
            k: expect.get(k) for k in ("status", "code")
        }
        return
    if "answer" in expect:
        _hold_abuse(h, case, response)
    elif expect["status"] in (200, 201):
        _hold_success(h, case, response)
    else:
        _hold_refusal(h, case, response)


INGEST_AUTH = [c for c in CASES["auth_cases"] if c.get("request", {}).get("route")]


@pytest.mark.parametrize("case", INGEST_AUTH, ids=_ids(INGEST_AUTH))
def test_auth_cases(harness, case):
    run_ingest_case(harness, case)


@pytest.mark.parametrize("case", CASES["payload_cases"], ids=_ids(CASES["payload_cases"]))
def test_payload_cases(harness, case):
    run_ingest_case(harness, case)


@pytest.mark.parametrize("case", CASES["rate_cases"], ids=_ids(CASES["rate_cases"]))
def test_rate_cases(harness, case):
    run_ingest_case(harness, case)


# ---------------------------------------------------------------------------
# Source policy cases: a policy, a post, what is stored and raised
# ---------------------------------------------------------------------------

TEMPLATE = next(c for c in CASES["auth_cases"] if c["name"] == "a_current_secret_is_accepted")
POLICY_POSTS = [c for c in CASES["source_policy_cases"] if "posted" in c]
POLICY_CHANGES = [c for c in CASES["source_policy_cases"] if "change" in c]


@pytest.mark.parametrize("case", POLICY_POSTS, ids=_ids(POLICY_POSTS))
def test_source_policy_posts(harness, case):
    world = copy.deepcopy(TEMPLATE["world"])
    world["source_policy"] = case["policy"]
    world["prior_findings"] = case.get("prior_findings") or []
    request = copy.deepcopy(TEMPLATE["request"])
    request["body"].update(case["posted"])
    expect = case["expect"]
    harness.reset(case["clock"])
    harness.seed_world(world)
    harness.seed_prior(world, world["credentials"][0]["id"])
    response = harness.post_public(request)
    answer = expect["answer"]
    hold_answer(response, answer)
    if answer["status"] not in (200, 201):
        return
    finding = harness.finding(request["body"]["external_id"])
    assert finding.severity == expect["stored_severity"]
    assert response.json()["severity_capped"] is expect["severity_capped"]
    if expect.get("finding"):
        hold_finding(harness, request["body"]["external_id"], expect["finding"])
    if answer["status"] == 201:
        hold_item(harness, expect["item"], answer=response.json())
        assert harness.items(expect["item"]["fingerprint"])[-1].health_exempt is expect["health_exempt"]
    else:
        hold_item(harness, expect["item"])


@pytest.mark.parametrize("case", POLICY_CHANGES, ids=_ids(POLICY_CHANGES))
def test_source_policy_changes_restamp_open_items_only(harness, case):
    from app.database.models.assurance_inbox import AssuranceInboxItem

    harness.reset()
    world = copy.deepcopy(TEMPLATE["world"])
    world["source_policy"] = case["policy"]
    harness.seed_world(world)
    for item in case["prior_items"]:
        harness.seed_item(item_id=item["id"], fingerprint=f"external_finding:acme-sec:{item['id']}",
                          category="external_finding", severity="warning", state=item["state"],
                          source="external:acme-sec", health_exempt=item["health_exempt"])
    route = case["change"]["route"].split(" ", 1)[1]
    response = harness.client.patch(route, json=case["change"]["body"], headers=harness.h.headers(TENANT))
    assert response.status_code == case["expect"]["status"], response.text
    s = harness.session()
    try:
        after = {i.id: i.health_exempt for i in s.query(AssuranceInboxItem).filter(
            AssuranceInboxItem.tenant_id == TENANT)}
    finally:
        s.close()
    for item in case["expect"]["items_after"]:
        assert after[item["id"]] is item["health_exempt"], item
    audits = [a for a in harness.audit() if a.action == "integration_source.update"]
    assert len(audits) == len(case["expect"]["audit"]) == 1
    for want in case["expect"]["audit"]:
        changes = audits[0].details["changes"]
        for name, value in want["before"].items():
            assert changes[name]["before"] == value
        for name, value in want["after"].items():
            assert changes[name]["after"] == value


# ---------------------------------------------------------------------------
# Untrusted text: stored and returned byte for byte, escaped where rendered
# ---------------------------------------------------------------------------

UNTRUSTED = CASES["untrusted_text_cases"]


@pytest.mark.parametrize("index,case", list(enumerate(UNTRUSTED)), ids=_ids(UNTRUSTED))
def test_untrusted_text(harness, index, case):
    from app.services.assurance_notifications import html_title, render_slack, slack_title

    request = copy.deepcopy(TEMPLATE["request"])
    request["body"].update(title=case["title"], external_id=f"acme-text-{index:02d}")
    if "evidence" in case:
        request["body"]["evidence"] = case["evidence"]
    harness.reset()
    harness.seed_world(TEMPLATE["world"])
    response = harness.post_public(request)
    expect = case["expect"]
    hold_answer(response, expect)
    if expect["status"] != 201:
        return
    finding = harness.finding(request["body"]["external_id"])
    item = harness.items(f"external_finding:acme-sec:{request['body']['external_id']}")[-1]
    assert finding.title == expect["stored_title"]
    assert item.title == expect["stored_title"]
    assert item.to_dict()["title"] == expect["returned_title"]
    if "stored_evidence" in expect:
        assert finding.evidence == expect["stored_evidence"]
    assert slack_title(item) == expect["slack_mrkdwn"]
    assert html_title(item) == expect["email_html"]
    # The Slack message carries the title only in its escaped form.
    rendered = render_slack(item, "created")
    assert expect["slack_mrkdwn"] in rendered["text"]
    if "<" in case["title"]:
        assert case["title"] not in rendered["text"]


# ---------------------------------------------------------------------------
# Beyond the shared cases
# ---------------------------------------------------------------------------


def _world_with_secret(harness, **policy):
    world = copy.deepcopy(TEMPLATE["world"])
    world["source_policy"].update(policy)
    harness.reset()
    harness.seed_world(world)
    return world


def _post(harness, body=None, **headers):
    request = copy.deepcopy(TEMPLATE["request"])
    if body is not None:
        request["body"] = body
    request["headers"].update(headers)
    return harness.post_public(request)


def test_a_body_that_is_no_json_document_is_refused(harness):
    _world_with_secret(harness)
    request = copy.deepcopy(TEMPLATE["request"])
    response = harness.post_public(request, raw=b"{not json")
    assert response.status_code == 422 and detail(response)["code"] == "finding_invalid"


@pytest.mark.parametrize("raw", [b"[]", b"\"x\"", b"null", b"{\"external_id\": NaN}", b"{\"x\": 1e400}"])
def test_a_body_that_is_no_object_or_carries_non_json_numbers_is_refused(harness, raw):
    _world_with_secret(harness)
    response = harness.post_public(copy.deepcopy(TEMPLATE["request"]), raw=raw)
    assert response.status_code == 422 and detail(response)["code"] == "finding_invalid"


def test_an_unknown_member_is_refused_and_named(harness):
    _world_with_secret(harness)
    body = dict(TEMPLATE["request"]["body"], extra="x")
    response = _post(harness, body)
    assert response.status_code == 422
    assert detail(response) == {**detail(response), "code": "finding_invalid", "field": "extra"}


def test_a_repost_never_changes_the_title_or_the_first_report(harness):
    _world_with_secret(harness)
    first = _post(harness)
    assert first.status_code == 201
    again = _post(harness, dict(TEMPLATE["request"]["body"], title="Another title", severity="info"))
    assert again.status_code == 200 and again.json()["deduplicated"] is True
    finding = harness.finding("acme-0001")
    assert finding.title == "Key seen in a public paste"
    assert finding.severity_reported == "warning" and finding.severity == "warning"
    assert finding.received_count == 2


def test_the_public_route_never_takes_the_platform_service_key(harness):
    from tests.integration_partner_world import PLATFORM_KEY

    _world_with_secret(harness)
    response = _post(harness, Authorization=f"Bearer {PLATFORM_KEY}")
    assert response.status_code == 401 and detail(response)["code"] == "integration_credential_invalid"


@pytest.mark.parametrize("authorization", [None, "Bearer brutor_int_TEST-ONLY-current-not-a-real-secret", "Bearer nope"])
def test_the_internal_route_takes_only_the_platform_service_key(harness, authorization):
    _world_with_secret(harness)
    headers = {"X-Tenant-ID": TENANT, "Content-Type": "application/json",
               "X-Brutor-Integration-Credential": TEMPLATE["world"]["credentials"][0]["id"]}
    if authorization:
        headers["Authorization"] = authorization
    response = harness.client.post("/v1/internal/integrations/findings", json=TEMPLATE["request"]["body"],
                                   headers=headers)
    assert response.status_code == 401
    assert response.json() == {"detail": "The platform service key is required for this route."}
    assert harness.finding("acme-0001") is None


def test_the_internal_route_refuses_a_credential_that_is_not_mtls(harness):
    from tests.integration_partner_world import PLATFORM_KEY

    _world_with_secret(harness)
    response = harness.client.post(
        "/v1/internal/integrations/findings", json=TEMPLATE["request"]["body"],
        headers={"Authorization": f"Bearer {PLATFORM_KEY}", "X-Tenant-ID": TENANT,
                 "X-Brutor-Integration-Credential": TEMPLATE["world"]["credentials"][0]["id"]},
    )
    assert response.status_code == 401 and detail(response)["code"] == "integration_credential_invalid"


def test_last_use_is_written_at_most_once_a_minute(harness):
    from datetime import timedelta

    _world_with_secret(harness)
    credential_id = TEMPLATE["world"]["credentials"][0]["id"]
    assert _post(harness).status_code == 201
    first = harness.credential(credential_id).last_used_at
    assert first is not None
    harness.clock.at += timedelta(seconds=30)
    _post(harness, dict(TEMPLATE["request"]["body"], external_id="acme-0002"))
    assert harness.credential(credential_id).last_used_at == first
    harness.clock.at += timedelta(seconds=31)
    _post(harness, dict(TEMPLATE["request"]["body"], external_id="acme-0003"))
    assert harness.credential(credential_id).last_used_at > first


def test_an_oidc_token_is_used_once_even_when_its_post_is_refused(harness):
    case = next(c for c in CASES["auth_cases"] if c["name"] == "oidc_a_good_token_is_accepted")
    harness.reset(case["clock"])
    harness.seed_world(case["world"])
    request = copy.deepcopy(case["request"])
    request["body"]["title"] = ""
    first = harness.post_public(request)
    assert first.status_code == 422
    request["body"]["title"] = "ok"
    again = harness.post_public(request)
    assert again.status_code == 401 and detail(again)["code"] == "integration_credential_invalid"


def test_the_findings_of_a_source_never_become_another_sources(harness):
    """Another tenant's credential, of the same source name, is not found by
    this tenant's secret, and the payload cannot name another source."""
    _world_with_secret(harness)
    response = _post(harness, dict(TEMPLATE["request"]["body"], source="other-partner"))
    assert response.status_code == 422 and detail(response)["code"] == "source_mismatch"


def test_the_refusals_have_the_one_shape(harness):
    from app.core.refusal import detail_problems

    _world_with_secret(harness)
    response = _post(harness, dict(TEMPLATE["request"]["body"], kind="nope"))
    assert response.status_code == 422 and not detail_problems(response.json()["detail"])


def test_the_secret_is_hashed_as_api_keys_are(harness):
    secret = "brutor_int_TEST-ONLY-current-not-a-real-secret"
    assert hashlib.sha256(secret.encode()).hexdigest() == TEMPLATE["world"]["credentials"][0]["key_hash"]


@pytest.mark.parametrize("member,value", [
    ("credential_ref", "api_key:{m} with a space"), ("external_id", "{m}/slash"), ("title", "{m}\u202e"),
    ("observed_at", "{m}"), ("api_key_id", "{m}"), ("ai_system_id", "{m}"), ("kind", "{m}"), ("severity", "{m}"),
])
def test_a_refused_member_is_never_repeated(harness, member, value):
    """The ingest's 422 names the member, never what was sent in it: a
    partner's value may be a credential."""
    marker = "MARKER-0123456789-secret-looking"
    _world_with_secret(harness)
    response = _post(harness, dict(TEMPLATE["request"]["body"], **{member: value.format(m=marker)}))
    assert response.status_code == 422 and detail(response)["field"] == member
    assert marker not in response.text
