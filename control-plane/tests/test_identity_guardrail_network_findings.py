# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The guardrail of "network-bound keys accepted in production": the network
findings always run for a bound key of a production AI System whose floor
was lowered, and nothing switches them off.

A guarded key is an API key bound to networks (`allowed_cidrs`) whose AI
System is in a production stage and whose effective `min_assurance` was
lowered to `bound_key`, by a gate exception or by the tenant setting. For
every way of lowering the floor, every value of the tenant setting, every
explicit policy on the system (with `network_findings_include_workload` on
and off, enforcing or auditing), and an earlier "expected" resolution, the
three findings fire and say the key is guarded. And the detector's key path
reads no setting at all: a source scan of `findings.py` holds that. A plant
of `if guarded_key: return` (or any test of the stage, the floor or a
setting) on that path fails it.
"""

from __future__ import annotations

import ast
import inspect
import itertools
import pytest

from app.database.models.tenant import Tenant
from app.services.identity_detection import findings
from tests.test_identity_network_findings import (
    _now,
    client,
    detect,
    items,
    key,
    network,
    resolve,
)
from tests.test_identity_policy_routes import _exception, _group, harness_on


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    yield from harness_on(request.param, "fx_d28_guardrail")


def _setting(h, value):
    def fn(s):
        tenant = s.get(Tenant, "t1")
        tenant.network_bound_keys_in_production = value

    h.seed(fn)


LOWERED_BY = ("gate_exception", "tenant_setting", "both")
SETTINGS = (
    {"min_ipv4_prefix_length": 28, "min_ipv6_prefix_length": 64},
    {"min_ipv4_prefix_length": 32, "min_ipv6_prefix_length": 128},
)
def _policy(mode, level, user_keys, ttl, workload=False):
    return {"mode": mode, "min_assurance": level, "allow_user_keys": user_keys, "allowed_issuers": None,
            "max_token_lifetime_s": 3600, "max_key_ttl_days": ttl,
            "network_findings_include_workload": workload, "key_refused_network_classes": []}


#: No explicit policy; an audit-mode one that allows everything (the
#: production floor still applies), with the workload member off and on; an
#: enforcing one at bound_key, with the member off and on.
POLICIES = (
    None,
    _policy("audit", "key", True, None),
    _policy("audit", "key", True, None, workload=True),
    _policy("enforce", "bound_key", False, 30),
    _policy("enforce", "bound_key", False, 30, workload=True),
)
CASES = [
    pytest.param(lowered, setting, policy, prior, id=f"{lowered}-{i}-{j}-{'prior' if prior else 'fresh'}")
    for lowered, (i, setting), (j, policy), prior in itertools.product(
        LOWERED_BY, enumerate(SETTINGS), enumerate(POLICIES), (False, True))
]


@pytest.mark.parametrize("lowered, setting, policy, prior_expected", CASES)
def test_the_three_findings_fire_for_a_guarded_key(h, lowered, setting, policy, prior_expected):
    sid = _group(h, "sys-g", ai_system=True, stage="active", tier="limited", policy=policy)
    if lowered in ("gate_exception", "both"):
        _exception(h, sid)
    if lowered in ("tenant_setting", "both"):
        _setting(h, {**setting, "enabled_at": _now().isoformat(), "enabled_by": "admin_t1"})
    ref = key(h, "kg", group=sid, allowed_cidrs=["203.0.113.0/28"])

    network(h, ref, "203.0.113.0/24", first=900, last=1, noticed=900)
    client(h, ref, "python-requests/2", first=900, last=1, noticed=900)
    if prior_expected:
        # An administrator already called one new network and one new client
        # expected: that never silences the next ones.
        network(h, ref, "192.0.2.0/24", first=300, last=200, noticed=300)
        client(h, ref, "httpx/0", first=300, last=200, noticed=300)
        detect(h)
        for item in items(h, state="open"):
            resolve(h, item["id"], "expected")
    network(h, ref, "198.51.100.0/24", first=2, last=1)
    client(h, ref, "curl/8", first=1)
    detect(h)

    raised = {i["evidence"]["finding"]: i for i in items(h, state="open")}
    assert set(raised) == {
        "identity.first_seen_network", "identity.concurrent_networks", "identity.first_seen_client"}
    for item in raised.values():
        assert item["evidence"]["guarded_key"] is True, item
        assert item["evidence"]["lowered_floor"] is True
        assert item["ai_system_id"] == sid
    assert raised["identity.concurrent_networks"]["severity"] == "critical"
    assert raised["identity.first_seen_network"]["severity"] == "warning"
    assert raised["identity.first_seen_client"]["severity"] == "warning"


def test_a_key_in_production_without_a_lowered_floor_is_not_guarded_but_still_watched(h):
    sid = _group(h, "sys-w", ai_system=True, stage="active", tier="limited")
    ref = key(h, "kw", group=sid)
    network(h, ref, "203.0.113.0/24", first=900, last=1, noticed=900)
    network(h, ref, "198.51.100.0/24", first=2, last=1)
    detect(h)
    raised = {i["evidence"]["finding"]: i for i in items(h)}
    assert set(raised) == {"identity.first_seen_network", "identity.concurrent_networks"}
    assert all(i["evidence"]["guarded_key"] is False for i in raised.values())


def _function_source(fn) -> str:
    return inspect.getsource(fn)


#: Names the key path may not read: settings, policy members, dispositions,
#: subscriptions, the stage and the floor. Severity and the guarded flag are
#: set by the detector after the decision, from plain values.
FORBIDDEN = (
    "network_bound_keys_in_production", "setting", "include_workload", "policy", "mode",
    "disposition", "subscription", "notification", "enabled", "tenant", "config", "flag",
    "environ", "getenv", "guarded", "lowered", "production", "stage", "ctx", "context",
)


def _names(fn) -> set:
    tree = ast.parse(_function_source(fn).lstrip())
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)}
    names |= {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    names |= {a.arg for n in ast.walk(tree) if isinstance(n, ast.arguments) for a in n.args + n.kwonlyargs}
    return names


def test_the_network_findings_read_no_setting():
    """`network_findings` decides the three findings of every credential
    from its sightings alone."""
    for fn in (findings.network_findings, findings._new, findings._concurrent):
        offending = sorted(n for n in _names(fn) if any(word in n.lower() for word in FORBIDDEN))
        assert offending == [], f"{fn.__name__} reads {offending}"


def test_an_api_key_passes_the_gate_before_any_setting_is_read():
    """The gate's first statement answers true for an API key; the workload
    member is read only after it."""
    tree = ast.parse(_function_source(findings.network_findings_apply).lstrip())
    body = [n for n in tree.body[0].body if not (isinstance(n, ast.Expr) and isinstance(n.value, ast.Constant))]
    first = body[0]
    assert isinstance(first, ast.If), ast.unparse(first)
    assert ast.unparse(first.test) == "ctx.credential_class == CLASS_KEY"
    assert [ast.unparse(n) for n in first.body] == ["return True"]
    assert not first.orelse


def test_decide_hands_every_key_to_the_network_findings():
    """No early return and no test of the stage, the floor or a setting
    stands between an API key and `network_findings` in `decide`."""
    tree = ast.parse(_function_source(findings.decide).lstrip())
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.Return) and n is not tree.body[0].body[-1]]
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and "network_findings" in ast.unparse(node.body[0]):
            assert ast.unparse(node.test) == "network_findings_apply(ctx)"


def test_the_decision_is_the_one_the_detector_calls():
    from app.services.identity_detection import detector

    calls = {n.func.attr for n in ast.walk(ast.parse(inspect.getsource(detector)))
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
    assert "decide" in calls


@pytest.mark.parametrize("include_workload", (False, True))
@pytest.mark.parametrize("production, lowered, bound", list(itertools.product((False, True), repeat=3)))
def test_every_key_context_raises_the_same_three_findings(production, lowered, bound, include_workload):
    """Whatever the context says, an API key with a new network, a new client
    and two recent networks raises all three."""
    from datetime import timedelta

    now = _now()
    old, new = now - timedelta(days=10), now - timedelta(minutes=1)
    nets = [
        findings.NetworkSighting("203.0.113.0/24", "other", None, old, new, old, False),
        findings.NetworkSighting("198.51.100.0/24", "other", None, new, new, new, False),
    ]
    clients = [
        findings.ClientSighting("curl/8", old, new, old, False),
        findings.ClientSighting("httpx/0", new, new, new, False),
    ]
    ctx = findings.Context(
        credential_ref="api_key:k", credential_class="key", api_key_id="k", bound=bound,
        ai_system_id="sys", stage="active" if production else "approved", production=production,
        lowered=lowered, include_workload=include_workload,
    )
    facts = findings.Facts(now=now, noticed_since=now - timedelta(minutes=5), networks=nets, clients=clients,
                           first_network_at=old, first_client_at=old)
    got = [f.finding for f in findings.decide(ctx, facts)]
    assert got == list(findings.NETWORK_FINDINGS)
    assert ctx.base_evidence(got[0])["guarded_key"] is (production and lowered and bound)
