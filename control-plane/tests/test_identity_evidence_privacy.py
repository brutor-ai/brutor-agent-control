# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
No identity finding carries a full client address.

Detection uses prefixes (a /24 or a /48), classes, labels and client labels
only; the full address stays on the audit row under its retention and
erasure. Two runs of the real detector hold that:

* every shared identity-findings case, with every audit row given a full
  client address;
* every address of the shared source-network cases (both families, the
  edges of every range, IPv4-mapped forms) used by a key from two networks:
  the sightings carry the prefix the core derived, the audit rows the full
  address, and the evidence must carry the first only.

An evidence string that holds an IPv4 or IPv6 address not immediately
followed by a prefix length (`/24`) fails. A planted `client_ip` in the
evidence fails it.
"""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from datetime import datetime, timedelta, timezone

import pytest

from app.database.models.api_key import APIKey
from app.database.models.assurance_inbox import AssuranceInboxItem
from app.database.models.credential_sighting import CredentialNetworkSighting, IdentityDetectionCursor
from app.database.models.proxy_log import ProxyLog
from app.services.identity_detection import detector
from tests.core_repo import core_repo_path, core_revision
from tests.test_identity_detection import CASES, TENANT, _seed_case, _t, h, hm  # noqa: F401 — fixtures
from tests.test_identity_policy_routes import _group

#: A run of address characters not followed by a prefix length.
_CANDIDATE = re.compile(r"(?<![0-9A-Za-z:.])[0-9A-Fa-f:.]{2,}(?![0-9A-Za-z:.]|/\d)")


def host_addresses(value) -> list:
    """Every full address in the strings of `value` (any JSON)."""
    found = []
    if isinstance(value, dict):
        for k, v in value.items():
            found += host_addresses(k) + host_addresses(v)
    elif isinstance(value, list):
        for v in value:
            found += host_addresses(v)
    elif isinstance(value, str):
        for m in _CANDIDATE.finditer(value):
            token = m.group(0).strip(".")
            try:
                ipaddress.ip_address(token)
            except ValueError:
                continue
            found.append(token)
    return found


def _evidence(h):
    s = h.Factory()
    try:
        return [(i.fingerprint, i.title, i.evidence) for i in s.query(AssuranceInboxItem).filter(
            AssuranceInboxItem.tenant_id == TENANT)]
    finally:
        s.close()


def test_the_detector_finds_what_it_must():
    assert host_addresses({"n": "203.0.113.0/24", "m": "2001:db8:12::/48", "t": "2026-11-20T11:57:00Z"}) == []
    assert host_addresses({"ip": "203.0.113.7"}) == ["203.0.113.7"]
    assert host_addresses(["from 2001:db8::1 today"]) == ["2001:db8::1"]
    assert host_addresses("::ffff:192.0.2.1") == ["::ffff:192.0.2.1"]


@pytest.mark.parametrize("case", CASES["cases"], ids=[c["name"] for c in CASES["cases"]])
def test_no_case_puts_a_full_address_in_evidence(h, case):  # noqa: F811
    case = json.loads(json.dumps(case))
    for i, row in enumerate(case["proxy_logs"]):
        row["_client_ip"] = f"198.51.100.{10 + i}"
    _seed_case(h, case)

    def addresses(s):
        for row in case["proxy_logs"]:
            s.query(ProxyLog).filter(ProxyLog.id == row["id"]).update({ProxyLog.client_ip: row["_client_ip"]})

    h.seed(addresses)
    s = h.Factory()
    try:
        detector.detect_tenant(s, TENANT, now=_t(case["clock"]))
        s.commit()
    finally:
        s.close()
    for fingerprint, title, evidence in _evidence(h):
        assert host_addresses(evidence) == [], (case["name"], fingerprint)
        assert host_addresses(title) == [], (case["name"], fingerprint, title)


def _prefix_cases():
    path = core_repo_path() / "tests" / "fixtures" / "source_network_cases.json"
    if not path.is_file():
        pytest.fail(f"no shared cases at {path} ({core_revision()})")
    cases = json.loads(path.read_text())["prefix_cases"]
    return [c for c in cases if c["source_network"] is not None]


def test_every_shared_address_reaches_the_evidence_as_its_prefix_only(h):  # noqa: F811
    cases = _prefix_cases()
    assert len(cases) >= 20
    now = datetime.now(timezone.utc)
    sid = _group(h, "sys-privacy", ai_system=True, stage="approved")

    def fn(s):
        for i, case in enumerate(cases):
            ref = f"api_key:kp{i}"
            s.add(APIKey(id=f"kp{i}", tenant_id=TENANT, name=f"kp{i}", key_hash=f"hp{i}", key_prefix="sk_x",
                         scope="global", group_id=sid))
            # The key's baseline network, and the case's address a minute ago.
            s.add(CredentialNetworkSighting(
                tenant_id=TENANT, credential_ref=ref, source_network="192.0.2.0/24", network_class="other",
                first_seen=now - timedelta(days=5), last_seen=now - timedelta(minutes=2), calls=9,
                noticed_at=now - timedelta(days=5)))
            s.add(CredentialNetworkSighting(
                tenant_id=TENANT, credential_ref=ref, source_network=case["source_network"],
                network_class=case["network_class"], first_seen=now - timedelta(minutes=1),
                last_seen=now - timedelta(minutes=1), calls=1, noticed_at=now - timedelta(minutes=1)))
            s.add(ProxyLog(
                id=f"plog-{uuid.uuid4().hex[:16]}", tenant_id=TENANT, proxy_type="llm", http_method="POST",
                endpoint="/v1/chat/completions", success=True, end_user_session_id="sess",
                timestamp=now - timedelta(minutes=1), credential_kind="api_key", credential_ref=ref,
                credential_assurance="key", credential_policy_outcome="below_policy",
                client_ip=case["ip"], source_network=case["source_network"], network_class=case["network_class"],
                resource_group_id=sid,
            ))
        s.add(IdentityDetectionCursor(tenant_id=TENANT, sightings_cursor=now - timedelta(minutes=5),
                                      logs_cursor=now - timedelta(minutes=5), rescanned_at=now, updated_at=now))

    h.seed(fn)
    s = h.Factory()
    try:
        detector.detect_tenant(s, TENANT)
        s.commit()
    finally:
        s.close()
    items = _evidence(h)
    raised = {fp.split(":")[1] for fp, _, _ in items}
    assert raised == {"below_policy", "first_seen_network", "concurrent_networks"}
    for fingerprint, title, evidence in items:
        assert host_addresses(evidence) == [], fingerprint
        assert host_addresses(title) == [], (fingerprint, title)
    named = {n["source_network"] for _, _, e in items for n in e.get("networks", [])}
    assert {c["source_network"] for c in cases} <= named
