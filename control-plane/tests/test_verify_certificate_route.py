# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`POST /v1/admin/idps/{idp_id}/verify-certificate`: the gateway's verdict on a
certificate chain, passed on in its shape, with the leaf's full `x5t#S256`
at the top (what a denial names); nothing of the certificate is stored or
audited beyond the provider, whether it verified and the failed checks.
"""

from __future__ import annotations

import httpx
import pytest

from app.core.admin_user.permissions import Permission
from tests import x509_test_certificates as certs
from tests.pop_admin_harness import IDPS, audit_rows, core, harness_fixture, refusal, spiffe_idp  # noqa: F401

PATH = "/v1/internal/identity/verify-certificate"

#: A verdict in the gateway's shape (its x5t#S256 among the certificate's facts).
ANSWER = {
    "verified": False,
    "checks": [
        {"check": "format", "status": "pass", "detail": ""},
        {"check": "chain", "status": "pass", "detail": ""},
        {"check": "denied", "status": "fail", "detail": "certificate_denied: the certificate is denied"},
        {"check": "agent", "status": "skipped", "detail": ""},
    ],
    "certificate": {"spiffe_id": "spiffe://a.example/w", "sha256_prefix": "0123456789abcdef",
                    "x5t_s256": "A" * 43, "not_before": "2026-11-22T10:00:00+00:00",
                    "not_after": "2026-11-22T11:00:00+00:00", "lifetime_s": 3600},
    "agent": None,
    "credential_binding": None,
    "acting_group": None,
    "level": None,
    "verdict": None,
    "note": "A certificate is public: this checks the chain and the mapping, not possession of the key.",
}


@pytest.fixture(scope="module")
def h():
    yield from harness_fixture("p5_t4_verify_cert")


def _verify(h, idp_id, pem, tenant="t1", headers=None, group=None):
    return h.client.post(f"{IDPS}/{idp_id}/verify-certificate",
                         json={"certificate_pem": pem, "resource_group_id": group}, headers=headers or h.headers(tenant))


def test_it_asks_the_gateway_and_answers_its_verdict(h, core):
    idp = spiffe_idp(h)
    core.set(PATH, ANSWER)
    pem = certs.svid("spiffe://a.example/w", certs.authority()).pem
    r = _verify(h, idp["id"], pem, group="grp-1")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["x5t_s256"] == "A" * 43 and body["certificate"]["x5t_s256"] == "A" * 43
    assert [c["check"] for c in body["checks"]] == ["format", "chain", "denied", "agent"]
    assert body["note"] == ANSWER["note"]
    [sent] = core.received
    assert sent["body"] == {"idp_server_id": idp["id"], "certificate_pem": pem, "resource_group_id": "grp-1"}
    assert sent["tenant"] == "t1"


def test_the_audit_entry_names_no_certificate(h, core):
    idp = spiffe_idp(h)
    core.set(PATH, ANSWER)
    pem = certs.svid("spiffe://a.example/w", certs.authority()).pem
    assert _verify(h, idp["id"], pem).status_code == 200
    [entry] = [e for e in audit_rows(h, "t1", "idp_verify_certificate") if e.resource_id == idp["id"]]
    assert entry.details["verified"] is False and entry.details["failed_checks"] == ["denied"]
    assert "BEGIN" not in str(entry.details) and "spiffe://a.example/w" not in str(entry.details)


def test_an_unreachable_gateway_is_503(h, core):
    idp = spiffe_idp(h)
    core.raises = httpx.ConnectError("down")
    r = _verify(h, idp["id"], certs.authority().pem)
    assert r.status_code == 503 and refusal(r)["code"] == "verify_certificate_core_unavailable"


def test_an_answer_that_is_not_a_verdict_is_503(h, core):
    idp = spiffe_idp(h)
    core.set(PATH, {"verified": "maybe"})
    r = _verify(h, idp["id"], certs.authority().pem)
    assert r.status_code == 503 and refusal(r)["code"] == "verify_certificate_core_unavailable"


@pytest.mark.parametrize("pem", ["", "x" * (64 * 1024 + 1)])
def test_the_size(h, core, pem):
    idp = spiffe_idp(h)
    r = _verify(h, idp["id"], pem)
    assert r.status_code == 422 and refusal(r)["code"] == "verify_certificate_invalid"
    assert "xxxx" not in r.text
    assert core.received == []


def test_another_tenants_issuer_is_404(h, core):
    idp = spiffe_idp(h, "t2")
    assert _verify(h, idp["id"], certs.authority().pem, tenant="t1").status_code == 404
    assert core.received == []


@pytest.mark.parametrize("held", [Permission.IDP_SERVER_READ, Permission.IDP_SERVER_UPDATE])
def test_it_needs_the_test_permission(h, core, held):
    idp = spiffe_idp(h)
    r = _verify(h, idp["id"], certs.authority().pem, headers=h.limited_headers("t1", [held]))
    assert r.status_code == 403


def test_the_body_refuses_other_fields(h, core):
    idp = spiffe_idp(h)
    r = h.client.post(f"{IDPS}/{idp['id']}/verify-certificate",
                      json={"certificate_pem": "x", "private_key": "y"}, headers=h.headers())
    assert r.status_code == 422 and isinstance(r.json()["detail"], list)
