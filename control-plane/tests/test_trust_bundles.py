# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A SPIFFE issuer's trust settings, its shapes, and the gateway's view of its
trust bundles.

* The issuer answers its grace, its quorum, its certificate revocation mode
  (default `if_published`; `require`; there is no soft-fail mode), its
  distrust state (read-only) and its trust bundle sources.
* Each setting is validated with a coded refusal (`trust_bundle_invalid`
  with `field` and `problem`): `grace_out_of_range`, `quorum_above_sources`,
  `revocation_mode_invalid`, `not_spiffe`, `distrust_read_only`; the first
  draft's `trust_bundle_url` / `trust_bundle_pem` do not exist.
* An issuer verified through trust bundles (`spiffe://<td>`, no JWKS URI) is
  a shape of its own; one with sources keeps its trust domain, its kind and
  no JWKS URI (`jwks_uri_with_trust_bundle`).
* The status route asks the gateway and answers its shape, 503 when it
  cannot, 422 for an issuer with no bundle.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from app.core.admin_user.permissions import Permission
from tests import x509_test_certificates as certs
from tests.pop_admin_harness import (
    IDPS,
    audit_rows,
    core,  # noqa: F401 — fixture
    harness_fixture,
    idp_row,
    pem_source,
    published,  # noqa: F401 — fixture
    refusal,
    spiffe_idp,
)


@pytest.fixture(scope="module")
def h():
    yield from harness_fixture("p5_t4_bundles")


def _patch(h, idp_id, body, tenant="t1"):
    return h.client.patch(f"{IDPS}/{idp_id}", json=body, headers=h.headers(tenant))


def _problem(r, problem, field, code="trust_bundle_invalid", status=422):
    assert r.status_code == status, r.text
    detail = refusal(r)
    assert (detail["code"], detail["problem"], detail["field"]) == (code, problem, field), detail


class TestTheIssuerAnswersItsTrustSettings:
    def test_a_new_issuer_has_the_defaults_and_no_source(self, h):
        idp = spiffe_idp(h)
        assert idp["trust_bundle_grace_s"] == 14400
        assert idp["trust_bundle_quorum"] == 1
        assert idp["certificate_revocation_mode"] == "if_published"
        for field in ("trust_bundle_distrusted_at", "trust_bundle_distrusted_by", "trust_bundle_distrust_reason",
                      "trust_bundle_retrusted_at"):
            assert idp[field] is None
        assert idp["trust_bundle_sources"] == []

    def test_the_get_the_list_and_the_patch_carry_them(self, h):
        idp = spiffe_idp(h, trust_bundle_grace_s=600, certificate_revocation_mode="require")
        got = h.client.get(f"{IDPS}/{idp['id']}", headers=h.headers()).json()["idp"]
        listed = h.client.get(IDPS, headers=h.headers()).json()["idps"][idp["id"]]
        assert got == listed
        assert (got["trust_bundle_grace_s"], got["certificate_revocation_mode"]) == (600, "require")
        patched = _patch(h, idp["id"], {"trust_bundle_grace_s": 0}).json()["idp"]
        assert patched["trust_bundle_grace_s"] == 0 and idp_row(h, idp["id"]).trust_bundle_grace_s == 0

    def test_an_oidc_issuer_has_them_too_at_their_defaults(self, h):
        r = h.client.post(IDPS, json={"name": "plain", "issuer": "https://plain-oidc.example", "type": "manual",
                                      "protocol": "oidc", "enabled": True}, headers=h.headers())
        assert r.status_code == 201, r.text
        assert r.json()["idp"]["certificate_revocation_mode"] == "if_published"


class TestValidation:
    @pytest.mark.parametrize("grace", [-1, 86401])
    def test_a_grace_out_of_range(self, h, grace):
        idp = spiffe_idp(h)
        _problem(_patch(h, idp["id"], {"trust_bundle_grace_s": grace}), "grace_out_of_range", "trust_bundle_grace_s")
        assert idp_row(h, idp["id"]).trust_bundle_grace_s == 14400

    @pytest.mark.parametrize("grace", [0, 86400])
    def test_the_grace_bounds_are_accepted(self, h, grace):
        idp = spiffe_idp(h)
        assert _patch(h, idp["id"], {"trust_bundle_grace_s": grace}).status_code == 200

    def test_a_grace_out_of_range_on_create(self, h):
        r = h.client.post(IDPS, json={"name": "g", "issuer": "spiffe://g.example", "type": "manual",
                                      "enabled": True, "workload_kind": "spiffe", "spiffe_trust_domain": "g.example",
                                      "trust_bundle_grace_s": 90000}, headers=h.headers())
        _problem(r, "grace_out_of_range", "trust_bundle_grace_s")

    def test_a_quorum_above_the_sources(self, h):
        idp = spiffe_idp(h)
        _problem(_patch(h, idp["id"], {"trust_bundle_quorum": 2}), "quorum_above_sources", "trust_bundle_quorum")
        pem_source(h, idp["id"], label="one")
        pem_source(h, idp["id"], label="two")
        assert _patch(h, idp["id"], {"trust_bundle_quorum": 2}).status_code == 200
        _problem(_patch(h, idp["id"], {"trust_bundle_quorum": 3}), "quorum_above_sources", "trust_bundle_quorum")

    def test_a_create_is_held_to_a_quorum_of_one(self, h):
        r = h.client.post(IDPS, json={"name": "q", "issuer": "spiffe://q.example", "type": "manual",
                                      "enabled": True, "workload_kind": "spiffe", "spiffe_trust_domain": "q.example",
                                      "trust_bundle_quorum": 2}, headers=h.headers())
        _problem(r, "quorum_above_sources", "trust_bundle_quorum")

    def test_a_revocation_mode_that_does_not_exist(self, h):
        idp = spiffe_idp(h)
        # No soft-fail mode exists.
        for mode in ("soft_fail", "off", ""):
            _problem(_patch(h, idp["id"], {"certificate_revocation_mode": mode}), "revocation_mode_invalid",
                     "certificate_revocation_mode")

    def test_a_trust_setting_of_an_issuer_that_is_not_spiffe(self, h):
        r = h.client.post(IDPS, json={"name": "k8s", "issuer": "https://k8s.example", "type": "manual",
                                      "enabled": True, "workload_kind": "kubernetes",
                                      "jwks_uri": "https://k8s.example/keys", "workload_audiences": ["b"],
                                      "trust_bundle_grace_s": 60}, headers=h.headers())
        _problem(r, "not_spiffe", "trust_bundle_grace_s")

    @pytest.mark.parametrize("field", ["trust_bundle_distrusted_at", "trust_bundle_distrusted_by",
                                       "trust_bundle_distrust_reason", "trust_bundle_retrusted_at"])
    def test_the_distrust_fields_are_read_only(self, h, field):
        idp = spiffe_idp(h)
        _problem(_patch(h, idp["id"], {field: None}), "distrust_read_only", field)
        r = h.client.post(IDPS, json={"name": "d", "issuer": "spiffe://d.example", "type": "manual", "enabled": True,
                                      "workload_kind": "spiffe", "spiffe_trust_domain": "d.example",
                                      field: "2026-01-01T00:00:00Z"}, headers=h.headers())
        _problem(r, "distrust_read_only", field)

    @pytest.mark.parametrize("field", ["trust_bundle_url", "trust_bundle_pem"])
    def test_the_first_drafts_bundle_fields_do_not_exist(self, h, field):
        idp = spiffe_idp(h)
        r = _patch(h, idp["id"], {field: "https://bundle.example"})
        assert r.status_code == 422 and isinstance(r.json()["detail"], list), r.text

    def test_the_audit_entry_names_the_grace_before_and_after(self, h):
        idp = spiffe_idp(h)
        assert _patch(h, idp["id"], {"trust_bundle_grace_s": 3600}).status_code == 200
        entry = [r for r in audit_rows(h, "t1", "idp_update") if r.resource_id == idp["id"]][-1]
        assert entry.details["changes"]["trust_bundle_grace_s"] == {"old": 14400, "new": 3600}


class TestShapes:
    def test_an_x509_only_issuer_needs_no_audience_and_no_jwks(self, h):
        idp = spiffe_idp(h)
        assert idp["issuer"].startswith("spiffe://") and idp["jwks_uri"] is None and idp["workload_audiences"] == []

    def test_an_https_issuer_without_jwks_needs_an_audience(self, h):
        r = h.client.post(IDPS, json={"name": "a", "issuer": "https://a-td.example", "type": "manual", "enabled": True,
                                      "workload_kind": "spiffe", "spiffe_trust_domain": "a-td.example"},
                          headers=h.headers())
        assert r.status_code == 422 and refusal(r)["field"] == "workload_audiences", r.text

    def test_a_spiffe_issuer_of_another_trust_domain_is_refused(self, h):
        r = h.client.post(IDPS, json={"name": "b", "issuer": "spiffe://other.example", "type": "manual",
                                      "enabled": True, "workload_kind": "spiffe", "spiffe_trust_domain": "b.example"},
                          headers=h.headers())
        assert r.status_code == 422 and refusal(r)["field"] == "issuer", r.text

    def test_a_spiffe_issuer_with_a_jwks_uri_is_refused(self, h):
        r = h.client.post(IDPS, json={"name": "c", "issuer": "spiffe://c.example", "type": "manual", "enabled": True,
                                      "workload_kind": "spiffe", "spiffe_trust_domain": "c.example",
                                      "jwks_uri": "https://c.example/keys", "workload_audiences": ["x"]},
                          headers=h.headers())
        assert r.status_code == 422 and refusal(r)["field"] == "jwks_uri", r.text

    def test_an_issuer_with_sources_keeps_no_jwks_uri(self, h):
        idp = spiffe_idp(h, workload_audiences=["brutor"])
        pem_source(h, idp["id"])
        r = _patch(h, idp["id"], {"jwks_uri": "https://keys.example/jwks"})
        _problem(r, "jwks_uri_with_trust_bundle", "jwks_uri", code="idp_preset_invalid")

    def test_an_issuer_with_a_jwks_uri_takes_no_source(self, h):
        idp = spiffe_idp(h, jwks=True)
        r = h.client.post(f"{IDPS}/{idp['id']}/trust-bundle-sources",
                          json={"kind": "pem", "label": "x", "pem": certs.authority().pem}, headers=h.headers())
        _problem(r, "jwks_uri_with_trust_bundle", "jwks_uri", code="idp_preset_invalid")

    def test_an_issuer_with_sources_keeps_its_trust_domain_and_kind(self, h):
        idp = spiffe_idp(h)
        pem_source(h, idp["id"])
        _problem(_patch(h, idp["id"], {"spiffe_trust_domain": "moved.example", "issuer": "spiffe://moved.example"}),
                 "trust_domain_has_sources", "spiffe_trust_domain")
        _problem(_patch(h, idp["id"], {"workload_kind": None, "spiffe_trust_domain": None,
                                       "issuer": "https://plain.example"}), "not_spiffe", "workload_kind")


STATUS = {
    "state": "degraded", "instance_id": "core-7", "quorum": 1, "grace_s": 14400,
    "authorities": [{"subject": "CN=root", "sha256": "ab" * 32, "not_after": "2027-01-01T00:00:00Z", "sources": 2}],
    "jwt_authorities": [{"kid": "k1", "kty": "EC", "alg": "ES256", "thumbprint": "t", "sources": 1}],
    "jwt_kid_conflicts": [],
    "sources": [{"id": "tbsrc-1", "kind": "https_web", "label": "spire", "state": "stale", "verified_with": "webpki",
                 "authorities": [], "jwt_authorities": [], "sequence": 4, "refresh_hint_s": 300,
                 "last_success_at": None, "last_attempt_at": None, "first_failure_at": None, "stale_after": None,
                 "last_error": "fetch_failed", "dropped_expired": [], "snapshot_at": None}],
    "distrusted_at": None, "distrusted_by": None, "distrust_reason": None, "retrusted_at": None,
    "revocation": {"mode": "if_published", "crls": [], "ocsp": {"responders": 0, "cached_responses": 0,
                                                                  "last_error": None}},
    "denials": 3,
}


CORE = Path(__file__).resolve().parents[2] / "core-gateway"


def _core_status_members(path: str, *anchors: str) -> set:
    """The top-level members of a status answer the Core Gateway writes: the
    `json!({...})` object that follows the anchors, in turn, in its source."""
    import re

    body = (CORE / path).read_text()
    for anchor in anchors:
        body = body[body.index(anchor):]
    body = body[body.index("json!({") + len("json!({"):]
    depth, end = 1, 0
    for end, char in enumerate(body):
        depth += {"{": 1, "}": -1}.get(char, 0)
        if depth == 0:
            break
    top, depth = [], 0
    for line in body[:end].splitlines():
        if depth == 0:
            top.append(line)
        depth += line.count("{") + line.count("[") - line.count("}") - line.count("]")
    return {m.group(1) for line in top for m in [re.match(r'\s*"([a-z_]+)":', line)] if m}


class TestTheCoresAnswer:
    """The route reads the answer the Core Gateway writes, member by member:
    a member the response model does not declare would be dropped."""

    @pytest.mark.parametrize(
        "path,anchors",
        [
            # The status of an issuer the replica holds.
            ("src/mtls/bundles.rs", ("pub fn status(", "Some(json!({")),
            # An issuer the replica has not loaded yet.
            ("src/routes/identity_internal.rs", ("SELECT 1 FROM idp_servers", "Ok(Some(_)) => (")),
        ],
    )
    def test_every_member_of_the_cores_answer_is_declared(self, path, anchors):
        from app.api.v1.models.admin.idp_server import TrustBundleStatusResponse

        members = _core_status_members(path, *anchors)
        assert "instance_id" in members and "state" in members, members
        assert members <= set(TrustBundleStatusResponse.model_fields), members - set(
            TrustBundleStatusResponse.model_fields
        )

    def test_the_recorded_answer_is_the_cores_shape(self):
        assert set(STATUS) == _core_status_members("src/mtls/bundles.rs", "pub fn status(", "Some(json!({")


class TestTheStatusRoute:
    def test_it_asks_the_gateway_for_the_issuer_and_answers_its_shape(self, h, core):
        idp = spiffe_idp(h)
        pem_source(h, idp["id"])
        core.set(f"/v1/internal/identity/trust-bundles/{idp['id']}", STATUS)
        r = h.client.get(f"{IDPS}/{idp['id']}/trust-bundle-status", headers=h.headers())
        assert r.status_code == 200, r.text
        assert r.json() == {**STATUS, "detail": None}
        assert core.received[-1]["tenant"] == "t1" and core.received[-1]["method"] == "GET"

    def test_an_unreachable_gateway_is_503(self, h, core):
        import httpx

        idp = spiffe_idp(h)
        pem_source(h, idp["id"])
        core.raises = httpx.ConnectError("down")
        r = h.client.get(f"{IDPS}/{idp['id']}/trust-bundle-status", headers=h.headers())
        assert r.status_code == 503 and refusal(r)["code"] == "trust_bundle_status_core_unavailable"

    def test_an_answer_that_is_not_a_status_is_503(self, h, core):
        idp = spiffe_idp(h)
        pem_source(h, idp["id"])
        core.set(f"/v1/internal/identity/trust-bundles/{idp['id']}", {"state": "fine"})
        r = h.client.get(f"{IDPS}/{idp['id']}/trust-bundle-status", headers=h.headers())
        assert r.status_code == 503 and refusal(r)["code"] == "trust_bundle_status_core_unavailable"

    def test_a_replica_that_has_not_loaded_it_says_not_loaded(self, h, core):
        idp = spiffe_idp(h)
        pem_source(h, idp["id"])
        r = h.client.get(f"{IDPS}/{idp['id']}/trust-bundle-status", headers=h.headers())
        assert r.status_code == 200 and r.json()["state"] == "not_loaded"

    def test_a_spiffe_issuer_with_no_source_is_not_loaded(self, h, core):
        idp = spiffe_idp(h, trust_bundle_grace_s=600)
        r = h.client.get(f"{IDPS}/{idp['id']}/trust-bundle-status", headers=h.headers())
        assert r.status_code == 200, r.text
        body = r.json()
        assert (body["state"], body["sources"], body["detail"]) == ("not_loaded", [], "no_trust_bundle_source")
        assert (body["quorum"], body["grace_s"], body["instance_id"]) == (1, 600, None)
        # Nothing to ask the gateway: it reads only issuers that have sources.
        assert core.received == []

    def test_an_answer_with_sources_carries_no_detail(self, h, core):
        idp = spiffe_idp(h)
        pem_source(h, idp["id"])
        core.set(f"/v1/internal/identity/trust-bundles/{idp['id']}", STATUS)
        assert h.client.get(f"{IDPS}/{idp['id']}/trust-bundle-status", headers=h.headers()).json()["detail"] is None

    def test_an_issuer_that_is_not_spiffe_has_no_bundle(self, h, core):
        r = h.client.post(IDPS, json={"name": "plain", "issuer": "https://plain-status.example", "type": "manual",
                                      "protocol": "oidc", "enabled": True}, headers=h.headers())
        idp = r.json()["idp"]
        r = h.client.get(f"{IDPS}/{idp['id']}/trust-bundle-status", headers=h.headers())
        assert r.status_code == 422 and refusal(r)["code"] == "trust_bundle_not_configured"
        assert core.received == []

    def test_another_tenants_issuer_is_404(self, h, core):
        idp = spiffe_idp(h, "t2")
        assert h.client.get(f"{IDPS}/{idp['id']}/trust-bundle-status", headers=h.headers("t1")).status_code == 404

    def test_it_needs_the_read_permission(self, h, core):
        idp = spiffe_idp(h)
        limited = h.limited_headers("t1", [Permission.IDP_SERVER_UPDATE])
        assert h.client.get(f"{IDPS}/{idp['id']}/trust-bundle-status", headers=limited).status_code == 403


def test_the_model_serializes_the_trust_settings_and_the_distrust_state():
    from datetime import datetime, timezone

    from app.database.models.idp_server import IdPServer

    at = datetime(2026, 11, 23, 8, 0, tzinfo=timezone.utc)
    data = IdPServer(
        id="idp-x", tenant_id="t", name="x", issuer="spiffe://x.example", type="manual",
        trust_bundle_grace_s=60, trust_bundle_quorum=2, certificate_revocation_mode="require",
        trust_bundle_distrusted_at=at, trust_bundle_distrusted_by="admin", trust_bundle_distrust_reason="leak",
        trust_bundle_retrusted_at=None,
    ).to_dict()
    assert (data["trust_bundle_grace_s"], data["trust_bundle_quorum"], data["certificate_revocation_mode"]) == (
        60, 2, "require")
    assert data["trust_bundle_distrusted_at"] == at.isoformat()
    assert (data["trust_bundle_distrusted_by"], data["trust_bundle_distrust_reason"]) == ("admin", "leak")
    assert data["trust_bundle_retrusted_at"] is None
