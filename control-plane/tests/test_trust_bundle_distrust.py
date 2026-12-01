# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Distrust now and re-trust of a SPIFFE trust domain
(`/v1/admin/idps/{idp_id}/trust-bundle/distrust` and `/retrust`).

* A distrust is one transaction: the three distrust columns, the deleted
  snapshots, the audit entry (before and after, the reason), the critical
  Inbox item; the change notification after it. It needs no gateway.
* A re-trust names the trust domain and the new material of every source
  that has material (and of no other); it replaces that material, deletes
  the snapshots, clears the distrust, records the re-trust instant, resolves
  the Inbox item with a trail event, and answers `awaiting_fetch`.
* Every refusal, the permission (`idp:server:update`) and tenant isolation.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from app.core.admin_user.permissions import Permission
from app.database.models.assurance_inbox import AssuranceInboxItem
from app.database.models.idp_trust_bundle_snapshot import IdPTrustBundleSnapshot
from tests import x509_test_certificates as certs
from tests.pop_admin_harness import (
    IDPS,
    add_source,
    audit_rows,
    harness_fixture,
    idp_row,
    no_core,  # noqa: F401 — fixture
    pem_source,
    published,  # noqa: F401 — fixture
    refusal,
    source_rows,
    spiffe_idp,
    unique,
)


@pytest.fixture(scope="module")
def h():
    yield from harness_fixture("p5_t4_distrust")


def _distrust(h, idp_id, reason="key leaked", tenant="t1", headers=None):
    return h.client.post(f"{IDPS}/{idp_id}/trust-bundle/distrust", json={"reason": reason},
                         headers=headers or h.headers(tenant))


def _retrust(h, idp_id, body, tenant="t1", headers=None):
    return h.client.post(f"{IDPS}/{idp_id}/trust-bundle/retrust", json=body, headers=headers or h.headers(tenant))


def _items(h, idp_id):
    s = h.Factory()
    try:
        rows = s.query(AssuranceInboxItem).filter(
            AssuranceInboxItem.fingerprint == f"identity:trust_bundle_distrusted:{idp_id}"
        ).all()
        for r in rows:
            s.expunge(r)
        return rows
    finally:
        s.close()


def _snapshot(h, source_id):
    h.seed(lambda s: s.add(IdPTrustBundleSnapshot(
        source_id=source_id, tenant_id="t1", bundle_document='{"keys":[]}', sequence=2,
        fetched_at=datetime.now(timezone.utc), instance_id="core-1")))


def _snapshots(h, ids):
    s = h.Factory()
    try:
        return s.query(IdPTrustBundleSnapshot).filter(IdPTrustBundleSnapshot.source_id.in_(ids)).count()
    finally:
        s.close()


def _configured(h):
    idp = spiffe_idp(h)
    td = idp["spiffe_trust_domain"]
    pem = pem_source(h, idp["id"])
    web = add_source(h, idp["id"], kind="https_web", label="web", url=f"https://web{unique()}.example/b")
    own = add_source(h, idp["id"], kind="https_spiffe", label="own", url=f"https://own{unique()}.example/b",
                     endpoint_spiffe_id=f"spiffe://{td}/spire/server", bootstrap_pem=certs.authority().pem)
    for src in (web, own):
        _snapshot(h, src["id"])
    return idp, pem, web, own


class TestDistrust:
    def test_one_transaction_and_a_notification_with_no_gateway(self, h, published, no_core):
        idp, pem, web, own = _configured(h)
        published.clear()
        r = _distrust(h, idp["id"], reason="the CA key leaked")
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["distrust"]["effective_within_s"] == 30
        assert body["idp"]["trust_bundle_distrust_reason"] == "the CA key leaked"
        assert body["idp"]["trust_bundle_distrusted_by"] == "admin_t1"
        row = idp_row(h, idp["id"])
        assert row.trust_bundle_distrusted_at is not None and row.trust_bundle_distrust_reason == "the CA key leaked"
        assert _snapshots(h, [web["id"], own["id"]]) == 0
        assert published == [("idp_server", "t1", idp["id"], "update")]
        [entry] = [e for e in audit_rows(h, "t1", "idp.trust_bundle.distrust") if e.resource_id == idp["id"]]
        assert entry.details["before"]["trust_bundle_distrusted_at"] is None
        assert entry.details["after"]["trust_bundle_distrust_reason"] == "the CA key leaked"
        assert entry.details["reason"] == "the CA key leaked"
        [item] = _items(h, idp["id"])
        assert (item.category, item.severity, item.state, item.ai_system_id) == ("identity", "critical", "open", None)
        assert item.evidence["trust_domain"] == idp["spiffe_trust_domain"]
        assert item.evidence["distrusted_by"] == "admin_t1" and item.evidence["reason"] == "the CA key leaked"

    def test_twice_is_409(self, h):
        idp, *_ = _configured(h)
        assert _distrust(h, idp["id"]).status_code == 200
        r = _distrust(h, idp["id"])
        assert r.status_code == 409 and refusal(r)["code"] == "trust_bundle_already_distrusted"

    def test_an_issuer_with_no_bundle(self, h):
        idp = spiffe_idp(h)
        r = _distrust(h, idp["id"])
        assert r.status_code == 422 and refusal(r)["code"] == "trust_bundle_not_configured"
        assert idp_row(h, idp["id"]).trust_bundle_distrusted_at is None

    @pytest.mark.parametrize("body", [{"reason": ""}, {"reason": "x" * 501}, {}, {"reason": "x", "now": True}])
    def test_the_body(self, h, body):
        idp, *_ = _configured(h)
        r = h.client.post(f"{IDPS}/{idp['id']}/trust-bundle/distrust", json=body, headers=h.headers())
        assert r.status_code == 422
        assert idp_row(h, idp["id"]).trust_bundle_distrusted_at is None


class TestRetrust:
    def _material(self, pem, own):
        return [{"id": pem["id"], "pem": certs.authority("new root").pem},
                {"id": own["id"], "bootstrap_pem": certs.authority("new bootstrap").pem}]

    def test_it_replaces_the_material_and_awaits_a_fetch(self, h, published):
        idp, pem, web, own = _configured(h)
        assert _distrust(h, idp["id"]).status_code == 200
        _snapshot(h, web["id"])
        published.clear()
        r = _retrust(h, idp["id"], {"confirm_trust_domain": idp["spiffe_trust_domain"],
                                    "sources": self._material(pem, own)})
        assert r.status_code == 200, r.text
        assert r.json()["state_hint"] == "awaiting_fetch"
        row = idp_row(h, idp["id"])
        assert row.trust_bundle_distrusted_at is None and row.trust_bundle_distrust_reason is None
        assert row.trust_bundle_retrusted_at is not None
        rows = {s.id: s for s in source_rows(h, idp["id"])}
        assert "CN=new root" in str(r.json()["idp"]["trust_bundle_sources"])
        assert rows[web["id"]].url == web["url"]
        assert _snapshots(h, [web["id"], own["id"]]) == 0
        assert published == [("idp_server", "t1", idp["id"], "update")]
        [entry] = [e for e in audit_rows(h, "t1", "idp.trust_bundle.retrust") if e.resource_id == idp["id"]]
        assert entry.details["before"]["trust_bundle_distrusted_at"] is not None
        assert entry.details["after"]["trust_bundle_retrusted_at"] is not None
        assert "BEGIN CERTIFICATE" not in str(entry.details)
        [item] = _items(h, idp["id"])
        assert item.state == "resolved"

    def test_a_wrong_trust_domain(self, h):
        idp, pem, _web, own = _configured(h)
        _distrust(h, idp["id"])
        r = _retrust(h, idp["id"], {"confirm_trust_domain": "typo.example", "sources": self._material(pem, own)})
        assert r.status_code == 422 and refusal(r)["problem"] == "confirm_mismatch"
        assert idp_row(h, idp["id"]).trust_bundle_distrusted_at is not None

    def test_every_source_with_material_needs_it(self, h):
        idp, pem, _web, own = _configured(h)
        _distrust(h, idp["id"])
        r = _retrust(h, idp["id"], {"confirm_trust_domain": idp["spiffe_trust_domain"],
                                    "sources": self._material(pem, own)[:1]})
        assert r.status_code == 422 and refusal(r)["problem"] == "source_material_required"
        r = _retrust(h, idp["id"], {"confirm_trust_domain": idp["spiffe_trust_domain"],
                                    "sources": [{"id": pem["id"]}, self._material(pem, own)[1]]})
        assert r.status_code == 422 and refusal(r)["problem"] == "source_material_required"

    def test_no_material_for_a_source_that_takes_none(self, h):
        idp, pem, web, own = _configured(h)
        _distrust(h, idp["id"])
        r = _retrust(h, idp["id"], {"confirm_trust_domain": idp["spiffe_trust_domain"],
                                    "sources": [*self._material(pem, own), {"id": web["id"], "pem": certs.authority().pem}]})
        assert r.status_code == 422 and refusal(r)["problem"] == "source_material_forbidden"
        r = _retrust(h, idp["id"], {"confirm_trust_domain": idp["spiffe_trust_domain"],
                                    "sources": [{"id": pem["id"], "bootstrap_pem": certs.authority().pem},
                                                self._material(pem, own)[1]]})
        assert r.status_code == 422 and refusal(r)["problem"] == "source_material_forbidden"

    def test_an_unknown_source(self, h):
        idp, pem, _web, own = _configured(h)
        other, *_ = _configured(h)
        _distrust(h, idp["id"])
        r = _retrust(h, idp["id"], {"confirm_trust_domain": idp["spiffe_trust_domain"],
                                    "sources": [*self._material(pem, own), {"id": "tbsrc-nope", "pem": "x"}]})
        assert r.status_code == 422 and refusal(r)["problem"] == "source_unknown"

    def test_the_new_material_is_validated(self, h):
        idp, pem, _web, own = _configured(h)
        _distrust(h, idp["id"])
        r = _retrust(h, idp["id"], {"confirm_trust_domain": idp["spiffe_trust_domain"],
                                    "sources": [{"id": pem["id"], "pem": "garbage"}, self._material(pem, own)[1]]})
        assert r.status_code == 422 and refusal(r)["problem"] == "pem_unreadable"

    def test_not_distrusted_is_409(self, h):
        idp, pem, _web, own = _configured(h)
        r = _retrust(h, idp["id"], {"confirm_trust_domain": idp["spiffe_trust_domain"], "sources": []})
        assert r.status_code == 409 and refusal(r)["code"] == "trust_bundle_not_distrusted"

    def test_an_endpoint_only_issuer_takes_no_material(self, h):
        idp = spiffe_idp(h)
        add_source(h, idp["id"], kind="https_web", label="web", url=f"https://w{unique()}.example/b")
        _distrust(h, idp["id"])
        r = _retrust(h, idp["id"], {"confirm_trust_domain": idp["spiffe_trust_domain"], "sources": []})
        assert r.status_code == 200, r.text

    def test_the_first_drafts_body_does_not_exist(self, h):
        idp = spiffe_idp(h)
        pem_source(h, idp["id"])
        _distrust(h, idp["id"])
        r = _retrust(h, idp["id"], {"confirm_trust_domain": idp["spiffe_trust_domain"],
                                    "trust_bundle_pem": certs.authority().pem})
        assert r.status_code == 422 and isinstance(r.json()["detail"], list)


class TestPermissionsAndIsolation:
    @pytest.mark.parametrize("held", [Permission.IDP_SERVER_READ, Permission.IDP_SERVER_TEST])
    def test_both_need_the_update_permission(self, h, held):
        idp, *_ = _configured(h)
        limited = h.limited_headers("t1", [held])
        assert _distrust(h, idp["id"], headers=limited).status_code == 403
        assert _retrust(h, idp["id"], {"confirm_trust_domain": "x", "sources": []}, headers=limited).status_code == 403
        assert idp_row(h, idp["id"]).trust_bundle_distrusted_at is None

    def test_the_update_permission_alone_is_enough(self, h):
        idp, *_ = _configured(h)
        limited = h.limited_headers("t1", [Permission.IDP_SERVER_UPDATE])
        assert _distrust(h, idp["id"], headers=limited).status_code == 200

    def test_another_tenants_issuer_is_404(self, h):
        idp = spiffe_idp(h, "t2")
        pem_source(h, idp["id"], tenant="t2")
        assert _distrust(h, idp["id"], tenant="t1").status_code == 404
        assert _retrust(h, idp["id"], {"confirm_trust_domain": "x", "sources": []}, tenant="t1").status_code == 404
        assert idp_row(h, idp["id"]).trust_bundle_distrusted_at is None
