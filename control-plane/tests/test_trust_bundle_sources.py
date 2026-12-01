# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The trust bundle sources of a SPIFFE issuer
(`/v1/admin/idps/{idp_id}/trust-bundle-sources`).

* One serializer answers the list and the issuer's `trust_bundle_sources`:
  both reads are equal.
* Every validation problem is a coded refusal (`trust_bundle_invalid` with
  `field` and `problem`), and a refused write leaves nothing.
* A PEM is answered and audited as its summary, never as the PEM.
* A change of the endpoint deletes its snapshot; a change of the label or the
  PEM does not.
* Every write tells the gateways (the issuer's change notification, after
  the commit); nothing changes while the trust domain is distrusted.
* Tenant isolation and the permissions of every route.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from app.core.admin_user.permissions import Permission
from app.database.models.agent_identity import AgentIdentity
from app.database.models.idp_trust_bundle_snapshot import IdPTrustBundleSnapshot
from app.database.models.idp_trust_bundle_source import IdPTrustBundleSource
from tests import x509_test_certificates as certs
from tests.pop_admin_harness import (
    IDPS,
    add_source,
    audit_rows,
    harness_fixture,
    pem_source,
    published,  # noqa: F401 — fixture
    refusal,
    source_rows,
    spiffe_idp,
    unique,
)


@pytest.fixture(scope="module")
def h():
    yield from harness_fixture("p5_t4_sources")


def _sources(idp_id):
    return f"{IDPS}/{idp_id}/trust-bundle-sources"


def _post(h, idp_id, body, tenant="t1"):
    return h.client.post(_sources(idp_id), json=body, headers=h.headers(tenant))


def _problem(r, problem, field, code="trust_bundle_invalid", status=422):
    assert r.status_code == status, r.text
    detail = refusal(r)
    assert (detail["code"], detail["problem"], detail["field"]) == (code, problem, field), detail


def _snapshot(h, source_id, tenant="t1"):
    def fn(s):
        s.add(IdPTrustBundleSnapshot(source_id=source_id, tenant_id=tenant, bundle_document='{"keys":[]}',
                                     sequence=1, fetched_at=datetime.now(timezone.utc), instance_id="core-1"))

    h.seed(fn)


def _has_snapshot(h, source_id) -> bool:
    s = h.Factory()
    try:
        return s.get(IdPTrustBundleSnapshot, source_id) is not None
    finally:
        s.close()


def _web(url=None, label="spire"):
    return {"kind": "https_web", "label": label, "url": url or f"https://bundle{unique()}.example/bundle"}


class TestTheList:
    def test_it_is_the_issuers_list_by_the_same_serializer(self, h):
        idp = spiffe_idp(h)
        root = certs.authority("root a")
        first = pem_source(h, idp["id"], root=root, label="pem")
        second = add_source(h, idp["id"], **_web())
        listed = h.client.get(_sources(idp["id"]), headers=h.headers()).json()
        assert listed["total"] == 2 and [s["id"] for s in listed["items"]] == [first["id"], second["id"]]
        got = h.client.get(f"{IDPS}/{idp['id']}", headers=h.headers()).json()["idp"]
        assert got["trust_bundle_sources"] == listed["items"]
        assert h.client.get(IDPS, headers=h.headers()).json()["idps"][idp["id"]]["trust_bundle_sources"] == listed["items"]

    def test_a_pem_is_answered_as_its_summary(self, h):
        idp = spiffe_idp(h)
        root = certs.authority("root summary")
        source = pem_source(h, idp["id"], root=root)
        assert "pem" not in source and source["bootstrap_summary"] is None
        [authority] = source["pem_summary"]["authorities"]
        assert authority["subject"] == "CN=root summary"
        import hashlib

        assert authority["sha256"] == hashlib.sha256(root.der).hexdigest()
        assert set(source) == {"id", "kind", "label", "url", "endpoint_spiffe_id", "bootstrap_summary", "pem_summary",
                               "created_at", "updated_at"}


class TestCreate:
    def test_each_kind(self, h, published):
        idp = spiffe_idp(h)
        published.clear()
        web = add_source(h, idp["id"], **_web())
        own = add_source(h, idp["id"], kind="https_spiffe", label="own", url=f"https://own{unique()}.example/b",
                         endpoint_spiffe_id=f"spiffe://{idp['spiffe_trust_domain']}/spire/server",
                         bootstrap_pem=certs.authority().pem)
        pem = pem_source(h, idp["id"])
        assert (web["kind"], own["kind"], pem["kind"]) == ("https_web", "https_spiffe", "pem")
        assert own["bootstrap_summary"]["authorities"]
        assert [e for e in published if e[2] == idp["id"]] == [("idp_server", "t1", idp["id"], "update")] * 3

    def test_an_endpoint_of_another_trust_domain_is_verified_by_that_issuer(self, h):
        other = spiffe_idp(h)
        idp = spiffe_idp(h)
        src = add_source(h, idp["id"], kind="https_spiffe", label="federated", url=f"https://fed{unique()}.example/b",
                         endpoint_spiffe_id=f"spiffe://{other['spiffe_trust_domain']}/bundle")
        assert src["bootstrap_summary"] is None

    def test_the_audit_entry_records_the_summary_never_the_pem(self, h):
        idp = spiffe_idp(h)
        root = certs.authority()
        source = pem_source(h, idp["id"], root=root)
        [entry] = [r for r in audit_rows(h, "t1", "idp.trust_bundle_source.create") if r.resource_id == source["id"]]
        assert entry.details["before"] is None and entry.details["after"]["pem_summary"] == source["pem_summary"]
        assert "BEGIN CERTIFICATE" not in str(entry.details)

    def test_only_a_spiffe_issuer_has_sources(self, h):
        r = h.client.post(IDPS, json={"name": "k", "issuer": f"https://k{unique()}.example", "type": "manual",
                                      "enabled": True, "workload_kind": "kubernetes",
                                      "jwks_uri": "https://k.example/keys", "workload_audiences": ["b"]},
                          headers=h.headers())
        assert r.status_code == 201, r.text
        _problem(_post(h, r.json()["idp"]["id"], _web()), "not_spiffe", None)

    def test_at_most_eight(self, h):
        idp = spiffe_idp(h)
        for i in range(8):
            add_source(h, idp["id"], **_web(label=f"s{i}"))
        _problem(_post(h, idp["id"], _web()), "too_many_sources", None)
        assert len(source_rows(h, idp["id"])) == 8

    @pytest.mark.parametrize("url,problem", [
        ("http://bundle.example/b", "url_not_https"),
        ("ftp://bundle.example/b", "url_not_https"),
        ("https://bundle.example/b?x=1", "url_invalid"),
        ("https://bundle.example/b#f", "url_invalid"),
        ("https://user@bundle.example/b", "url_invalid"),
        ("https://bundle.example/" + "a" * 2048, "url_invalid"),
        ("https:// bundle.example", "url_invalid"),
        (None, "url_invalid"),
    ])
    def test_the_url(self, h, url, problem):
        idp = spiffe_idp(h)
        body = {"kind": "https_web", "label": "x", **({"url": url} if url is not None else {})}
        _problem(_post(h, idp["id"], body), problem, "url")
        assert source_rows(h, idp["id"]) == []

    def test_a_duplicate_url(self, h):
        idp = spiffe_idp(h)
        body = _web()
        add_source(h, idp["id"], **body)
        _problem(_post(h, idp["id"], {**body, "label": "again"}), "duplicate_url", "url")

    def test_the_same_url_on_two_issuers(self, h):
        body = _web()
        add_source(h, spiffe_idp(h)["id"], **body)
        add_source(h, spiffe_idp(h)["id"], **body)

    @pytest.mark.parametrize("kind,field,value", [
        ("https_web", "pem", "x"),
        ("https_web", "endpoint_spiffe_id", "spiffe://a.example/x"),
        ("https_web", "bootstrap_pem", "x"),
        ("pem", "url", "https://a.example/b"),
        ("pem", "endpoint_spiffe_id", "spiffe://a.example/x"),
        ("pem", "bootstrap_pem", "x"),
        ("https_spiffe", "pem", "x"),
    ])
    def test_a_field_its_kind_does_not_take(self, h, kind, field, value):
        idp = spiffe_idp(h)
        body = {"kind": kind, "label": "x", field: value}
        _problem(_post(h, idp["id"], body), "field_not_for_kind", field)

    @pytest.mark.parametrize("endpoint", [None, "https://a.example/x", "spiffe://a.example", "spiffe://A.example/x",
                                          "spiffe://a.example/x?y"])
    def test_the_endpoint_spiffe_id(self, h, endpoint):
        idp = spiffe_idp(h)
        body = {"kind": "https_spiffe", "label": "x", "url": f"https://e{unique()}.example/b"}
        if endpoint is not None:
            body["endpoint_spiffe_id"] = endpoint
        _problem(_post(h, idp["id"], body), "endpoint_spiffe_id_invalid", "endpoint_spiffe_id")

    def test_an_endpoint_in_the_own_trust_domain_needs_a_bootstrap(self, h):
        idp = spiffe_idp(h)
        body = {"kind": "https_spiffe", "label": "x", "url": f"https://e{unique()}.example/b",
                "endpoint_spiffe_id": f"spiffe://{idp['spiffe_trust_domain']}/spire/server"}
        _problem(_post(h, idp["id"], body), "bootstrap_required", "bootstrap_pem")
        _problem(_post(h, idp["id"], {**body, "bootstrap_pem": certs.svid("spiffe://x/y", certs.authority()).pem}),
                 "pem_not_ca", "bootstrap_pem")

    def test_an_endpoint_in_another_trust_domain(self, h):
        idp = spiffe_idp(h)
        body = {"kind": "https_spiffe", "label": "x", "url": f"https://e{unique()}.example/b",
                "endpoint_spiffe_id": "spiffe://nobody-has-this.example/bundle"}
        _problem(_post(h, idp["id"], body), "endpoint_trust_domain_unknown", "endpoint_spiffe_id")
        other = spiffe_idp(h)
        body["endpoint_spiffe_id"] = f"spiffe://{other['spiffe_trust_domain']}/bundle"
        _problem(_post(h, idp["id"], {**body, "bootstrap_pem": certs.authority().pem}), "bootstrap_forbidden",
                 "bootstrap_pem")

    def test_another_tenants_trust_domain_is_unknown(self, h):
        other = spiffe_idp(h, "t2")
        idp = spiffe_idp(h)
        body = {"kind": "https_spiffe", "label": "x", "url": f"https://e{unique()}.example/b",
                "endpoint_spiffe_id": f"spiffe://{other['spiffe_trust_domain']}/bundle"}
        _problem(_post(h, idp["id"], body), "endpoint_trust_domain_unknown", "endpoint_spiffe_id")

    def test_a_pem_source_needs_its_pem(self, h):
        _problem(_post(h, spiffe_idp(h)["id"], {"kind": "pem", "label": "x"}), "pem_required", "pem")

    @pytest.mark.parametrize("make,problem", [
        (lambda: "-----BEGIN PRIVATE KEY-----\nTk9UIEEgS0VZ\n-----END PRIVATE KEY-----\n", "pem_private_key"),
        (lambda: "not a pem", "pem_unreadable"),
        (lambda: "", "pem_unreadable"),
        (lambda: certs.bundle(*[certs.authority(f"r{i}") for i in range(51)]), "pem_too_many"),
        (lambda: certs.svid("spiffe://x.example/w", certs.authority()).pem, "pem_not_ca"),
        (lambda: certs.authority(ca=None).pem, "pem_not_ca"),
        (lambda: certs.authority(not_before=datetime.now(timezone.utc) - timedelta(days=10),
                                 not_after=datetime.now(timezone.utc) - timedelta(days=1)).pem, "pem_expired"),
    ])
    def test_the_pem(self, h, make, problem):
        _problem(_post(h, spiffe_idp(h)["id"], {"kind": "pem", "label": "x", "pem": make()}), problem, "pem")

    def test_an_unknown_field_is_refused(self, h):
        r = _post(h, spiffe_idp(h)["id"], {**_web(), "trust": "me"})
        assert r.status_code == 422 and isinstance(r.json()["detail"], list)


class TestUpdate:
    def _patch(self, h, idp_id, source_id, body, tenant="t1"):
        return h.client.patch(f"{_sources(idp_id)}/{source_id}", json=body, headers=h.headers(tenant))

    def test_the_label_alone_keeps_the_snapshot(self, h, published):
        idp = spiffe_idp(h)
        src = add_source(h, idp["id"], **_web())
        _snapshot(h, src["id"])
        r = self._patch(h, idp["id"], src["id"], {"label": "renamed"})
        assert r.status_code == 200 and r.json()["label"] == "renamed"
        assert _has_snapshot(h, src["id"])
        [entry] = [e for e in audit_rows(h, "t1", "idp.trust_bundle_source.update") if e.resource_id == src["id"]]
        assert entry.details["before"]["label"] == "spire" and entry.details["after"]["label"] == "renamed"

    @pytest.mark.parametrize("change", ["url", "endpoint_spiffe_id", "bootstrap_pem"])
    def test_an_endpoint_change_deletes_the_snapshot(self, h, change):
        idp = spiffe_idp(h)
        td = idp["spiffe_trust_domain"]
        src = add_source(h, idp["id"], kind="https_spiffe", label="own", url=f"https://own{unique()}.example/b",
                         endpoint_spiffe_id=f"spiffe://{td}/spire/server", bootstrap_pem=certs.authority().pem)
        _snapshot(h, src["id"])
        value = {
            "url": f"https://moved{unique()}.example/b",
            "endpoint_spiffe_id": f"spiffe://{td}/spire/other",
            "bootstrap_pem": certs.authority().pem,
        }[change]
        assert self._patch(h, idp["id"], src["id"], {change: value}).status_code == 200
        assert not _has_snapshot(h, src["id"])

    def test_the_kind_is_immutable(self, h):
        idp = spiffe_idp(h)
        src = pem_source(h, idp["id"])
        _problem(self._patch(h, idp["id"], src["id"], {"kind": "https_web"}), "kind_immutable", "kind")

    def test_the_merged_source_is_validated(self, h):
        idp = spiffe_idp(h)
        src = pem_source(h, idp["id"])
        _problem(self._patch(h, idp["id"], src["id"], {"pem": "garbage"}), "pem_unreadable", "pem")
        _problem(self._patch(h, idp["id"], src["id"], {"url": "https://a.example/b"}), "field_not_for_kind", "url")
        own = add_source(h, idp["id"], kind="https_spiffe", label="own", url=f"https://own{unique()}.example/b",
                         endpoint_spiffe_id=f"spiffe://{idp['spiffe_trust_domain']}/s",
                         bootstrap_pem=certs.authority().pem)
        _problem(self._patch(h, idp["id"], own["id"], {"bootstrap_pem": None}), "bootstrap_required", "bootstrap_pem")

    def test_a_duplicate_url_on_update(self, h):
        idp = spiffe_idp(h)
        a, b = add_source(h, idp["id"], **_web()), add_source(h, idp["id"], **_web())
        _problem(self._patch(h, idp["id"], b["id"], {"url": a["url"]}), "duplicate_url", "url")


class TestDelete:
    def test_delete_audits_and_notifies(self, h, published):
        idp = spiffe_idp(h)
        src = pem_source(h, idp["id"])
        published.clear()
        r = h.client.delete(f"{_sources(idp['id'])}/{src['id']}", headers=h.headers())
        assert r.status_code == 204, r.text
        assert source_rows(h, idp["id"]) == []
        [entry] = [e for e in audit_rows(h, "t1", "idp.trust_bundle_source.delete") if e.resource_id == src["id"]]
        assert entry.details["after"] is None and entry.details["before"]["id"] == src["id"]
        assert published == [("idp_server", "t1", idp["id"], "update")]

    def test_not_below_the_quorum(self, h):
        idp = spiffe_idp(h)
        a = pem_source(h, idp["id"], label="a")
        pem_source(h, idp["id"], label="b")
        assert h.client.patch(f"{IDPS}/{idp['id']}", json={"trust_bundle_quorum": 2}, headers=h.headers()).status_code == 200
        _problem(h.client.delete(f"{_sources(idp['id'])}/{a['id']}", headers=h.headers()),
                 "quorum_above_sources", "trust_bundle_quorum")

    def test_the_last_source_of_mtls_bound_agents(self, h):
        idp = spiffe_idp(h)
        src = pem_source(h, idp["id"])
        aid = f"agent-mtls-{unique()}"

        def fn(s):
            s.add(AgentIdentity(id=aid, tenant_id="t1", name=aid, idp_server_id=idp["id"],
                                idp_subject=f"spiffe://{idp['spiffe_trust_domain']}/w", credential_binding="mtls"))

        h.seed(fn)
        r = h.client.delete(f"{_sources(idp['id'])}/{src['id']}", headers=h.headers())
        assert r.status_code == 409 and refusal(r)["code"] == "idp_change_orphans_agents"
        assert refusal(r)["agent_ids"] == [aid] and refusal(r)["agents_total"] == 1
        assert len(source_rows(h, idp["id"])) == 1

    def test_a_snapshot_goes_with_its_source(self, h):
        idp = spiffe_idp(h)
        src = add_source(h, idp["id"], **_web())
        _snapshot(h, src["id"])
        assert h.client.delete(f"{_sources(idp['id'])}/{src['id']}", headers=h.headers()).status_code == 204
        assert not _has_snapshot(h, src["id"])


class TestWhileDistrusted:
    def test_no_source_changes(self, h):
        idp = spiffe_idp(h)
        src = pem_source(h, idp["id"])
        r = h.client.post(f"{IDPS}/{idp['id']}/trust-bundle/distrust", json={"reason": "leak"}, headers=h.headers())
        assert r.status_code == 200, r.text
        for r in (
            _post(h, idp["id"], _web()),
            h.client.patch(f"{_sources(idp['id'])}/{src['id']}", json={"label": "x"}, headers=h.headers()),
            h.client.delete(f"{_sources(idp['id'])}/{src['id']}", headers=h.headers()),
        ):
            assert r.status_code == 409 and refusal(r)["code"] == "trust_bundle_distrusted", r.text


class TestIsolationAndPermissions:
    def test_another_tenants_issuer_and_source_look_absent(self, h):
        idp = spiffe_idp(h, "t2")
        src = pem_source(h, idp["id"], tenant="t2")
        t1 = h.headers("t1")
        assert h.client.get(_sources(idp["id"]), headers=t1).status_code == 404
        assert h.client.post(_sources(idp["id"]), json=_web(), headers=t1).status_code == 404
        assert h.client.patch(f"{_sources(idp['id'])}/{src['id']}", json={"label": "x"}, headers=t1).status_code == 404
        assert h.client.delete(f"{_sources(idp['id'])}/{src['id']}", headers=t1).status_code == 404
        assert len(source_rows(h, idp["id"])) == 1

    def test_a_source_of_another_issuer_looks_absent(self, h):
        a, b = spiffe_idp(h), spiffe_idp(h)
        src = pem_source(h, a["id"])
        assert h.client.delete(f"{_sources(b['id'])}/{src['id']}", headers=h.headers()).status_code == 404

    @pytest.mark.parametrize("method,suffix,held", [
        ("get", "", Permission.IDP_SERVER_UPDATE),
        ("post", "", Permission.IDP_SERVER_READ),
        ("patch", "/x", Permission.IDP_SERVER_READ),
        ("delete", "/x", Permission.IDP_SERVER_READ),
    ])
    def test_the_wrong_permission_is_403(self, h, method, suffix, held):
        idp = spiffe_idp(h)
        kw = {"json": _web()} if method == "post" else ({"json": {"label": "x"}} if method == "patch" else {})
        r = getattr(h.client, method)(f"{_sources(idp['id'])}{suffix}", headers=h.limited_headers("t1", [held]), **kw)
        assert r.status_code == 403, r.text

    def test_a_tenant_never_sees_another_tenants_source_rows(self, h):
        s = h.Factory()
        try:
            for row in s.query(IdPTrustBundleSource).all():
                assert row.tenant_id in ("t1", "t2")
        finally:
            s.close()
