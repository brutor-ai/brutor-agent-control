# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Certificate denials of an agent identity
(`/v1/admin/agent-identities/{agent_id}/certificate-denials`).

* A denial by the leaf PEM (its x5t#S256, SPIFFE ID and notAfter computed by
  the control plane; the SPIFFE ID must be the agent's subject) or by the
  thumbprint, never both; every problem of `certificate_denial_invalid`.
* 409 `certificate_denial_exists` (per tenant) and `certificate_denial_limit`.
* One transaction each: the row, the audit entry (before and after), then
  the `agent_certificate_denial` notification.
* The sweep prunes denials whose certificate expired more than 7 days ago,
  with one system audit entry per tenant.
* The agent identity GET and list carry the live denials' count.
* Tenant isolation, permissions.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime, timedelta, timezone

import pytest

from app.core.admin_user.permissions import Permission
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.agent_certificate_denial import AgentCertificateDenial
from app.services import certificate_denials
from tests import x509_test_certificates as certs
from tests.pop_admin_harness import AGENTS, agent, audit_rows, harness_fixture, published, refusal, unique  # noqa: F401


@pytest.fixture(scope="module")
def h():
    yield from harness_fixture("p5_t4_denials")


def _denials(aid):
    return f"{AGENTS}/{aid}/certificate-denials"


def _x5t(der: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(der).digest()).decode().rstrip("=")


def _spiffe_agent(h, tenant="t1"):
    sid = f"spiffe://deny{unique()}.example/workload"
    return agent(h, tenant, idp_subject=sid), sid


def _problem(r, problem):
    assert r.status_code == 422, r.text
    assert (refusal(r)["code"], refusal(r)["problem"]) == ("certificate_denial_invalid", problem)


def _rows(h, aid):
    s = h.Factory()
    try:
        return s.query(AgentCertificateDenial).filter(AgentCertificateDenial.agent_id == aid).count()
    finally:
        s.close()


class TestCreate:
    def test_by_the_leaf(self, h, published):
        a, sid = _spiffe_agent(h)
        leaf = certs.svid(sid, certs.authority())
        published.clear()
        r = h.client.post(_denials(a["id"]), json={"certificate_pem": leaf.pem, "reason": "host lost"},
                          headers=h.headers())
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["x5t_s256"] == _x5t(leaf.der) and body["spiffe_id"] == sid
        assert body["not_after"].startswith(leaf.certificate.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M"))
        assert body["created_by"] == "admin_t1" and body["reason"] == "host lost"
        assert published == [("agent_certificate_denial", "t1", body["id"], "create")]
        [entry] = [e for e in audit_rows(h, "t1", "agent_identity.certificate_denial.create")
                   if e.resource_id == body["id"]]
        assert entry.details["before"] is None and entry.details["after"]["x5t_s256"] == body["x5t_s256"]

    def test_by_the_thumbprint(self, h):
        a, _ = _spiffe_agent(h)
        r = h.client.post(_denials(a["id"]), json={"x5t_s256": "B" * 43, "reason": "leaked"}, headers=h.headers())
        assert r.status_code == 201, r.text
        assert (r.json()["spiffe_id"], r.json()["not_after"]) == (None, None)

    def test_both_or_none(self, h):
        a, sid = _spiffe_agent(h)
        _problem(h.client.post(_denials(a["id"]), json={"reason": "x"}, headers=h.headers()), "none_set")
        _problem(h.client.post(_denials(a["id"]), json={"x5t_s256": "C" * 43, "certificate_pem": "x", "reason": "x"},
                               headers=h.headers()), "both_set")

    @pytest.mark.parametrize("x5t", ["C" * 42, "C" * 44, "C" * 42 + "=", "C" * 42 + "+"])
    def test_a_thumbprint_that_is_not_one(self, h, x5t):
        a, _ = _spiffe_agent(h)
        _problem(h.client.post(_denials(a["id"]), json={"x5t_s256": x5t, "reason": "x"}, headers=h.headers()),
                 "x5t_invalid")

    @pytest.mark.parametrize("make,problem", [
        (lambda sid: "garbage", "pem_unreadable"),
        (lambda sid: "-----BEGIN PRIVATE KEY-----\nTk9U\n-----END PRIVATE KEY-----\n", "pem_unreadable"),
        (lambda sid: certs.authority().pem, "pem_not_leaf"),
        (lambda sid: certs.bundle(certs.svid(sid, certs.authority()), certs.svid(sid, certs.authority())),
         "pem_not_leaf"),
        (lambda sid: certs.svid("spiffe://someone.else/w", certs.authority()).pem, "wrong_agent"),
        (lambda sid: certs.svid(None, certs.authority()).pem, "wrong_agent"),
        (lambda sid: certs.svid(sid, certs.authority(), uris=[sid, sid + "2"]).pem, "wrong_agent"),
    ])
    def test_the_leaf(self, h, make, problem):
        a, sid = _spiffe_agent(h)
        r = h.client.post(_denials(a["id"]), json={"certificate_pem": make(sid), "reason": "x"}, headers=h.headers())
        _problem(r, problem)
        assert _rows(h, a["id"]) == 0

    @pytest.mark.parametrize("reason", ["", "   ", "x" * 501])
    def test_the_reason(self, h, reason):
        a, _ = _spiffe_agent(h)
        _problem(h.client.post(_denials(a["id"]), json={"x5t_s256": "D" * 43, "reason": reason},
                               headers=h.headers()), "reason_length")

    def test_a_certificate_denied_twice_in_a_tenant(self, h):
        a, _ = _spiffe_agent(h)
        b, _ = _spiffe_agent(h)
        x5t = "E" * 43
        assert h.client.post(_denials(a["id"]), json={"x5t_s256": x5t, "reason": "x"}, headers=h.headers()).status_code == 201
        r = h.client.post(_denials(b["id"]), json={"x5t_s256": x5t, "reason": "x"}, headers=h.headers())
        assert r.status_code == 409 and refusal(r)["code"] == "certificate_denial_exists"
        c, _ = _spiffe_agent(h, "t2")
        assert h.client.post(_denials(c["id"]), json={"x5t_s256": x5t, "reason": "x"},
                             headers=h.headers("t2")).status_code == 201

    def test_the_tenants_limit(self, h, monkeypatch):
        monkeypatch.setattr(certificate_denials, "MAX_DENIALS_PER_TENANT", 3)
        h.seed(lambda s: s.query(AgentCertificateDenial).filter(AgentCertificateDenial.tenant_id == "t2").delete())
        a, _ = _spiffe_agent(h, "t2")
        for i in range(3):
            r = h.client.post(_denials(a["id"]), json={"x5t_s256": f"{i}" * 43, "reason": "x"}, headers=h.headers("t2"))
            assert r.status_code == 201, r.text
        r = h.client.post(_denials(a["id"]), json={"x5t_s256": "9" * 43, "reason": "x"}, headers=h.headers("t2"))
        assert r.status_code == 409 and refusal(r)["code"] == "certificate_denial_limit"

    def test_a_deleted_identity_takes_no_denial(self, h):
        a, _ = _spiffe_agent(h)
        assert h.client.delete(f"{AGENTS}/{a['id']}", headers=h.headers()).status_code in (200, 204)
        r = h.client.post(_denials(a["id"]), json={"x5t_s256": "F" * 43, "reason": "x"}, headers=h.headers())
        assert r.status_code == 409, r.text


class TestReadAndDelete:
    def test_newest_first_with_the_total_and_the_count(self, h):
        a, _ = _spiffe_agent(h)
        ids = []
        for i in "GHI":
            ids.append(h.client.post(_denials(a["id"]), json={"x5t_s256": i * 43, "reason": "x"},
                                     headers=h.headers()).json()["id"])
        body = h.client.get(f"{_denials(a['id'])}?limit=2", headers=h.headers()).json()
        assert body["total"] == 3 and [d["id"] for d in body["denials"]] == ids[::-1][:2]
        assert h.client.get(f"{AGENTS}/{a['id']}", headers=h.headers()).json()["certificate_denial_count"] == 3
        listed = {x["id"]: x for x in h.client.get(AGENTS, headers=h.headers()).json()["agents"]}
        assert listed[a["id"]]["certificate_denial_count"] == 3

    def test_an_expired_certificates_denial_is_not_counted(self, h):
        a, _ = _spiffe_agent(h)
        h.seed(lambda s: s.add(AgentCertificateDenial(
            id=f"certdeny-old{unique()}", tenant_id="t1", agent_id=a["id"], x5t_s256="J" * 43,
            not_after=datetime.now(timezone.utc) - timedelta(hours=1), reason="x", created_by="t")))
        assert h.client.get(f"{AGENTS}/{a['id']}", headers=h.headers()).json()["certificate_denial_count"] == 0
        assert h.client.get(_denials(a["id"]), headers=h.headers()).json()["total"] == 1

    def test_delete(self, h, published):
        a, _ = _spiffe_agent(h)
        did = h.client.post(_denials(a["id"]), json={"x5t_s256": "K" * 43, "reason": "x"}, headers=h.headers()).json()["id"]
        published.clear()
        assert h.client.delete(f"{_denials(a['id'])}/{did}", headers=h.headers()).status_code == 204
        assert _rows(h, a["id"]) == 0
        assert published == [("agent_certificate_denial", "t1", did, "delete")]
        [entry] = [e for e in audit_rows(h, "t1", "agent_identity.certificate_denial.delete") if e.resource_id == did]
        assert entry.details["after"] is None and entry.details["before"]["id"] == did

    def test_a_denial_of_another_agent_looks_absent(self, h):
        a, _ = _spiffe_agent(h)
        b, _ = _spiffe_agent(h)
        did = h.client.post(_denials(a["id"]), json={"x5t_s256": "L" * 43, "reason": "x"}, headers=h.headers()).json()["id"]
        assert h.client.delete(f"{_denials(b['id'])}/{did}", headers=h.headers()).status_code == 404
        assert _rows(h, a["id"]) == 1

    def test_the_page_is_bounded(self, h):
        a, _ = _spiffe_agent(h)
        assert h.client.get(f"{_denials(a['id'])}?limit=201", headers=h.headers()).status_code == 422


class TestIsolationAndPermissions:
    def test_another_tenants_agent_looks_absent(self, h):
        a, _ = _spiffe_agent(h, "t2")
        did = h.client.post(_denials(a["id"]), json={"x5t_s256": "M" * 43, "reason": "x"},
                            headers=h.headers("t2")).json()["id"]
        t1 = h.headers("t1")
        assert h.client.get(_denials(a["id"]), headers=t1).status_code == 404
        assert h.client.post(_denials(a["id"]), json={"x5t_s256": "N" * 43, "reason": "x"}, headers=t1).status_code == 404
        assert h.client.delete(f"{_denials(a['id'])}/{did}", headers=t1).status_code == 404
        assert _rows(h, a["id"]) == 1

    def test_permissions(self, h):
        a, _ = _spiffe_agent(h)
        read_only = h.limited_headers("t1", [Permission.AGENT_IDENTITY_READ])
        write_only = h.limited_headers("t1", [Permission.AGENT_IDENTITY_WRITE])
        assert h.client.get(_denials(a["id"]), headers=write_only).status_code == 403
        assert h.client.get(_denials(a["id"]), headers=read_only).status_code == 200
        assert h.client.post(_denials(a["id"]), json={"x5t_s256": "O" * 43, "reason": "x"},
                             headers=read_only).status_code == 403
        assert h.client.delete(f"{_denials(a['id'])}/x", headers=read_only).status_code == 403


class TestTheSweep:
    def test_it_prunes_after_seven_days_with_a_system_audit_entry(self, h):
        a, _ = _spiffe_agent(h)
        now = datetime.now(timezone.utc)
        old, recent, unknown = f"certdeny-o{unique()}", f"certdeny-r{unique()}", f"certdeny-u{unique()}"

        def seed(s):
            s.add(AgentCertificateDenial(id=old, tenant_id="t1", agent_id=a["id"], x5t_s256="P" * 43,
                                         not_after=now - timedelta(days=7, minutes=1), reason="x", created_by="t"))
            s.add(AgentCertificateDenial(id=recent, tenant_id="t1", agent_id=a["id"], x5t_s256="Q" * 43,
                                         not_after=now - timedelta(days=6), reason="x", created_by="t"))
            s.add(AgentCertificateDenial(id=unknown, tenant_id="t1", agent_id=a["id"], x5t_s256="R" * 43,
                                         not_after=None, reason="x", created_by="t"))

        h.seed(seed)
        s = h.Factory()
        try:
            result = certificate_denials.sweep(s, now=now)
            s.commit()
            left = {r.id for r in s.query(AgentCertificateDenial).filter(AgentCertificateDenial.agent_id == a["id"])}
            entries = s.query(TenantAdminAuditLog).filter(
                TenantAdminAuditLog.action == "agent_identity.certificate_denial.sweep").all()
        finally:
            s.close()
        assert result["deleted"] >= 1 and left == {recent, unknown}
        mine = [e for e in entries if old in e.details["ids"]]
        assert len(mine) == 1 and mine[0].admin_id is None
        assert mine[0].details["actor"] == "system:certificate-denial-sweep" and mine[0].details["count"] >= 1

    def test_it_runs_once_a_day(self, monkeypatch):
        calls = []

        class FakeSession:
            def commit(self):
                pass

            def close(self):
                pass

        monkeypatch.setattr(certificate_denials, "sweep", lambda db: calls.append(db) or {"tenants": 0, "deleted": 0})
        monkeypatch.setattr("app.database.SessionLocal", lambda: FakeSession())
        certificate_denials._last_sweep.clear()
        certificate_denials.run_once()
        certificate_denials.run_once()
        assert len(calls) == 1
        certificate_denials.run_once(force=True)
        assert len(calls) == 2


class TestTheCredentialsList:
    """The AI System identity credentials list: an X.509-SVID listed once per
    SPIFFE ID with its certificate count, and every item that names an agent
    with its live denials, in the list's one query."""

    def _system(self, h):
        import uuid as _uuid

        from app.database.models.resource_group import GroupType, ResourceGroup

        sid = f"sys-{unique()}"
        h.seed(lambda s: s.add(ResourceGroup(
            id=sid, tenant_id="t1", name=sid, hierarchy_level=0, inherit_resources=True, is_active=True,
            is_system=False, group_type=GroupType.AI_SYSTEM, system_kind="agent", lifecycle_stage="active")))
        return sid, _uuid

    def _call(self, h, sid, ref, kind, agent_id, uuid_mod):
        from app.database.models.proxy_log import ProxyLog

        h.seed(lambda s: s.add(ProxyLog(
            id=str(uuid_mod.uuid4()), tenant_id="t1", timestamp=datetime.now(timezone.utc) - timedelta(hours=1),
            proxy_type="llm", request_id=str(uuid_mod.uuid4()), end_user_session_id="s", http_method="POST",
            endpoint="/v1/chat/completions", success=True, resource_group_id=sid, credential_kind=kind,
            credential_assurance="workload_pop" if kind == "x509_svid" else "key", credential_ref=ref,
            credential_policy_outcome="met", actor_agent_id=agent_id)))

    def test_x509_grouping_and_the_denial_count(self, h):
        sid, uuid_mod = self._system(h)
        a, spiffe = _spiffe_agent(h)
        for fingerprint in ("0123456789abcdef", "fedcba9876543210", "0123456789abcdef"):
            self._call(h, sid, f"x509:{spiffe}#{fingerprint}", "x509_svid", a["id"], uuid_mod)
        self._call(h, sid, "api_key:k-none", "api_key", None, uuid_mod)
        for x5t in ("S" * 43, "T" * 43):
            assert h.client.post(_denials(a["id"]), json={"x5t_s256": x5t, "reason": "x"},
                                 headers=h.headers()).status_code == 201
        items = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/credentials", headers=h.headers()).json()["items"]
        by_ref = {i["credential_ref"]: i for i in items}
        x509 = by_ref[f"x509:{spiffe}"]
        assert (x509["calls"], x509["certificate_count"], x509["certificate_denial_count"]) == (3, 2, 2)
        assert x509["agent_id"] == a["id"] and x509["token_count"] is None
        key = by_ref["api_key:k-none"]
        assert (key["certificate_count"], key["certificate_denial_count"]) == (None, None)
        summary = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/summary", headers=h.headers()).json()
        assert summary["credentials"] == 2
