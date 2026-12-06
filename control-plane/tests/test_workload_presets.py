# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Workload issuer presets: what an identity provider of each kind must be, what
an agent identity it vouches for must name, and the refusals the admin routes
answer with. Also: every change of an agent identity or an identity provider
tells the gateways (one cache-invalidation event), so the core's
verified-token cache never serves a changed identity.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.api.v1.endpoints.admin import agent_identities as agent_routes
from app.api.v1.endpoints.admin import idp_servers as idp_routes
from app.api.v1.endpoints.admin.agent_identities import create_agent_identities_router
from app.api.v1.endpoints.admin.idp_servers import create_idp_admin_router
from app.core.logging_system import BrutorLogger
from app.database.models.agent_identity import AgentIdentity
from app.database.models.idp_server import IdPServer
from app.services import workload_presets as wp
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database

IDPS = "/v1/admin/idps"
AGENTS = "/v1/admin/agent-identities"
ENTRA_TID = "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0"


# ---------------------------------------------------------------------------
# The rules, without HTTP
# ---------------------------------------------------------------------------


def _row(kind, **over):
    row = {
        "protocol": "aws_iam" if kind == "aws_iam" else "oidc",
        "workload_kind": kind,
        "issuer": "https://issuer.example",
        "jwks_uri": "https://issuer.example/jwks",
        "workload_audiences": ["brutor"],
        "spiffe_trust_domain": "example.org" if kind == "spiffe" else None,
        "aws_server_id": "brutor:t1:3fa9c2d1" if kind == "aws_iam" else None,
        "max_token_lifetime_s": None,
    }
    if kind == "github_actions":
        row["issuer"] = wp.GITHUB_ISSUER
    if kind == "gcp":
        row["issuer"] = wp.GCP_ISSUER
    if kind == "entra":
        row["issuer"] = f"https://login.microsoftonline.com/{ENTRA_TID}/v2.0"
    if kind == "aws_iam":
        row.update(issuer=wp.aws_iam_issuer(row["aws_server_id"]), jwks_uri=None, workload_audiences=None)
    row.update(over)
    return row


class TestIdpPresets:
    @pytest.mark.parametrize("kind", [None, *wp.WORKLOAD_KINDS])
    def test_a_well_formed_row_of_each_kind_passes(self, kind):
        wp.check_idp(_row(kind))

    @pytest.mark.parametrize(
        "kind,over,field",
        [
            ("spiffe", {"spiffe_trust_domain": None}, "spiffe_trust_domain"),
            ("spiffe", {"spiffe_trust_domain": "Example.org"}, "spiffe_trust_domain"),
            ("spiffe", {"issuer": "http://issuer.example"}, "issuer"),
            # The keys and the discovery document come over https too: an
            # https issuer whose keys travel in the clear proves nothing.
            ("spiffe", {"jwks_uri": "http://issuer.example/keys"}, "jwks_uri"),
            ("spiffe", {"well_known_url": "http://issuer.example/.well-known/openid-configuration"},
             "well_known_url"),
            ("kubernetes", {"jwks_uri": "http://issuer.example/openid/v1/jwks"}, "jwks_uri"),
            ("generic_oidc", {"jwks_uri": "http://issuer.example/jwks"}, "jwks_uri"),
            ("github_actions", {"jwks_uri": "http://token.actions.githubusercontent.com/.well-known/jwks"},
             "jwks_uri"),
            ("kubernetes", {"jwks_uri": None}, "jwks_uri"),
            ("generic_oidc", {"workload_audiences": []}, "workload_audiences"),
            ("github_actions", {"issuer": "https://token.actions.githubusercontent.com.evil.example"}, "issuer"),
            ("github_actions", {"issuer": "https://token.actions.githubusercontent.com/acme/x"}, "issuer"),
            ("gcp", {"issuer": "https://accounts.google.com/"}, "issuer"),
            ("entra", {"issuer": "https://login.microsoftonline.com/common/v2.0"}, "issuer"),
            ("entra", {"max_token_lifetime_s": 86401}, "max_token_lifetime_s"),
            ("kubernetes", {"max_token_lifetime_s": 3601}, "max_token_lifetime_s"),
            ("kubernetes", {"max_token_lifetime_s": 59}, "max_token_lifetime_s"),
            ("kubernetes", {"spiffe_trust_domain": "example.org"}, "spiffe_trust_domain"),
            ("aws_iam", {"aws_server_id": "x"}, "aws_server_id"),
            ("aws_iam", {"workload_audiences": ["brutor"]}, "workload_audiences"),
            ("aws_iam", {"max_token_lifetime_s": 900}, "max_token_lifetime_s"),
            ("aws_iam", {"protocol": "oidc"}, "protocol"),
            (None, {"protocol": "aws_iam"}, "protocol"),
            (None, {"aws_server_id": "brutor:t1:3fa9c2d1"}, "aws_server_id"),
        ],
    )
    def test_each_misfit_names_its_field(self, kind, over, field):
        with pytest.raises(wp.PresetInvalid) as refused:
            wp.check_idp(_row(kind, **over))
        assert refused.value.field == field
        assert refused.value.refusal().detail["code"] == "idp_preset_invalid"

    @pytest.mark.parametrize(
        "issuer",
        [
            "https://token.actions.githubusercontent.com",
            "https://token.actions.githubusercontent.com/acme-corp",
            "https://github.acme.example/_services/token",
        ],
    )
    def test_the_three_github_issuer_forms(self, issuer):
        wp.check_idp(_row("github_actions", issuer=issuer))

    def test_the_two_entra_issuer_forms_name_their_tenant(self):
        for issuer in (f"https://login.microsoftonline.com/{ENTRA_TID}/v2.0", f"https://sts.windows.net/{ENTRA_TID}/"):
            wp.check_idp(_row("entra", issuer=issuer))
            assert wp.entra_tenant_of(issuer) == ENTRA_TID
        wp.check_idp(_row("entra", max_token_lifetime_s=86400))


class TestRequiredClaims:
    @pytest.mark.parametrize(
        "claims",
        [None, {"repository": "acme/app"}, {"n": 1, "b": False, "s": "x" * 1024}, {f"c{i}": i for i in range(20)}],
    )
    def test_valid(self, claims):
        wp.check_required_claims(claims)

    @pytest.mark.parametrize(
        "claims",
        [
            {},
            [],
            "x",
            {f"c{i}": i for i in range(21)},
            {"iss": "x"},
            {"jti": "x"},
            {"x" * 129: 1},
            {"a": None},
            {"a": [1]},
            {"a": {"b": 1}},
            {"a": "x" * 1025},
            {"a": 1.5},
            {"a": 1.0},
            {"a": 2 ** 64},
        ],
    )
    def test_invalid(self, claims):
        with pytest.raises(wp.RequiredClaimsInvalid) as refused:
            wp.check_required_claims(claims)
        assert refused.value.refusal().detail["code"] == "required_claims_invalid"


class TestAgentAgainstPreset:
    @pytest.mark.parametrize(
        "kind,subject,claims",
        [
            ("spiffe", "spiffe://example.org/ns/loans/sa/screener", None),
            ("kubernetes", "system:serviceaccount:loans:screener", None),
            ("kubernetes", "system:serviceaccount:a" + "b" * 61 + "c:svc.account-1", None),
            ("github_actions", "repo:acme/app:environment:prod", {"repository": "acme/app", "environment": "prod"}),
            ("github_actions", "x", {"repository_id": "123", "job_workflow_ref": "acme/app/.github/w.yml@refs/heads/main"}),
            ("gcp", "112233445566778899", None),
            ("entra", "anything", {"tid": ENTRA_TID}),
            ("aws_iam", "arn:aws:iam::123456789012:role/screener", None),
            ("generic_oidc", "anything", None),
            (None, None, None),
        ],
    )
    def test_fits(self, kind, subject, claims):
        wp.check_agent(_row(kind), subject, claims)

    @pytest.mark.parametrize(
        "kind,subject,claims,code",
        [
            ("spiffe", "spiffe://example.org", None, "agent_subject_invalid_for_preset"),
            ("spiffe", "spiffe://other.org/x", None, "agent_subject_invalid_for_preset"),
            ("spiffe", None, None, "agent_subject_invalid_for_preset"),
            ("kubernetes", "system:serviceaccount:Loans:screener", None, "agent_subject_invalid_for_preset"),
            ("kubernetes", "system:serviceaccount:" + "a" * 64 + ":x", None, "agent_subject_invalid_for_preset"),
            ("kubernetes", "screener", None, "agent_subject_invalid_for_preset"),
            ("gcp", "sa@project.iam.gserviceaccount.com", None, "agent_subject_invalid_for_preset"),
            ("aws_iam", "arn:aws:iam::123456789012:role/path/screener", None, "agent_subject_invalid_for_preset"),
            ("aws_iam", "arn:aws:iam::12345:role/screener", None, "agent_subject_invalid_for_preset"),
            ("aws_iam", "arn:aws:iam::123456789012:user/alice", None, "agent_subject_invalid_for_preset"),
            ("github_actions", "repo:acme/app:ref:refs/heads/main", None, "required_claims_missing_for_preset"),
            ("github_actions", "x", {"repository": "acme/app"}, "required_claims_missing_for_preset"),
            ("github_actions", "x", {"environment": "prod"}, "required_claims_missing_for_preset"),
            ("entra", "x", None, "required_claims_missing_for_preset"),
            ("entra", "x", {"tid": "00000000-0000-0000-0000-000000000000"}, "required_claims_missing_for_preset"),
        ],
    )
    def test_misfits(self, kind, subject, claims, code):
        with pytest.raises(wp.AgentInvalidForPreset) as refused:
            wp.check_agent(_row(kind), subject, claims)
        assert refused.value.code == code
        assert refused.value.refusal().detail["workload_kind"] == kind

    def test_orphans_are_named_at_most_fifty_and_all_counted(self):
        agents = [{"id": f"a{i:03d}", "idp_subject": f"spiffe://example.org/w{i}", "required_claims": None} for i in range(60)]
        assert wp.orphaned_agents(agents, _row("spiffe")) == ([], 0)
        named, total = wp.orphaned_agents(agents, _row("spiffe", spiffe_trust_domain="other.org"))
        assert named == [f"a{i:03d}" for i in range(50)] and total == 60


# ---------------------------------------------------------------------------
# Over HTTP
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def h():
    logger = BrutorLogger("test-workload-presets")
    for url in throwaway_pg_database("p2_s4_presets"):
        harness = build_admin_harness(
            [create_idp_admin_router(logger), create_agent_identities_router(logger)], database_url=url
        )
        yield harness
        harness.close()


@pytest.fixture()
def published(monkeypatch):
    """Every cache invalidation the two routers publish."""
    events = []

    async def record(request, resource_type, tenant_id, resource_id, action="update"):
        events.append((resource_type, tenant_id, resource_id, action))
        return True

    from app.services import agent_identities as service

    # The identity writes publish from the service both paths share.
    monkeypatch.setattr(service, "invalidate_proxy_cache", record)
    monkeypatch.setattr(idp_routes, "invalidate_proxy_cache", record)
    return events


_n = {"n": 0}


def _next() -> int:
    _n["n"] += 1
    return _n["n"]


def _spiffe_body(**over):
    n = _next()
    return {
        "name": f"SPIRE {n}",
        "issuer": f"https://spire{n}.example",
        "type": "manual",
        "jwks_uri": f"https://spire{n}.example/keys",
        "enabled": True,
        "workload_audiences": ["brutor"],
        "workload_kind": "spiffe",
        "spiffe_trust_domain": f"td{n}.example",
        **over,
    }


def _create_idp(h, body, tenant="t1"):
    r = h.client.post(IDPS, json=body, headers=h.headers(tenant))
    assert r.status_code == 201, r.text
    return r.json()["idp"]


def _agent(h, tenant="t1", **body):
    body.setdefault("name", f"agent {_next()}")
    return h.client.post(AGENTS, json=body, headers=h.headers(tenant))


class TestIdpRoutes:
    def test_a_spiffe_issuer_is_saved_and_shown_with_its_preset(self, h, published):
        idp = _create_idp(h, _spiffe_body(max_token_lifetime_s=900))
        assert (idp["workload_kind"], idp["max_token_lifetime_s"]) == ("spiffe", 900)
        assert idp["spiffe_trust_domain"].startswith("td")
        got = h.client.get(f"{IDPS}/{idp['id']}", headers=h.headers()).json()["idp"]
        assert got["spiffe_trust_domain"] == idp["spiffe_trust_domain"]
        listed = h.client.get(IDPS, headers=h.headers()).json()["idps"][idp["id"]]
        assert listed["workload_kind"] == "spiffe"

    def test_a_misfit_is_422_naming_the_field_and_nothing_is_saved(self, h, published):
        body = _spiffe_body(spiffe_trust_domain=None)
        r = h.client.post(IDPS, json=body, headers=h.headers())
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["code"] == "idp_preset_invalid"
        assert r.json()["detail"]["field"] == "spiffe_trust_domain"
        s = h.Factory()
        try:
            assert s.query(IdPServer).filter(IdPServer.issuer == body["issuer"]).count() == 0
        finally:
            s.close()
        assert published == []

    def test_a_kind_that_is_not_a_preset_is_refused(self, h):
        r = h.client.post(IDPS, json=_spiffe_body(workload_kind="okta"), headers=h.headers())
        assert r.status_code == 422

    def test_one_spiffe_issuer_per_trust_domain_and_tenant(self, h, published):
        first = _create_idp(h, _spiffe_body())
        r = h.client.post(IDPS, json=_spiffe_body(spiffe_trust_domain=first["spiffe_trust_domain"]), headers=h.headers())
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["field"] == "spiffe_trust_domain"
        _create_idp(h, _spiffe_body(spiffe_trust_domain=first["spiffe_trust_domain"]), tenant="t2")

    def test_an_aws_iam_issuer_is_brutors_own_row(self, h, published):
        idp = _create_idp(h, {"name": "AWS", "enabled": True, "workload_kind": "aws_iam", "aws_server_id": "brutor:t1:3fa9c2d1"})
        assert idp["protocol"] == "aws_iam" and idp["type"] == "manual"
        assert idp["issuer"] == "urn:brutor:aws-iam:brutor:t1:3fa9c2d1"
        assert idp["jwks_uri"] is None and idp["workload_audiences"] == []
        assert not (idp["supports_pkce"] or idp["supports_refresh_tokens"] or idp["supports_client_credentials"])
        assert idp["grant_types_supported"] == [] and idp["token_endpoint_auth_methods"] == []

        again = h.client.post(
            IDPS, json={"name": "AWS 2", "enabled": True, "workload_kind": "aws_iam", "aws_server_id": "brutor:t1:3fa9c2d1"},
            headers=h.headers(),
        )
        assert again.status_code == 409, again.text
        assert again.json()["detail"]["code"] == "aws_server_id_exists"
        assert again.json()["detail"]["idp_server_id"] == idp["id"]

        # Its server id moves its issuer with it.
        r = h.client.patch(f"{IDPS}/{idp['id']}", json={"aws_server_id": "brutor:t1:0000beef"}, headers=h.headers())
        assert r.status_code == 200, r.text
        assert r.json()["idp"]["issuer"] == "urn:brutor:aws-iam:brutor:t1:0000beef"

    @pytest.mark.parametrize(
        "over,field",
        [
            ({"issuer": "https://elsewhere.example"}, "issuer"),
            ({"workload_audiences": ["brutor"]}, "workload_audiences"),
            ({"max_token_lifetime_s": 900}, "max_token_lifetime_s"),
            ({"aws_server_id": "no"}, "aws_server_id"),
        ],
    )
    def test_an_aws_iam_issuer_takes_no_issuer_audience_or_lifetime(self, h, over, field):
        body = {"name": "AWS x", "enabled": True, "workload_kind": "aws_iam", "aws_server_id": f"brutor:t1:{_next():08x}", **over}
        r = h.client.post(IDPS, json=body, headers=h.headers())
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["field"] == field

    def test_an_aws_iam_issuer_takes_no_url(self, h):
        body = {"name": "AWS u", "enabled": True, "workload_kind": "aws_iam", "aws_server_id": "brutor:t1:0badf00d",
                "jwks_uri": "https://x.example/jwks"}
        r = h.client.post(IDPS, json=body, headers=h.headers())
        assert r.status_code == 422, r.text
        assert "jwks_uri" in r.text

    def test_an_oidc_provider_still_names_its_issuer_and_type(self, h):
        r = h.client.post(IDPS, json={"name": "No issuer", "enabled": True, "type": "manual"}, headers=h.headers())
        assert r.status_code == 422, r.text

    def test_create_update_and_delete_each_publish_one_event(self, h, published):
        idp = _create_idp(h, _spiffe_body())
        assert published == [("idp_server", "t1", idp["id"], "create")]
        published.clear()
        h.client.patch(f"{IDPS}/{idp['id']}", json={"name": "renamed"}, headers=h.headers())
        assert published == [("idp_server", "t1", idp["id"], "update")]
        published.clear()
        assert h.client.delete(f"{IDPS}/{idp['id']}", headers=h.headers()).status_code == 204
        assert published == [("idp_server", "t1", idp["id"], "delete")]


class TestOrphaning:
    def test_a_trust_domain_change_that_orphans_agents_is_409_naming_them(self, h, published):
        idp = _create_idp(h, _spiffe_body())
        td = idp["spiffe_trust_domain"]
        a = _agent(h, idp_server_id=idp["id"], idp_subject=f"spiffe://{td}/w")
        assert a.status_code == 201, a.text
        r = h.client.patch(f"{IDPS}/{idp['id']}", json={"spiffe_trust_domain": "moved.example"}, headers=h.headers())
        assert r.status_code == 409, r.text
        assert r.json()["detail"] == {
            "code": "idp_change_orphans_agents",
            "message": r.json()["detail"]["message"],
            "agent_ids": [a.json()["id"]],
            "agents_total": 1,
        }
        assert _idp_trust_domain(h, idp["id"]) == td

    def test_a_kind_change_that_orphans_agents_is_409(self, h, published):
        idp = _create_idp(h, _spiffe_body())
        td = idp["spiffe_trust_domain"]
        _agent(h, idp_server_id=idp["id"], idp_subject=f"spiffe://{td}/w")
        r = h.client.patch(
            f"{IDPS}/{idp['id']}", json={"workload_kind": "kubernetes", "spiffe_trust_domain": None}, headers=h.headers()
        )
        assert r.status_code == 409, r.text

    def test_a_change_its_agents_still_fit_is_saved(self, h, published):
        idp = _create_idp(h, _spiffe_body())
        _agent(h, idp_server_id=idp["id"], idp_subject=f"spiffe://{idp['spiffe_trust_domain']}/w")
        r = h.client.patch(f"{IDPS}/{idp['id']}", json={"workload_kind": "generic_oidc", "spiffe_trust_domain": None},
                           headers=h.headers())
        assert r.status_code == 200, r.text


def _idp_trust_domain(h, idp_id):
    s = h.Factory()
    try:
        return s.get(IdPServer, idp_id).spiffe_trust_domain
    finally:
        s.close()


class TestAgentRoutes:
    def test_a_subject_its_issuer_never_authenticates_is_422(self, h, published):
        idp = _create_idp(h, _spiffe_body())
        r = _agent(h, idp_server_id=idp["id"], idp_subject="spiffe://elsewhere.example/w")
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["code"] == "agent_subject_invalid_for_preset"
        assert r.json()["detail"]["problem"] == "trust_domain_mismatch"
        assert published == [("idp_server", "t1", idp["id"], "create")]

    def test_github_identities_pin_repository_and_environment(self, h, published):
        idp = _create_idp(h, {"name": f"GH {_next()}", "issuer": "https://token.actions.githubusercontent.com",
                              "type": "manual", "jwks_uri": "https://token.actions.githubusercontent.com/.well-known/jwks",
                              "enabled": True, "workload_audiences": ["brutor"], "workload_kind": "github_actions"})
        r = _agent(h, idp_server_id=idp["id"], idp_subject="repo:acme/app:environment:prod")
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["code"] == "required_claims_missing_for_preset"
        claims = {"repository": "acme/app", "environment": "prod"}
        r = _agent(h, idp_server_id=idp["id"], idp_subject="repo:acme/app:environment:prod", required_claims=claims)
        assert r.status_code == 201, r.text
        agent_id = r.json()["id"]
        assert h.client.get(f"{AGENTS}/{agent_id}", headers=h.headers()).json()["required_claims"] == claims
        # Dropping the environment pin is refused, and the claims stay.
        r = h.client.patch(f"{AGENTS}/{agent_id}", json={"required_claims": {"repository": "acme/app"}}, headers=h.headers())
        assert r.status_code == 422, r.text
        assert h.client.get(f"{AGENTS}/{agent_id}", headers=h.headers()).json()["required_claims"] == claims

    def test_required_claims_that_are_no_claim_set_are_422(self, h):
        r = _agent(h, required_claims={"iss": "x"})
        assert r.status_code == 422, r.text
        assert r.json()["detail"]["code"] == "required_claims_invalid"
        assert r.json()["detail"]["problems"][0]["member"] == "iss"

    def test_required_claims_round_trip_and_null_clears(self, h, published):
        r = _agent(h, required_claims={"team": "loans", "n": 1})
        assert r.status_code == 201, r.text
        agent_id = r.json()["id"]
        assert r.json()["required_claims"] == {"team": "loans", "n": 1}
        listed = h.client.get(AGENTS, headers=h.headers()).json()["agents"]
        assert [a["required_claims"] for a in listed if a["id"] == agent_id] == [{"team": "loans", "n": 1}]
        r = h.client.patch(f"{AGENTS}/{agent_id}", json={"required_claims": None}, headers=h.headers())
        assert r.status_code == 200 and r.json()["required_claims"] is None

    def test_an_issuer_of_another_tenant_is_404(self, h):
        other = _create_idp(h, _spiffe_body(), tenant="t2")
        r = _agent(h, idp_server_id=other["id"], idp_subject=f"spiffe://{other['spiffe_trust_domain']}/w")
        assert r.status_code == 404, r.text

    def test_an_issuer_that_is_no_workload_issuer_checks_nothing(self, h):
        idp = _create_idp(h, {"name": f"MCP OAuth {_next()}", "issuer": f"https://oauth{_next()}.example",
                              "type": "manual", "enabled": True})
        assert _agent(h, idp_server_id=idp["id"], idp_subject="anything at all").status_code == 201


class TestAgentChangesReachTheGateway:
    """Each change of an agent identity publishes exactly one invalidation of
    type `agent_identity` for its tenant."""

    def test_create(self, h, published):
        r = _agent(h)
        assert r.status_code == 201, r.text
        assert published == [("agent_identity", "t1", r.json()["id"], "create")]

    def test_update(self, h, published):
        agent_id = _agent(h).json()["id"]
        published.clear()
        assert h.client.patch(f"{AGENTS}/{agent_id}", json={"description": "d"}, headers=h.headers()).status_code == 200
        assert published == [("agent_identity", "t1", agent_id, "update")]

    def test_a_required_claims_change(self, h, published):
        agent_id = _agent(h).json()["id"]
        published.clear()
        r = h.client.patch(f"{AGENTS}/{agent_id}", json={"required_claims": {"team": "x"}}, headers=h.headers())
        assert r.status_code == 200, r.text
        assert published == [("agent_identity", "t1", agent_id, "update")]

    def test_revoke(self, h, published):
        agent_id = _agent(h).json()["id"]
        published.clear()
        assert h.client.post(f"{AGENTS}/{agent_id}/revoke", headers=h.headers()).status_code == 200
        assert published == [("agent_identity", "t1", agent_id, "update")]

    def test_the_other_tenant_is_named_for_its_own(self, h, published):
        r = _agent(h, tenant="t2")
        assert published == [("agent_identity", "t2", r.json()["id"], "create")]

    def test_a_refused_change_publishes_nothing(self, h, published):
        agent_id = _agent(h).json()["id"]
        published.clear()
        r = h.client.patch(f"{AGENTS}/{agent_id}", json={"required_claims": {"aud": "x"}}, headers=h.headers())
        assert r.status_code == 422
        assert published == []

    def test_the_stored_row_holds_the_claims(self, h, published):
        agent_id = _agent(h, required_claims={"team": "y"}).json()["id"]
        s = h.Factory()
        try:
            assert s.get(AgentIdentity, agent_id).required_claims == {"team": "y"}
        finally:
            s.close()


# ---------------------------------------------------------------------------
# The subject of an AWS IAM identity, in every partition the gateway accepts
# (tests/fixtures/aws_role_arn_cases.json; the Admin Console holds to the
# same cases)
# ---------------------------------------------------------------------------

_ARN_CASES = json.loads((Path(__file__).parent / "fixtures" / "aws_role_arn_cases.json").read_text())


@pytest.mark.parametrize("subject", _ARN_CASES["valid"])
def test_a_role_arn_of_every_partition_fits_aws_iam(subject):
    wp.check_agent(_row("aws_iam"), subject, None)


@pytest.mark.parametrize("subject", _ARN_CASES["invalid"])
def test_anything_else_is_not_an_aws_iam_subject(subject):
    with pytest.raises(wp.AgentInvalidForPreset) as refused:
        wp.check_agent(_row("aws_iam"), subject, None)
    assert refused.value.code == wp.AgentInvalidForPreset.SUBJECT
