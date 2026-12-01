# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What the assurance report and the identity views say about who called an AI
System.

What is worth defending:

  * **The report carries an identity section** (spec 1.11): the effective
    policy and its sources, the period's calls by credential level with the
    share attributed by network, the gate exceptions in force during the
    period, the tenant setting with who enabled it and when and every change
    to it during the period, and the sentence that says what a bound key
    does not prove.
  * **The identity summary names what lowered the floor** and the share of
    network-attributed calls.
  * **Brutor tokens are listed once per credential they were exchanged
    from**, with how many tokens.
  * **A run says what its weakest credential attributes it to**: possession,
    network or workload, in the run list and the run detail.
  * **The section names the networks** (spec 1.13): the period's calls by
    the client network's class, the distinct networks, the cloud labels with
    the most calls, the runs' distinct networks, and what the core classified
    with (its staleness included; null with the reason when the core does
    not answer). Never a full address.
  * **And the findings partners posted**, per source, with whether its
    policy lets them affect health and how many were capped.
"""

from __future__ import annotations

import uuid
from datetime import timedelta

import pytest

from app.database.models.ai_system_run import AISystemRun
from app.database.models.resource_group import ResourceGroup
from app.services.ai_system_assurance import NETWORK_ATTRIBUTION_SENTENCE, build_report
from tests.test_identity_policy_routes import (
    _exception,
    _group,
    harness_on,
    _network_bound,
    _now,
    _row,
)

SENTENCE = (
    "Traffic at bound_key is attributed by network and key, not by workload: any process inside "
    "the allowed ranges holding a copy of the key is counted as this AI System."
)


@pytest.fixture(params=["sqlite", "postgres"])
def h(request):
    yield from harness_on(request.param, "p2_s5_report")


def _seed_calls(h, sid):
    def fn(s):
        s.add_all([
            _row("t1", sid, kind="api_key", level="bound_key", ref="api_key:kb", outcome="met",
                 api_key_id="kb", name="bound"),
            _row("t1", sid, kind="api_key", level="bound_key", ref="api_key:kb", outcome="met",
                 api_key_id="kb", name="bound"),
            _row("t1", sid, kind="api_key", level="bound_key", ref="api_key:kb", outcome="met",
                 api_key_id="kb", name="bound"),
            _row("t1", sid, kind="brutor_token", level="workload",
                 ref="brutor_token:aaaaaaaaaaaaaaaaaaaaaa←token:idp-a:spiffe://x/agent", outcome="met"),
            _row("t1", sid, kind="brutor_token", level="workload",
                 ref="brutor_token:bbbbbbbbbbbbbbbbbbbbbb←token:idp-a:spiffe://x/agent", outcome="met"),
            _row("t1", sid, kind="brutor_token", level="workload",
                 ref="brutor_token:cccccccccccccccccccccc←token:idp-a:spiffe://x/other", outcome="met"),
            _row("t1", sid, kind="human_session", level=None, ref="session:admin:1", outcome="exempt"),
        ])

    h.seed(fn)


def _report(h, sid):
    s = h.Factory()
    try:
        return build_report(s, s.get(ResourceGroup, sid), period_hours=72)
    finally:
        s.close()


class TestReport:
    def test_the_spec_version_and_the_sentence(self):
        from app import standards

        assert standards.REPORT_SPEC_VERSION == "1.17"  # 1.12 tool_spend; 1.13 identity findings; 1.14 delegate outcome basis; 1.15 run_policies; 1.16 consumptions; 1.17 runtime_coverage
        assert NETWORK_ATTRIBUTION_SENTENCE == SENTENCE

    def test_the_section(self, h):
        sid = _group(h, "sys-r", ai_system=True, stage="active", tier="limited")
        xid = _exception(h, sid)
        _network_bound(h, {"min_ipv4_prefix_length": 30})
        _seed_calls(h, sid)
        report = _report(h, sid)
        section = report["identity_assurance"]
        assert section["available"] is True
        assert section["effective"]["min_assurance"] == "bound_key"
        assert section["sources"]["min_assurance"]["lowered_by_exception"] is True
        assert section["sources"]["min_assurance"]["lowered_by_tenant_setting"] is True
        assert section["lowered_by"] == ["gate_exception", "tenant_setting"]
        assert section["calls_by_level"] == {"key": 0, "bound_key": 3, "workload": 3, "workload_pop": 0,
                                             "outside_ladder": 1}
        assert section["network_attributed_share"] == pytest.approx(0.5)
        (exception,) = section["exceptions"]
        assert exception["id"] == xid and exception["active"] is True
        setting = section["network_bound_keys_in_production"]
        assert setting["min_ipv4_prefix_length"] == 30 and setting["enabled_by"] == "admin_t1"
        (change,) = section["network_bound_keys_in_production_changes"]
        assert change["before"] is None and change["after"]["min_ipv4_prefix_length"] == 30
        assert section["statement"] == SENTENCE
        assert report["spec_version"] == "1.17"

    def test_exceptions_that_ended_before_the_period_are_not_listed(self, h):
        sid = _group(h, "sys-old", ai_system=True, stage="active")
        _exception(h, sid, xid="gex-long-gone", days=-10)
        _exception(h, sid, xid="gex-recent", days=-1)
        listed = [e["id"] for e in _report(h, sid)["identity_assurance"]["exceptions"]]
        assert listed == ["gex-recent"]

    def test_a_quiet_system(self, h):
        sid = _group(h, "sys-q", ai_system=True, stage="approved")
        section = _report(h, sid)["identity_assurance"]
        assert section["network_attributed_share"] is None
        assert section["lowered_by"] == [] and section["exceptions"] == []
        assert section["network_bound_keys_in_production"] is None
        assert section["network_bound_keys_in_production_changes"] == []

    def test_the_report_validates_against_its_schema(self, h):
        import jsonschema

        from app.standards import REPORT_SPEC, load_schema

        sid = _group(h, "sys-schema", ai_system=True, stage="active")
        _seed_calls(h, sid)
        jsonschema.validate(_report(h, sid), load_schema(REPORT_SPEC))


class TestNetworksAndPartners:
    """Spec 1.13."""

    @pytest.fixture(autouse=True)
    def _core(self, monkeypatch):
        import httpx

        from app.services import core_identity_client
        from app.services.identity_detection import views

        self.answer = {
            "cloud_ranges": {"configured": True, "stale": True, "error": None, "providers": [
                {"provider": "aws", "fetched_at": "2026-10-01T03:00:00Z", "sha256": "a" * 64, "prefixes": 9,
                 "loaded": True, "error": None, "stale": True, "level": "stale"}]},
            "mmdb": {"configured": False, "files": []},
            "loaded_at": "2026-11-20T03:01:00Z",
        }
        self.status = 200

        def stub(request):
            return httpx.Response(self.status, json=self.answer)

        monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", "http://core.invalid")
        monkeypatch.setattr(core_identity_client, "_TRANSPORT", httpx.MockTransport(stub))
        views._classification_cache.clear()
        yield
        views._classification_cache.clear()

    def _calls(self, h, sid):
        def fn(s):
            for net, cls, label, n in (("52.94.76.0/24", "cloud", "aws:eu-west-1", 3),
                                       ("52.95.0.0/24", "cloud", "aws:us-east-1", 1),
                                       ("10.1.2.0/24", "private", None, 2),
                                       (None, None, None, 1)):
                for _ in range(n):
                    row = _row("t1", sid, kind="api_key", level="key", ref="api_key:k", outcome="met")
                    row.source_network, row.network_class, row.network_label = net, cls, label
                    s.add(row)
            for i, count in enumerate((1, 1, 2, 3, None)):
                s.add(AISystemRun(
                    id=f"run-{uuid.uuid4().hex[:8]}", tenant_id="t1", ai_system_id=sid,
                    root_task_id=f"root-{i}-{uuid.uuid4().hex[:6]}", started_at=_now() - timedelta(hours=2),
                    terminal_state="completed", finalized_by="terminal", chain_integrity="intact",
                    source_network_count=count,
                ))

        h.seed(fn)

    def test_the_networks(self, h):
        sid = _group(h, "sys-n", ai_system=True, stage="approved")
        self._calls(h, sid)
        nets = _report(h, sid)["identity_assurance"]["networks"]
        assert nets["calls_by_class"] == {"loopback": 0, "private": 2, "cgnat": 0, "link_local": 0, "cloud": 4,
                                          "other": 0, "unknown": 1}
        assert nets["distinct_source_networks"] == 3
        assert nets["top_cloud_labels"] == [{"label": "aws:eu-west-1", "calls": 3},
                                            {"label": "aws:us-east-1", "calls": 1}]
        assert nets["runs_source_network_count"] == {"p50": 1, "max": 3}
        assert nets["classification"] == {
            "cloud_ranges": [{"provider": "aws", "fetched_at": "2026-10-01T03:00:00Z", "loaded": True,
                              "stale": True, "level": "stale"}],
            "stale": True, "mmdb_configured": False}
        assert nets["classification_error"] is None
        assert "sha256" not in str(nets)

    @pytest.mark.parametrize("provider", [
        {"provider": "aws", "fetched_at": "2026-10-01T03:00:00Z", "loaded": True, "stale": True},
        {"provider": "aws", "fetched_at": "2026-10-01T03:00:00Z", "loaded": True, "stale": True,
         "level": "ancient"},
        {"provider": "aws", "fetched_at": "2026-10-01T03:00:00Z", "loaded": True, "stale": False,
         "level": "stale"},
    ], ids=["no_level", "unknown_level", "level_and_stale_disagree"])
    def test_a_provider_without_a_level_the_core_judged_is_no_status(self, h, provider):
        """Each provider's age level is the core's judgement, passed through
        member for member: a provider without one, with one outside the four,
        or whose `stale` is not `level == "stale"`, is not a status."""
        self.answer["cloud_ranges"]["providers"] = [provider]
        sid = _group(h, "sys-n3", ai_system=True, stage="approved")
        nets = _report(h, sid)["identity_assurance"]["networks"]
        assert nets["classification"] is None
        assert nets["classification_error"] == "the core's answer is not a classification status"

    def test_a_file_that_did_not_load_has_no_level(self, h):
        self.answer["cloud_ranges"]["providers"] = [
            {"provider": "gcp", "fetched_at": None, "loaded": False, "error": "missing", "stale": False,
             "level": None}]
        self.answer["cloud_ranges"]["stale"] = False
        sid = _group(h, "sys-n4", ai_system=True, stage="approved")
        nets = _report(h, sid)["identity_assurance"]["networks"]
        assert nets["classification"]["cloud_ranges"] == [
            {"provider": "gcp", "fetched_at": None, "loaded": False, "stale": False, "level": None}]

    def test_a_core_that_does_not_answer_is_said_so(self, h):
        self.status = 503
        sid = _group(h, "sys-n2", ai_system=True, stage="approved")
        nets = _report(h, sid)["identity_assurance"]["networks"]
        assert nets["classification"] is None
        assert nets["classification_error"] == "the core answered 503"
        assert nets["runs_source_network_count"] == {"p50": None, "max": None}

    def test_the_partners_findings(self, h):
        from app.database.models.external_finding import ExternalFinding
        from app.database.models.integration_source import IntegrationSource
        from app.services.assurance_inbox import AssuranceInboxService

        sid = _group(h, "sys-x", ai_system=True, stage="active")

        def fn(s):
            s.add(IntegrationSource(tenant_id="t1", source_name="acme-sec", updated_by="admin_t1"))
            s.add(IntegrationSource(tenant_id="t1", source_name="trusted-sec", updated_by="admin_t1",
                                    max_severity="critical", affects_health=True))
            s.flush()
            svc = AssuranceInboxService()
            for source, fid, reported, stored, exempt in (
                ("acme-sec", "x1", "critical", "warning", True),
                ("acme-sec", "x2", "warning", "warning", True),
                ("trusted-sec", "x3", "critical", "critical", False),
            ):
                item = svc.raise_item(s, tenant_id="t1", ai_system_id=sid, category="external_finding",
                                      severity=stored, fingerprint=f"external_finding:{source}:{fid}", title="t",
                                      source=f"external:{source}", health_exempt=exempt, evidence={})
                s.add(ExternalFinding(
                    id=f"xf-{fid}", tenant_id="t1", source=f"external:{source}", external_id=fid, kind="other",
                    ai_system_id=sid, severity_reported=reported, severity=stored, title="t", evidence={},
                    received_count=1, first_received_at=_now(), last_received_at=_now(), inbox_item_id=item.id))

        h.seed(fn)
        ext = _report(h, sid)["identity_assurance"]["external_findings"]
        assert ext["by_source"] == {
            "external:acme-sec": {"raised": 2, "open": 2, "affects_health": False, "max_severity": "warning",
                                  "capped": 1},
            "external:trusted-sec": {"raised": 1, "open": 1, "affects_health": True, "max_severity": "critical",
                                     "capped": 0},
        }
        assert ext["statement"] == (
            "Reported by external sources and not verified by Brutor; they never change enforcement.")

    def test_the_section_validates_against_the_schema(self, h):
        import jsonschema

        from app.standards import REPORT_SPEC, load_schema

        sid = _group(h, "sys-v", ai_system=True, stage="approved")
        self._calls(h, sid)
        report = _report(h, sid)
        assert report["identity_assurance"]["available"] is True
        jsonschema.validate(report, load_schema(REPORT_SPEC))
        self.status = 500
        from app.services.identity_detection import views

        views._classification_cache.clear()
        jsonschema.validate(_report(h, sid), load_schema(REPORT_SPEC))


class TestIdentityViews:
    def test_the_summary_names_the_lowering_and_the_share(self, h):
        sid = _group(h, "sys-sum", ai_system=True, stage="active")
        _seed_calls(h, sid)
        body = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/summary", headers=h.headers()).json()
        assert body["lowered_by"] == []
        assert body["network_attributed_share"] == pytest.approx(0.5)
        _network_bound(h)
        body = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/summary", headers=h.headers()).json()
        assert body["lowered_by"] == ["tenant_setting"]
        assert body["effective"]["min_assurance"] == "bound_key"
        assert body["credentials"] == 4  # the key, two parents, the session

    def test_no_calls_on_the_ladder_is_no_share(self, h):
        sid = _group(h, "sys-none", ai_system=True, stage="approved")
        body = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/summary", headers=h.headers()).json()
        assert body["network_attributed_share"] is None

    def test_brutor_tokens_are_one_row_per_parent(self, h):
        sid = _group(h, "sys-tok", ai_system=True, stage="approved")
        _seed_calls(h, sid)
        body = h.client.get(f"/v1/admin/ai-systems/{sid}/identity/credentials", headers=h.headers()).json()
        by_ref = {i["credential_ref"]: i for i in body["items"]}
        assert body["total"] == 4
        agent = by_ref["token:idp-a:spiffe://x/agent"]
        assert agent["credential_kind"] == "brutor_token" and agent["calls"] == 2 and agent["token_count"] == 2
        assert by_ref["token:idp-a:spiffe://x/other"]["token_count"] == 1
        assert by_ref["api_key:kb"]["token_count"] is None and by_ref["api_key:kb"]["calls"] == 3


class TestRunAttribution:
    @pytest.mark.parametrize("level,attribution", [
        ("key", "possession"), ("bound_key", "network"), ("workload", "workload"),
        ("workload_pop", "workload"), (None, None),
    ])
    @pytest.mark.parametrize("model", ["RunSummary", "RunDetail"])
    def test_a_run_says_what_it_is_attributed_to(self, level, attribution, model):
        from app.api.v1.models.admin import ai_system_run

        RunDetail = getattr(ai_system_run, model)

        run = AISystemRun(id=f"run-{uuid.uuid4().hex[:6]}", tenant_id="t1", root_task_id="root",
                          ai_system_id="sys", started_at=_now() - timedelta(hours=1),
                          terminal_state="completed", finalized_by="terminal", chain_integrity="intact",
                          credential_assurance_min=level)
        # What the run detail route hands the model: the row's members.
        fields = {k: v for k, v in run.to_dict().items() if k in RunDetail.model_fields and v is not None}
        detail = RunDetail.model_validate(fields)
        assert detail.credential_attribution == attribution
        assert detail.model_dump()["credential_attribution"] == attribution
