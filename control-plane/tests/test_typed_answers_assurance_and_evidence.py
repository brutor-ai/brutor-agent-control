# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Typed answers and offset pagination of the Assurance Report, its snapshot
history and certificate, the evidence records, keys and bundles, and the
Evidence Reports.

Each operation is called through the real route with rows that fill every
optional member. For an answer a response model filters (`assert_every_answer_kept`
proves it drops nothing the handler returned) and for a SIGNED, HASHED document
the handler serves unfiltered (the assurance report and certificate, the
evidence bundle: the document must reach the client byte for byte, so no model
sits in front of it), `assert_answer_declared` proves every served member is in
the operation's schema, at every depth.

The Assurance Report is held to its published standard
(`app/standards/ai_system_assurance_report.schema.json`): every property the
standard declares, at every level, is declared by the model.

Each list proves the pagination contract: `limit`/`offset` honoured, `total`
over every match, pages of a set with ties in the sort key concatenating to the
whole set, `limit` above the maximum and a negative `offset` refused, and the
declared `x-brutor-pagination`.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from datetime import datetime, timedelta, timezone

import jsonschema
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from app import standards
from app.api.v1.endpoints.admin.compliance_reports import create_compliance_reports_router
from app.api.v1.endpoints.admin.evidence import create_evidence_router
from app.api.v1.endpoints.admin.ai_system_response import create_ai_system_response_router
from app.core.logging_system import BrutorLogger
from app.database.models.action_record import ActionRecord
from app.database.models.compliance_report import ComplianceReport
from app.database.models.evidence_bundle import EvidenceBundle
from app.database.models.evidence_log import EvidenceLog
from app.database.models.evidence_settings import EvidenceSettings
from app.database.models.evidence_signing_key import EvidenceSigningKey
from app.services.evidence import core_client
from tests.admin_endpoint_harness import build_admin_harness
from tests.delegate_basis_fixture import T1, contract, served, system
from tests.response_fidelity import _resolve
from tests.response_fidelity import (
    assert_answer_declared,
    assert_every_answer_kept,
    assert_no_member_lost,
    served_answers,
    undeclared_members,
)

TENANT = "t1"
OTHER = "t2"
RECORDS = "/v1/admin/evidence/records"
KEYS = "/v1/admin/evidence/keys"
BUNDLES = "/v1/admin/evidence/bundles"
VERIFY = "/v1/admin/evidence/bundles/verify"
REPORTS = "/v1/admin/compliance/reports"
LOG_ID = hashlib.sha256(b"deployment|t1").hexdigest()
T0 = datetime(2026, 9, 1, 12, 0, tzinfo=timezone.utc)


def _declared(h, path, method="get"):
    return h.app.openapi()["paths"][path][method]["x-brutor-pagination"]


def _walk(h, path, items, limit, headers=None, **params):
    """Every page of a list, concatenated; asserts the page envelope."""
    seen, offset, total = [], 0, None
    while True:
        r = h.client.get(path, params={"limit": limit, "offset": offset, **params}, headers=headers or h.headers())
        assert r.status_code == 200, r.text
        body = r.json()
        assert body["limit"] == limit and body["offset"] == offset
        total = body["total"] if total is None else total
        assert body["total"] == total
        assert len(body[items]) <= limit
        seen.extend(body[items])
        offset += limit
        if offset >= body["total"]:
            return seen, total


def _refuses_bad_paging(h, path, limit_max):
    assert h.client.get(path, params={"limit": limit_max + 1}, headers=h.headers()).status_code == 422
    assert h.client.get(path, params={"limit": 0}, headers=h.headers()).status_code == 422
    assert h.client.get(path, params={"offset": -1}, headers=h.headers()).status_code == 422
    assert h.client.get(path, params={"limit": limit_max}, headers=h.headers()).status_code == 200


def _json_response_schema(h, path, method):
    """The `application/json` schema of a 200, and that it is the only media type."""
    content = h.app.openapi()["paths"][path][method]["responses"]["200"]["content"]
    assert list(content) == ["application/json"], content
    return content["application/json"]["schema"]


# --------------------------------------------------------------------------
# A bundle as the core builds it, with every optional member filled
# --------------------------------------------------------------------------

DIGEST = "ab" * 32
RECORD_BODY = {
    "schema": "ai.brutor/action-record/v1",
    "record_id": "11" * 32,
    "action_id": "mcp/tools/call/send_payment",
    "kind": "decide",
    "operator": "tenant-t1",
    "system": {"ai_system_id": "sys-a", "contract_version": 3, "contract_hash": "22" * 32},
    "timestamp": "2026-09-01T12:00:00.000Z",
    "epoch": "epoch-1",
    "verdict": "executed",
    "disposition": {
        "decision": "accept",
        "approver": "human",
        "human_disposed": True,
        "authority": "oncall",
        "reason_digest": "33" * 32,
    },
    "effect": {
        "type": "tools/call",
        "status": "confirmed",
        "request_digest": "44" * 32,
        "response_digest": "55" * 32,
        "attestation": "gate_observed",
        "irreversibility": "reversible",
    },
    "controls": [
        {
            "id": "guardrail.pii",
            "result": "pass",
            "blocking": False,
            "severity": "low",
            "kind": "guardrail",
            "evidence_digest": "66" * 32,
        }
    ],
    "model": {"model_id": "gpt-4o", "provider": "openai", "deciding_model": "gpt-4o"},
    "attestation": {
        "runtime": "brutor-gateway",
        "observation": "in_path",
        "input_digest": "77" * 32,
        "output_digest": "88" * 32,
        "digest_salt": "99" * 16,
        "numbers_canonicalized": True,
    },
    "context": {
        "surface": "mcp",
        "http_status": 200,
        "backfilled": True,
        "tags": ["eu_ai_act.art13"],
        "skill": {
            "schema": "ai.brutor/skill-evidence/v1",
            "skill_id": "skill-1",
            "version": 2,
            "delivery_mode": "inline",
            "event": "activated",
            "contract": {"conformance": "ok"},
        },
    },
    "chain": {"parent_record_id": "aa" * 32, "relation": "confirms"},
    "references": [{"type": "evidence_pointer", "digest_alg": "sha256", "digest": "bb" * 32, "purpose": "input"}],
}

REPORT_ROW = {
    "ai_system_id": "sys-a",
    "ai_system_name": "System A",
    "obligation_key": "art13",
    "obligation_title": "Transparency",
    "reference": "Art. 13",
    "provision_note": "Not legal advice",
    "applicability": "applies",
    "applicability_reason": "high risk",
    "applies_from": "2026-08-02",
    "obligation_limit": "Covers routed traffic only",
    "statement_key": "art13.logs",
    "statement": "Calls are logged",
    "resolver": "evidence.logged_share",
    "params": {"surface": "mcp", "kinds": ["decide", "fyi"], "min_share": 0.9, "strict": True, "none": None},
    "basis": "judged",
    "status": "met",
    "n": 57,
    "m": 60,
    "detail": "Judged: met 57 of 60.",
    "limit": "Not the system of record",
    "citations": ["cc" * 32],
    "catalog_version": "2026-08",
    "human_agreement": {
        "chk-1": {
            "n": 34,
            "agreements": 31,
            "observed_agreement": 0.91,
            "kappa": 0.8,
            "ci95": [0.77, 0.97],
            "mae": None,
            "numeric_n": 0,
            "blind": True,
            "insufficient_sample": False,
            "below_threshold": False,
            "threshold": 0.8,
        }
    },
}
REPORT_ROW_NOT_COVERED = {
    "ai_system_id": "sys-a",
    "ai_system_name": "System A",
    "obligation_key": "art99",
    "obligation_title": "Unmapped",
    "reference": None,
    "provision_note": "Not legal advice",
    "applicability": "applies",
    "applicability_reason": "",
    "applies_from": "2026-08-02",
    "obligation_limit": None,
    "statement_key": None,
    "basis": None,
    "status": "not_covered",
    "detail": "No evidence statement in the catalog for this obligation.",
}
REPORT_SUMMARY = {
    "obligations_in_scope": 2,
    "statements": 1,
    "recomputed": {},
    "judged": {"met": 1},
    "indicator": {},
    "declared": {},
    "not_covered": [{"ai_system_id": "sys-a", "obligation_key": "art99"}],
    "stated_limits": ["Covers routed traffic only"],
    "schema_version": 1,
    "framework": {
        "id": "eu-ai-act",
        "title": "EU AI Act",
        "kind": "regulation",
        "reference": "2024/1689",
        "verified_against_instrument": True,
    },
    "catalog_version": "2026-08",
    "systems": [{"id": "sys-a", "name": "System A"}],
    "window_start": "2026-08-01T00:00:00+00:00",
    "window_end": "2026-09-01T00:00:00+00:00",
    "witness": {
        "heads_by_grade": {"witnessed": 2},
        "latest_head": {"id": "th-1", "tree_size": 9, "root": "dd" * 32, "grade": "witnessed"},
    },
    "runs_sealed": 12,
    "declared_prunes": [{"ai_system_id": "sys-a", "status": "met", "detail": "none declared"}],
    "scope_census": {"human_signed": False, "signed_by": None, "signed_at": None, "note": "Not signed"},
    "provision_note": "Not legal advice",
    "bundle_error": "bundle_too_large",
}


def rich_bundle():
    """`ai.brutor/evidence-bundle/v1` with every optional member present."""
    return {
        "manifest": {
            "kind": "ai.brutor/evidence-bundle",
            "version": 1,
            "bundle_id": "bdl-1",
            "selector": {"ai_system_id": "sys-a", "from": "2026-09-01T00:00:00.000Z", "to": "2026-09-02T00:00:00.000Z"},
            "produced_at": "2026-09-02T00:00:01.000Z",
            "issuer": "brutor.example",
            "log_id": LOG_ID,
            "kids": ["aa" * 32],
            "completeness": {
                "closure_depth": 1,
                "records_mode": "declared_incomplete",
                "selection": "contiguous",
                "payloads_mode": "none",
                "suppressed_fields": [],
                "missing": ["ee" * 32],
            },
            "verification": {"self_report": {"records": 1, "proofs": 1, "heads": 1}},
            "root_record_id": "11" * 32,
            "framework_id": "eu-ai-act",
            "catalog_version": "2026-08",
        },
        "records": [{"record": RECORD_BODY, "statement_b64": "c3RhdGVtZW50", "seq": 0}],
        "proofs": [{"record_id": "11" * 32, "leaf_index": 0, "tree_size": 2, "path": ["ff" * 32]}],
        "tree_heads": [
            {
                "statement_b64": "aGVhZA==",
                "transparent_statement_b64": "dHJhbnNwYXJlbnQ=",
                "receipts": [{"kind": "witness", "receipt_b64": "cmVjZWlwdA==", "grade": "witnessed"}],
            }
        ],
        "consistency": [{"from_size": 1, "to_size": 2, "path": ["ab" * 32]}],
        "prunes": [],
        "disclosures": {},
        "extensions": {
            "ai.brutor/evidence-report/v1": {
                "framework_id": "eu-ai-act",
                "catalog_version": "2026-08",
                "report_id": "rpt-1",
                "report_record_id": "11" * 32,
                "ai_system_id": "sys-a",
                "cadence": "monthly",
                "period_start": "2026-08-01",
                "period_end": "2026-08-31",
                "summary": REPORT_SUMMARY,
                "rows": [REPORT_ROW, REPORT_ROW_NOT_COVERED],
            }
        },
        "countersignatures": [{"by": "auditor", "sig": "c2ln"}],
    }


# --------------------------------------------------------------------------
# GET /v1/admin/evidence/records, /keys, POST /bundles, /bundles/verify
# --------------------------------------------------------------------------


def _seed_evidence(session):
    session.add(
        EvidenceLog(
            log_id=LOG_ID, tenant_id=TENANT, next_seq=40, tree_size=40, root="00" * 32, kid="aa" * 32
        )
    )
    # Every row at one timestamp: the order rests on the tie-breakers.
    for i in range(23):
        body = dict(RECORD_BODY, record_id=f"{i:064x}")
        session.add(
            ActionRecord(
                record_id=f"{i:064x}", tenant_id=TENANT, log_id=LOG_ID, seq=i, root_task_id="run-1",
                ai_system_id="sys-a", proxy_log_id="pl-1", verdict="executed", kind="decide", surface="mcp",
                epoch="epoch-1", timestamp=T0, tags=["eu_ai_act.art13", "gdpr.art30"], record=body,
                statement=b"s", kid="aa" * 32,
            )
        )
    session.add(
        ActionRecord(
            record_id="ff" * 32, tenant_id=OTHER, log_id="other-log", seq=0, verdict="executed", kind="decide",
            surface="mcp", timestamp=T0, record={}, statement=b"s", kid="aa" * 32,
        )
    )
    for i in range(7):
        session.add(
            EvidenceSigningKey(
                kid=f"{i:02x}" * 32, tenant_id=None if i % 2 else TENANT, encrypted_seed="seed",
                status="active" if i == 0 else "retired",
            )
        )
    session.add(EvidenceSigningKey(kid="f1" * 32, tenant_id=OTHER, encrypted_seed="seed", status="active"))


#: The core's environment keys (no row): the deployment key it signs with
#: and one it lists as retired, with its window.
ENV_KEYS = {"keys": [
    {"kid": "c1" * 32, "status": "active", "scope": "deployment"},
    {"kid": "c2" * 32, "status": "retired", "scope": "deployment", "valid_until": "2026-08-01T00:00:00.000Z"},
]}


@pytest.fixture()
def ev(monkeypatch):
    from app.services.evidence import core_client

    monkeypatch.setattr(core_client, "published_keys", lambda **kw: ENV_KEYS)
    h = build_admin_harness(
        [create_evidence_router(BrutorLogger("typed-answers-c-evidence")), create_compliance_reports_router(BrutorLogger("typed-answers-c-reports"))],
        logger_name="typed-answers-c-evidence",
    )
    h.seed(_seed_evidence)
    yield h
    h.close()


def test_records_answer_keeps_and_declares_every_member(ev):
    headers = ev.headers()
    with served_answers() as rec:
        r = ev.client.get(RECORDS, params={"limit": 5}, headers=headers)
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(ev.app, "GET", RECORDS, r.json())
    item = r.json()["items"][0]
    assert item["tags"] == ["eu_ai_act.art13", "gdpr.art30"]
    assert item["chain"] == {"parent_record_id": "aa" * 32, "relation": "confirms"}
    assert item["effect_mode"] == "confirmed" and item["human_disposed"] is True


def test_records_pages_with_ties_in_the_sort_key_cover_the_set_once(ev):
    seen, total = _walk(ev, RECORDS, "items", 5)
    ids = [i["record_id"] for i in seen]
    assert total == 23 and len(ids) == 23 and len(set(ids)) == 23
    assert "ff" * 32 not in ids, "another tenant's record is never listed"
    assert [i["seq"] for i in seen] == sorted((i["seq"] for i in seen), reverse=True)


def test_records_total_counts_the_filtered_set_not_the_page(ev):
    body = ev.client.get(RECORDS, params={"limit": 2, "offset": 21, "kind": "decide"}, headers=ev.headers()).json()
    assert (body["total"], body["limit"], body["offset"], len(body["items"])) == (23, 2, 21, 2)
    none = ev.client.get(RECORDS, params={"verdict": "denied"}, headers=ev.headers()).json()
    assert none["total"] == 0 and none["items"] == []


def test_records_declare_their_pagination_and_refuse_bad_paging(ev):
    assert _declared(ev, RECORDS) == {"style": "offset", "limit_max": 200, "items": "items"}
    _refuses_bad_paging(ev, RECORDS, 200)


def test_keys_answer_keeps_and_declares_every_member(ev):
    ev.seed(lambda s: s.merge(EvidenceSettings(tenant_id=TENANT, per_tenant_key=True, salt_digests_default=False)))
    headers = ev.headers()
    with served_answers() as rec:
        r = ev.client.get(KEYS, headers=headers)
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(ev.app, "GET", KEYS, r.json())
    body = r.json()
    assert body["per_tenant_key"] is True and body["log_kid"] == "aa" * 32 and body["total"] == 9
    assert {k["source"] for k in body["items"]} == {"stored", "environment"}


def test_keys_pages_cover_the_set_once_and_stay_in_the_tenant(ev):
    # created_at is one server default per insert batch: ties are the norm.
    seen, total = _walk(ev, KEYS, "items", 3)
    kids = [k["kid"] for k in seen]
    assert total == 9 and len(set(kids)) == 9 and "f1" * 32 not in kids


def test_keys_declare_their_pagination_and_refuse_bad_paging(ev):
    assert _declared(ev, KEYS) == {"style": "offset", "limit_max": 500, "items": "items"}
    _refuses_bad_paging(ev, KEYS, 500)


def test_build_bundle_serves_the_core_document_unaltered_and_declared(ev, monkeypatch):
    built = {
        "bundle_id": "bdl-1",
        "bundle_digest": DIGEST,
        "record_id": "11" * 32,
        "persisted": True,
        "disclosure_id": "dsc-1",
        "bundle": rich_bundle(),
    }
    monkeypatch.setattr(core_client, "build_bundle", lambda *a, **k: built)
    r = ev.client.post(BUNDLES, json={"selector": {"root_task_id": "run-1"}}, headers=ev.headers())
    assert r.status_code == 200, r.text
    assert r.json() == built, "the bundle is served exactly as the core built it"
    assert_answer_declared(ev.app, "POST", BUNDLES, r.json())
    schema = _json_response_schema(ev, BUNDLES, "post")
    assert schema == {"$ref": "#/components/schemas/BuiltBundle"}


def test_build_bundle_member_the_model_does_not_declare_is_found(ev):
    stray = rich_bundle()
    stray["manifest"]["completeness"]["new_member"] = 1
    stray["records"][0]["record"]["context"]["skill"]["new_member"] = 1
    document = ev.app.openapi()
    schema = {"$ref": "#/components/schemas/EvidenceBundleDocument"}
    missing = undeclared_members(document, schema, stray)
    assert missing == ["$.manifest.completeness.new_member", "$.records[0].record.context.skill.new_member"] or (
        "$.manifest.completeness.new_member" in missing
    )


def test_verify_answer_keeps_and_declares_every_member(ev, monkeypatch):
    result = {
        "ok": False,
        "findings": [
            {"code": "kid_not_pinned", "severity": "warning", "detail": "not pinned"},
            {"code": "bad_proof", "severity": "error", "detail": "path", "record_id": "11" * 32},
        ],
        "bundle_digest": DIGEST,
        "records_verified": 1,
        "proofs_verified": 1,
        "heads_verified": 1,
        "missing": ["ee" * 32],
    }
    monkeypatch.setattr(core_client, "verify_bundle", lambda b, **kw: dict(result))
    with served_answers() as rec:
        r = ev.client.post(VERIFY, json={"bundle": {"manifest": {}}, "bundle_digest": DIGEST.upper()}, headers=ev.headers())
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(ev.app, "POST", VERIFY, r.json())
    assert r.json() == {**result, "digest_matches": True}


def test_verify_when_the_verifier_cannot_run_answers_what_the_control_plane_says(ev, monkeypatch):
    monkeypatch.setattr(core_client, "verify_bundle", lambda b, **kw: {"error": "core_unreachable", "detail": "refused"})
    with served_answers() as rec:
        r = ev.client.post(VERIFY, json={"bundle": {"manifest": {}}}, headers=ev.headers())
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(ev.app, "POST", VERIFY, r.json())
    body = r.json()
    assert body["ok"] is False and body["findings"][0]["check"] == "verifier"
    assert "digest_matches" not in body and "records_verified" not in body, "an unset member stays absent"


# --------------------------------------------------------------------------
# GET /v1/admin/compliance/reports and /{report_id}/bundle
# --------------------------------------------------------------------------


def _report(report_id, *, tenant=TENANT, framework="eu-ai-act", system="sys-a", period=None, **over):
    start = period or datetime(2026, 8, 1).date()
    row = dict(
        id=report_id, tenant_id=tenant, framework_id=framework, ai_system_id=system, cadence="monthly",
        period_start=start, period_end=start + timedelta(days=30), catalog_version="2026-08", status="ready",
        summary=dict(REPORT_SUMMARY), rows=[REPORT_ROW, REPORT_ROW_NOT_COVERED], record_id="11" * 32,
        bundle_id="bdl-1", countersignatures=[{"by": "auditor", "sig": "c2ln"}], generated_by="admin_t1",
    )
    row.update(over)
    return ComplianceReport(**row)


def test_reports_list_keeps_and_declares_every_member(ev):
    def seed(s):
        s.add(_report("rpt-1"))
        s.add(
            EvidenceBundle(
                id="bdl-1", tenant_id=TENANT, log_id=LOG_ID, selector={"root_task_id": "r"}, payloads_mode="none",
                selection="contiguous", record_count=1, bundle_digest=DIGEST, bundle=rich_bundle(), size_bytes=10,
            )
        )

    ev.seed(seed)
    headers = ev.headers()
    with served_answers() as rec:
        r = ev.client.get(REPORTS, headers=headers)
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(ev.app, "GET", REPORTS, r.json())
    item = r.json()["items"][0]
    assert item["summary"]["witness"]["latest_head"]["grade"] == "witnessed"
    assert item["summary"]["bundle_error"] == "bundle_too_large"
    assert item["countersignatures"] == [{"by": "auditor", "sig": "c2ln"}]

    with served_answers() as rec:
        one = ev.client.get(f"{REPORTS}/rpt-1", headers=headers)
    assert one.status_code == 200, one.text
    assert_every_answer_kept(rec)
    assert one.json()["rows"][0]["human_agreement"]["chk-1"]["kappa"] == 0.8


def test_reports_pages_with_ties_in_the_sort_key_cover_the_set_once(ev):
    # One period start and one created_at for all: the id breaks every tie.
    ev.seed(
        lambda s: [
            s.add(_report(f"rpt-{i:02d}", framework=f"fw-{i}", bundle_id=None, countersignatures=[]))
            for i in range(11)
        ]
    )
    ev.seed(lambda s: s.add(_report("rpt-other", tenant=OTHER, bundle_id=None)))
    seen, total = _walk(ev, REPORTS, "items", 4)
    ids = [i["id"] for i in seen]
    assert total == 11 and len(ids) == 11 and len(set(ids)) == 11 and "rpt-other" not in ids


def test_reports_total_counts_the_filtered_set_not_the_page(ev):
    ev.seed(lambda s: [s.add(_report(f"a{i}", framework=f"fw-{i}", bundle_id=None, countersignatures=[])) for i in range(3)])
    ev.seed(lambda s: [s.add(_report(f"b{i}", framework="soc2", system=f"sys-{i}", bundle_id=None, countersignatures=[])) for i in range(2)])
    body = ev.client.get(REPORTS, params={"limit": 1, "framework": "soc2"}, headers=ev.headers()).json()
    assert (body["total"], body["limit"], body["offset"], len(body["items"])) == (2, 1, 0, 1)


def test_reports_declare_their_pagination_and_refuse_bad_paging(ev):
    assert _declared(ev, REPORTS) == {"style": "offset", "limit_max": 500, "items": "items"}
    _refuses_bad_paging(ev, REPORTS, 500)


def test_report_bundle_is_json_served_unaltered_and_declared(ev):
    bundle = rich_bundle()

    def seed(s):
        s.add(_report("rpt-1"))
        s.add(
            EvidenceBundle(
                id="bdl-1", tenant_id=TENANT, log_id=LOG_ID, selector={"root_task_id": "r"}, payloads_mode="none",
                selection="contiguous", record_count=1, bundle_digest=DIGEST, bundle=bundle, size_bytes=10,
            )
        )

    ev.seed(seed)
    r = ev.client.get(f"{REPORTS}/rpt-1/bundle", headers=ev.headers())
    assert r.status_code == 200, r.text
    assert r.headers["content-type"].startswith("application/json")
    assert r.headers["x-brutor-bundle-digest"] == DIGEST
    assert r.json() == bundle, "the stored document reaches the client unaltered"
    assert_answer_declared(ev.app, "GET", f"{REPORTS}/{{report_id}}/bundle", r.json())
    assert _json_response_schema(ev, f"{REPORTS}/{{report_id}}/bundle", "get") == {
        "$ref": "#/components/schemas/EvidenceBundleDocument"
    }
    assert ev.client.get(f"{REPORTS}/rpt-1/bundle", headers=ev.headers(OTHER)).status_code == 404


# --------------------------------------------------------------------------
# The Assurance Report: the published standard, and reports the real code built
# --------------------------------------------------------------------------

REPORT = "/v1/admin/ai-systems/{ai_system_id}/assurance"
HISTORY = "/v1/admin/ai-systems/{ai_system_id}/assurance/history"
EXPORT = "/v1/admin/ai-systems/{ai_system_id}/assurance/history/{report_id}/export"
CORPUS = Path(__file__).parent / "fixtures" / "assurance_report_corpus.json"


def _members(document, schema):
    """`{member: schema}` of an object schema, over every branch of a nullable or union."""
    schema = _resolve(document, schema)
    found = {}
    if not isinstance(schema, dict):
        return found
    for branch in [*schema.get("anyOf", []), *schema.get("oneOf", []), *schema.get("allOf", [])]:
        for name, member in _members(document, branch).items():
            found.setdefault(name, member)
    for name, member in (schema.get("properties") or {}).items():
        found[name] = member
    return found


def _branches(document, schema):
    schema = _resolve(document, schema)
    if not isinstance(schema, dict):
        return []
    out = [schema]
    for branch in [*schema.get("anyOf", []), *schema.get("oneOf", []), *schema.get("allOf", [])]:
        out.extend(_branches(document, branch))
    return out


def standard_properties_missing(document, standard, model, path="$"):
    """Every property the standard declares (at any depth) that the model schema lacks."""
    missing = []
    for name, declared in (standard.get("properties") or {}).items():
        members = _members(document, model)
        if name not in members:
            # A map the model declares by value type covers the standard's named
            # entries of it (`signal_levels.delegate_basis`, `by_conformance.ok`).
            maps = [
                b["additionalProperties"]
                for b in _branches(document, model)
                if isinstance(b.get("additionalProperties"), dict)
            ]
            if not maps:
                missing.append(f"{path}.{name}")
                continue
            members = {name: maps[0]}
        missing.extend(standard_properties_missing(document, declared, members[name], f"{path}.{name}"))
    if isinstance(standard.get("items"), dict):
        items = [b.get("items") for b in _branches(document, model) if b.get("items") is not None]
        if items:
            missing.extend(standard_properties_missing(document, standard["items"], items[0], path + "[]"))
        elif standard["items"].get("properties"):
            missing.append(path + "[]")
    extra = standard.get("additionalProperties")
    if isinstance(extra, dict):
        maps = [b.get("additionalProperties") for b in _branches(document, model) if isinstance(b.get("additionalProperties"), dict)]
        if maps:
            missing.extend(standard_properties_missing(document, extra, maps[0], path + ".{*}"))
        elif extra.get("properties"):
            missing.append(path + ".{*}")
    return missing


@pytest.fixture(scope="module")
def app_document():
    from tests.app_factory import create_community_app

    app = create_community_app()
    return app, app.openapi()


def test_the_model_declares_every_property_the_standard_declares(app_document):
    app, document = app_document
    standard = standards.load_schema(standards.REPORT_SPEC)
    for ref in ("AssuranceReportDocument",):
        model = {"$ref": f"#/components/schemas/{ref}"}
        assert standard_properties_missing(document, standard, model) == []
    certificate = {"$ref": "#/components/schemas/AssuranceCertificate"}
    report = _members(document, certificate)["report"]
    assert standard_properties_missing(document, standard, report) == []


def test_the_model_requires_what_the_standard_requires(app_document):
    _, document = app_document
    standard = standards.load_schema(standards.REPORT_SPEC)
    model = document["components"]["schemas"]["AssuranceReportDocument"]
    assert set(standard["required"]) <= set(model["required"])


def test_the_standard_check_finds_a_property_the_model_lacks(app_document):
    """The plant: a model without `coverage.collectors_active` fails the check."""
    _, document = app_document
    standard = {"properties": {"coverage": {"properties": {"collectors_active": {"type": "integer"}}}}}
    assert standard_properties_missing(document, standard, {"$ref": "#/components/schemas/AssuranceReportDocument"}) == []
    broken = copy.deepcopy(document)
    del broken["components"]["schemas"]["ReportCoverage"]["properties"]["collectors_active"]
    assert standard_properties_missing(broken, standard, {"$ref": "#/components/schemas/AssuranceReportDocument"}) == [
        "$.coverage.collectors_active"
    ]


def _corpus():
    return json.loads(CORPUS.read_text())


def test_every_member_of_the_reports_the_real_code_built_is_declared(app_document):
    """The corpus is reports `build_report` produced in the test suite (a signed
    system, a shared service, drift, identity networks, run policies, extension
    sections, incident windows, composition, ...), chosen to carry every member
    the code can emit that a test reaches."""
    app, document = app_document
    reports = _corpus()
    assert len(reports) >= 5
    schema = {"$ref": "#/components/schemas/AssuranceReportDocument"}
    for report in reports:
        assert undeclared_members(document, schema, report) == []
        jsonschema.validate(report, standards.load_schema(standards.REPORT_SPEC))


def test_a_member_the_model_lacks_is_found_in_a_real_report(app_document):
    app, document = app_document
    schema = {"$ref": "#/components/schemas/AssuranceReportDocument"}
    report = max(_corpus(), key=lambda r: len(json.dumps(r)))
    broken = copy.deepcopy(document)
    del broken["components"]["schemas"]["ReportHealth"]["properties"]["oversight"]
    del broken["components"]["schemas"]["ReportCoverage"]["properties"]["collectors_active"]
    found = undeclared_members(broken, schema, report)
    assert "$.health.oversight" in found and "$.coverage.collectors_active" in found


def test_the_report_and_certificate_are_declared_as_the_only_json_answer(app_document):
    app, document = app_document
    for path, ref in ((REPORT, "AssuranceReportDocument"), (EXPORT, "AssuranceCertificate")):
        content = document["paths"][path]["get"]["responses"]["200"]["content"]
        assert content == {"application/json": {"schema": {"$ref": f"#/components/schemas/{ref}"}}}


@pytest.fixture()
def rp():
    h = build_admin_harness(
        [create_ai_system_response_router(BrutorLogger("typed-answers-c-assurance"))], logger_name="typed-answers-c-assurance"
    )
    yield h
    h.close()


def _largest_report():
    return max(_corpus(), key=lambda r: len(json.dumps(r)))


def test_the_live_report_of_a_real_system_is_declared_at_every_depth(rp):
    caller = system(rp, "dob-caller", kind="agent")
    delegate = system(rp, "dob-delegate", basis_health=True)
    contract(rp, delegate)
    served(rp, caller, delegate, conformance="ok", n=3)
    served(rp, caller, delegate, conformance="missing", n=1)
    for sid in (caller, delegate):
        r = rp.client.get(REPORT.format(ai_system_id=sid), headers=rp.headers(T1))
        assert r.status_code == 200, r.text
        assert_answer_declared(rp.app, "GET", REPORT, r.json())
    assert r.json()["delegate_outcome_basis"]["deviations"] == 1


def test_the_live_report_of_a_system_with_replay_evidence_drift_and_liveness_is_declared(rp):
    from app.database.models.ai_system_drift import AISystemDriftEvent
    from app.database.models.ai_system_evidence import AISystemEvidence
    from app.database.models.ai_system_liveness import AISystemLivenessExpectation
    from app.database.models.ai_system_replay import AISystemReplayRun, AISystemReplaySuite

    caller = system(rp, "rich-caller", kind="agent")
    delegate = system(rp, "rich-delegate")
    contract(rp, delegate)
    served(rp, caller, delegate, conformance="ok", n=2)
    when = datetime.now(timezone.utc) - timedelta(hours=2)

    def fn(s):
        from app.database.models.resource_group import ResourceGroup

        s.query(ResourceGroup).filter_by(id=caller).one().replay_suite_id = "suite-1"
        s.add(AISystemReplaySuite(id="suite-1", tenant_id=T1, ai_system_id=caller, name="prod", pass_threshold=0.9))
        s.flush()
        s.add(
            AISystemReplayRun(
                id="rr-1", tenant_id=T1, suite_id="suite-1", ai_system_id=caller, contract_id=f"ctr-{delegate}-v1",
                status="completed", pass_rate=0.95, critical_outcome_changed=0, finished_at=when,
            )
        )
        s.add(
            AISystemEvidence(
                id="ev-1", tenant_id=T1, ai_system_id=caller, kind="impact_assessment", title="FRIA 2026",
                assessor="Auditor Ltd", independent=True, produced_at=when, valid_until=when + timedelta(days=90),
                uri="https://evidence.example/fria", sha256="ab" * 32,
            )
        )
        s.add(AISystemLivenessExpectation(id="lv-1", tenant_id=T1, ai_system_id=caller, mode="continuous", enabled=True))
        s.add(
            AISystemDriftEvent(
                id="drift-1", tenant_id=T1, ai_system_id=caller, drift_class="cost", metric_key="cost_per_run",
                basis="runs", caller_system_id="all", severity="high", attributed_cause="model_change",
                detected_at=when, change_point_at=when, status="active", baseline_value=1.5, observed_value=4.0,
                effect_size=2.0, direction="up",
            )
        )

    rp.seed(fn)
    r = rp.client.get(REPORT.format(ai_system_id=caller), headers=rp.headers(T1))
    assert r.status_code == 200, r.text
    body = r.json()
    assert_answer_declared(rp.app, "GET", REPORT, body)
    assert body["doing_its_job"]["replay"]["last_run"]["pass_rate"] == 0.95
    assert body["evidence"][0]["independent"] is True and body["non_drifting"]["events"][0]["direction"] == "up"
    assert body["alive"]["expectation"]["mode"] == "continuous"


def test_the_live_report_reaches_the_client_unaltered(rp, monkeypatch):
    from app.services import ai_system_assurance

    report = _largest_report()
    system(rp, "sys-a", kind="agent")
    monkeypatch.setattr(ai_system_assurance, "build_report", lambda *a, **k: report)
    r = rp.client.get(REPORT.format(ai_system_id="sys-a"), headers=rp.headers(T1))
    assert r.status_code == 200, r.text
    assert r.json() == report, "no response model filters the document"
    assert_answer_declared(rp.app, "GET", REPORT, r.json())
    assert rp.client.get(REPORT.format(ai_system_id="sys-a"), headers=rp.headers(OTHER)).status_code == 404


def test_the_certificate_carries_the_frozen_report_unaltered(rp, monkeypatch):
    from app.database.models.ai_system_health import AISystemAssuranceReport
    from app.services import ai_system_assurance

    report = _largest_report()
    system(rp, "sys-a", kind="agent")
    monkeypatch.setattr(ai_system_assurance, "build_report", lambda *a, **k: report)
    captured = rp.client.post(REPORT.format(ai_system_id="sys-a"), json={}, headers=rp.headers(T1))
    assert captured.status_code == 200, captured.text
    snapshot_id = captured.json()["id"]
    url = EXPORT.format(ai_system_id="sys-a", report_id=snapshot_id)
    r = rp.client.get(url, headers=rp.headers(T1))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["report"] == report
    assert body["certificate"]["snapshot_id"] == snapshot_id and body["certificate"]["captured_by"] == "admin_t1"
    assert body["attestation"]["signed"] is False and body["attestation"]["report_sha256"]
    assert_answer_declared(rp.app, "GET", EXPORT, body)

    # A snapshot captured before reports were signed, and one with a signature.
    def unsign(session):
        session.query(AISystemAssuranceReport).filter_by(id=snapshot_id).one().signature_json = None

    rp.seed(unsign)
    legacy = rp.client.get(url, headers=rp.headers(T1)).json()
    assert legacy["attestation"] == {"signed": False, "unsigned_reason": "captured before reports were signed"}
    assert_answer_declared(rp.app, "GET", EXPORT, legacy)

    def sign(session):
        row = session.query(AISystemAssuranceReport).filter_by(id=snapshot_id).one()
        row.signature_json = {
            "kind": "ai.brutor/ai-system-assurance-report", "spec_version": "1.17", "report_sha256": "ab" * 32,
            "tenant_id": T1, "ai_system_id": "sys-a", "period_hours": 720, "generated_at": report["generated_at"],
            "contract_version": 3, "contract_hash": "cd" * 32, "signed": True, "signature": "c2ln",
            "public_key": "a2V5", "canonical_version": "1",
        }

    rp.seed(sign)
    signed = rp.client.get(url, headers=rp.headers(T1)).json()
    assert signed["attestation"]["signature"] == "c2ln" and signed["attestation"]["signed"] is True
    assert_answer_declared(rp.app, "GET", EXPORT, signed)
    assert rp.client.get(url, headers=rp.headers(OTHER)).status_code == 404


def _snapshots(rp, n, *, tie):
    from app.database.models.ai_system_health import AISystemAssuranceReport

    def fn(session):
        for i in range(n):
            session.add(
                AISystemAssuranceReport(
                    id=f"asr-{i:02d}", tenant_id=T1, ai_system_id="sys-a", period_hours=720, report_json={},
                    health_state="healthy", contract_version=2, contract_hash="ab" * 32, trigger="scheduled",
                    captured_by="scheduler", signature_json={"signed": True}, created_at=tie,
                )
            )
        session.add(
            AISystemAssuranceReport(
                id="asr-other", tenant_id=OTHER, ai_system_id="sys-a", period_hours=720, report_json={},
                trigger="manual", created_at=tie,
            )
        )

    rp.seed(fn)


def test_history_answer_keeps_and_declares_every_member(rp):
    system(rp, "sys-a", kind="agent")
    _snapshots(rp, 3, tie=T0)
    headers = rp.headers(T1)
    with served_answers() as rec:
        r = rp.client.get(HISTORY.format(ai_system_id="sys-a"), headers=headers)
    assert r.status_code == 200, r.text
    assert_every_answer_kept(rec)
    assert_answer_declared(rp.app, "GET", HISTORY, r.json())
    first = r.json()["reports"][0]
    assert first["signed"] is True and first["captured_by"] == "scheduler" and first["contract_version"] == 2


def test_history_pages_with_ties_in_the_sort_key_cover_the_set_once(rp):
    system(rp, "sys-a", kind="agent")
    _snapshots(rp, 11, tie=T0)
    seen, total = _walk(rp, HISTORY.format(ai_system_id="sys-a"), "reports", 4, headers=rp.headers(T1))
    ids = [i["id"] for i in seen]
    assert total == 11 and len(ids) == 11 and len(set(ids)) == 11 and "asr-other" not in ids


def test_history_declares_its_pagination_and_refuses_bad_paging(rp):
    system(rp, "sys-a", kind="agent")
    assert _declared(rp, HISTORY) == {"style": "offset", "limit_max": 200, "items": "reports"}
    url = HISTORY.format(ai_system_id="sys-a")
    assert rp.client.get(url, params={"limit": 201}, headers=rp.headers(T1)).status_code == 422
    assert rp.client.get(url, params={"limit": 0}, headers=rp.headers(T1)).status_code == 422
    assert rp.client.get(url, params={"offset": -1}, headers=rp.headers(T1)).status_code == 422
    assert rp.client.get(url, params={"limit": 200}, headers=rp.headers(T1)).status_code == 200
    assert rp.client.get(HISTORY.format(ai_system_id="sys-b"), headers=rp.headers(T1)).status_code == 404


# --------------------------------------------------------------------------
# The plant: the checks fail on an incomplete model
# --------------------------------------------------------------------------


def test_the_fidelity_check_fails_on_a_model_that_drops_a_member():
    class Incomplete(BaseModel):
        kept: str

    app = FastAPI()

    @app.get("/plant", response_model=Incomplete)
    def plant():
        return {"kept": "a", "dropped": "b"}

    with served_answers() as rec:
        assert TestClient(app).get("/plant").json() == {"kept": "a"}
    with pytest.raises(AssertionError, match="dropped"):
        assert_every_answer_kept(rec)
    with pytest.raises(AssertionError, match="dropped"):
        assert_no_member_lost({"kept": "a", "dropped": "b"}, {"kept": "a"})
    with pytest.raises(AssertionError, match="dropped"):
        assert_answer_declared(app, "GET", "/plant", {"kept": "a", "dropped": "b"})


def test_a_document_the_handler_serves_unfiltered_still_has_to_be_described():
    """An unfiltered answer cannot lose a member, so the declared schema is the
    only thing that can fall behind: the check finds the member it lacks."""

    class Described(BaseModel):
        kept: str

    app = FastAPI()

    @app.get("/doc", response_model=None, responses={200: {"model": Described}})
    def doc():
        return {"kept": "a", "undescribed": "b"}

    r = TestClient(app).get("/doc")
    assert r.json() == {"kept": "a", "undescribed": "b"}, "nothing was filtered"
    with pytest.raises(AssertionError, match="undescribed"):
        assert_answer_declared(app, "GET", "/doc", r.json())
