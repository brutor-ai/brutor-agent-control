# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The endpoint the Admin Console's Content-Security-Policy reports to.

`POST /v1/csp-reports` takes both report formats browsers send (the
`report-uri` one, `application/csp-report`, and the Reporting API's,
`application/reports+json`), answers 204, and writes one warning per
violation of a page of a listed origin. What it writes is the directive and
where the blocked resource and the page are, never a query string, a path
of the blocked resource or a script sample (any of them may carry a
secret). Reports of pages of other origins, malformed bodies and oversized
bodies write nothing. Requests are limited per address.
"""

import json
import logging

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

CONSOLE = "https://admin.suite.test"


@pytest.fixture
def client(monkeypatch):
    from app.api.v1.endpoints.csp_reports import create_csp_report_router
    from app.middleware.rate_limit import RateLimiter

    monkeypatch.setenv("BRUTOR_CORS_ORIGINS", CONSOLE)
    app = FastAPI()
    # A limiter of this application alone (no Redis), so no other test's
    # reports count against this one's address.
    app.state.rate_limiter = RateLimiter(None)
    app.include_router(create_csp_report_router(), prefix="/v1")
    return TestClient(app)


def legacy(document=f"{CONSOLE}/settings?tab=keys&token=secret-in-query", blocked="https://cdn.evil.test/x.js?k=v"):
    return {
        "csp-report": {
            "document-uri": document,
            "violated-directive": "script-src-elem",
            "effective-directive": "script-src-elem",
            "original-policy": "default-src 'self'",
            "disposition": "report",
            "blocked-uri": blocked,
            "source-file": f"{CONSOLE}/assets/index.js?v=1",
            "line-number": 10,
            "column-number": 4,
            "script-sample": "alert('secret-sample')",
            "status-code": 200,
        }
    }


def reporting_api(document=f"{CONSOLE}/", blocked="inline"):
    return [
        {
            "type": "csp-violation",
            "age": 1,
            "url": document,
            "user_agent": "test",
            "body": {
                "documentURL": document,
                "effectiveDirective": "style-src-attr",
                "blockedURL": blocked,
                "disposition": "enforce",
                "sample": "color:red secret-sample",
                "lineNumber": 3,
            },
        },
        {"type": "deprecation", "body": {"id": "x"}},
    ]


def violations(caplog):
    return [r for r in caplog.records if r.getMessage() == "Content-Security-Policy violation"]


def test_a_legacy_report_is_taken_and_written_without_secrets(client, caplog):
    caplog.set_level(logging.WARNING)
    r = client.post("/v1/csp-reports", content=json.dumps(legacy()), headers={"Content-Type": "application/csp-report"})
    assert r.status_code == 204
    [record] = violations(caplog)
    context = getattr(record, "_log_context", None) or {}
    assert context["directive"] == "script-src-elem"
    assert context["disposition"] == "report"
    assert context["document"] == f"{CONSOLE}/settings"
    assert context["blocked"] == "https://cdn.evil.test"
    assert context["source"] == f"{CONSOLE}/assets/index.js"
    text = json.dumps(context)
    assert "secret" not in text and "k=v" not in text and "/x.js" not in text and "v=1" not in text


def test_a_reporting_api_batch_is_taken_one_violation_at_a_time(client, caplog):
    caplog.set_level(logging.WARNING)
    r = client.post("/v1/csp-reports", content=json.dumps(reporting_api()), headers={"Content-Type": "application/reports+json"})
    assert r.status_code == 204
    [record] = violations(caplog)
    context = getattr(record, "_log_context", None) or {}
    assert context["directive"] == "style-src-attr" and context["blocked"] == "inline"
    assert context["disposition"] == "enforce"
    assert "secret" not in json.dumps(context)


def test_a_report_of_another_origins_page_writes_nothing(client, caplog):
    caplog.set_level(logging.WARNING)
    r = client.post(
        "/v1/csp-reports",
        content=json.dumps(legacy(document="https://elsewhere.test/")),
        headers={"Content-Type": "application/csp-report"},
    )
    assert r.status_code == 204
    assert violations(caplog) == []


@pytest.mark.parametrize("body", [b"not json", b"[]", b"{}", b'{"csp-report": "x"}', b"[1, 2]"])
def test_a_malformed_report_is_answered_204_and_writes_nothing(client, caplog, body):
    caplog.set_level(logging.WARNING)
    r = client.post("/v1/csp-reports", content=body, headers={"Content-Type": "application/csp-report"})
    assert r.status_code == 204
    assert violations(caplog) == []


@pytest.mark.parametrize("number", ["NaN", "Infinity", "-Infinity", "1e999"])
def test_a_report_with_a_number_json_has_not_is_not_json_and_writes_nothing(client, caplog, number):
    """Python's parser reads NaN and the infinities (and 1e999 as one); JSON
    has none: such a report is refused as any body that is not JSON."""
    caplog.set_level(logging.WARNING)
    body = json.dumps(legacy()).replace('"line-number": 10', f'"line-number": {number}')
    assert number in body
    r = client.post("/v1/csp-reports", content=body, headers={"Content-Type": "application/csp-report"})
    assert r.status_code == 204
    assert violations(caplog) == []


def test_another_content_type_is_refused(client):
    r = client.post("/v1/csp-reports", content=json.dumps(legacy()), headers={"Content-Type": "text/plain"})
    assert r.status_code == 415


def test_an_oversized_body_is_refused(client, caplog):
    caplog.set_level(logging.WARNING)
    big = json.dumps(legacy(document=f"{CONSOLE}/" + "a" * 70_000))
    r = client.post("/v1/csp-reports", content=big, headers={"Content-Type": "application/csp-report"})
    assert r.status_code == 413
    assert violations(caplog) == []


def test_reports_are_limited_per_address(client):
    from app.middleware.rate_limit import POLICIES

    allowed = POLICIES["csp_report"].limits[0].count
    taken = 0
    # The allowance fills up again while the reports are sent, by what the time
    # they take is worth: the refusal comes after the allowance, not at it.
    while taken < 2 * allowed:
        answer = client.post("/v1/csp-reports", content=b"{}", headers={"Content-Type": "application/csp-report"})
        if answer.status_code == 429:
            break
        assert answer.status_code == 204
        taken += 1
    assert allowed <= taken < 2 * allowed
