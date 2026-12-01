# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
When the Core Gateway cannot be reached, the evidence client's error names
the failure's class, never the transport exception's text: that text can
name the internal address, a proxy, a resolver's answer. Every evidence
answer (record verify, bundle build, bundle verify) relays this detail to
the client (CodeQL py/stack-trace-exposure, public alerts 18 to 21). The
text goes to the Control Plane's log.
"""

from __future__ import annotations

import httpx
import pytest

from app.services.evidence import core_client

SECRET = "connect to http://10.20.30.40:8100 via proxy user:hunter2@egress failed"


@pytest.fixture()
def unreachable(monkeypatch):
    def refuse(*_a, **_k):
        raise httpx.ConnectError(SECRET)

    monkeypatch.setattr(core_client, "first_party_request", refuse)


def _clean(text: str) -> None:
    assert "hunter2" not in text and "10.20.30.40" not in text


def test_a_transport_failure_names_its_class_only(unreachable):
    result = core_client.verify_bundle({"records": []})
    assert result["error"] == core_client.ERROR_CORE_UNREACHABLE
    _clean(result["detail"])
    assert "ConnectError" in result["detail"]


def test_record_verify_says_unreachable_without_the_text(unreachable):
    result = core_client.verify_record({"id": "r"}, None)
    assert result["ok"] is False
    (finding,) = result["findings"]
    assert finding["code"] == core_client.VERIFIER_UNAVAILABLE
    assert finding["detail"].startswith("verifier unreachable")
    _clean(finding["detail"])


def test_a_refused_certificate_is_named_by_its_tls_reason(monkeypatch):
    import ssl

    def untrusted(*_a, **_k):
        try:
            raise ssl.SSLCertVerificationError(1, f"certificate verify failed for {SECRET}")
        except ssl.SSLError as tls:
            tls.reason = "CERTIFICATE_VERIFY_FAILED"
            raise httpx.ConnectError(f"[SSL] {SECRET}") from tls

    monkeypatch.setattr(core_client, "first_party_request", untrusted)
    result = core_client.verify_bundle({"records": []})
    _clean(result["detail"])
    assert "ConnectError: TLS CERTIFICATE_VERIFY_FAILED" in result["detail"]
