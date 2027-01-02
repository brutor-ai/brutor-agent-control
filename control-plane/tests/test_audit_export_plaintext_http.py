# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Audit export never sends audit data in clear unless a non-production switch
says it may, and never writes a destination's URL into a log.

* An `http://` webhook, Splunk HEC or S3-compatible endpoint is refused when
  saved (`422`) and when sent (a stored one, the switch turned off later),
  unless `BRUTOR_AUDIT_EXPORT_PLAINTEXT_HTTP_ENABLED` is on.
* A URL in a log line or a stored error is cut to its scheme, host and
  port: a path or query can carry a token (Datadog's `dd-api-key`, a
  webhook's secret path segment), user info a password.
"""

from __future__ import annotations

import gzip
import json
import logging

import httpx
import pytest

from app import env_vars
from app.api.v1.models.admin.audit_export_destination import validate_destination_config
from app.services.audit_export import backends
from app.services.audit_export.backends import redact_url

FLAG = env_vars.BRUTOR_AUDIT_EXPORT_PLAINTEXT_HTTP_ENABLED
SECRET_URL = "http://alice:hunter2@siem.example:8088/services/collector/s3cr3t-path?dd-api-key=K3Y"
PAYLOAD = gzip.compress(b'{"_meta": {}}\n{"id": 1, "timestamp": "2026-11-01T00:00:00Z"}\n')


@pytest.fixture
def plaintext(monkeypatch):
    def set_(on: bool):
        if on:
            monkeypatch.setenv(FLAG.name, "true")
        else:
            monkeypatch.delenv(FLAG.name, raising=False)
    set_(False)
    return set_


class _Recorder:
    def __init__(self, status=200):
        self.status = status
        self.calls = []

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.calls.append(request)
        return httpx.Response(self.status, text="ok")


@pytest.fixture
def transport(monkeypatch):
    rec = _Recorder()

    class _Client:
        def __init__(self, timeout=None, purpose=None):
            assert purpose == "exports"
            self._c = httpx.Client(transport=httpx.MockTransport(rec), timeout=timeout)

        def __enter__(self):
            return self._c

        def __exit__(self, *exc):
            self._c.close()

    monkeypatch.setattr(backends, "outbound_client", _Client)
    return rec


# --- the variable ------------------------------------------------------------------------


def test_the_switch_is_registered_off_by_default_and_says_non_production():
    assert FLAG.default == "false"
    assert "production" in FLAG.description.lower()
    assert FLAG in env_vars.VARIABLES


# --- saved ------------------------------------------------------------------------------


@pytest.mark.parametrize("dtype,config", [
    ("webhook", {"url": "http://siem.example/hook"}),
    ("splunk_hec", {"url": "http://splunk.example:8088/services/collector/event", "token": "t"}),
    ("s3", {"bucket": "b", "access_key_id": "a", "secret_access_key": "s", "endpoint_url": "http://minio:9000"}),
])
def test_plaintext_destination_refused_when_saved(plaintext, dtype, config):
    with pytest.raises(ValueError) as err:
        validate_destination_config(dtype, dict(config))
    assert FLAG.name in str(err.value)
    assert "https" in str(err.value)
    plaintext(True)
    assert validate_destination_config(dtype, dict(config))


@pytest.mark.parametrize("url", ["HTTP://siem.example/hook", " http://siem.example/hook"])
def test_scheme_spelling_does_not_slip_through(plaintext, url):
    with pytest.raises(ValueError):
        validate_destination_config("webhook", {"url": url})


def test_https_destination_saved_with_the_switch_off(plaintext):
    assert validate_destination_config("webhook", {"url": "https://siem.example/hook"})


def test_the_refusal_never_echoes_the_url(plaintext):
    with pytest.raises(ValueError) as err:
        validate_destination_config("webhook", {"url": SECRET_URL})
    for secret in ("hunter2", "s3cr3t-path", "K3Y"):
        assert secret not in str(err.value)


# --- sent -------------------------------------------------------------------------------


def test_stored_plaintext_webhook_is_not_sent_once_the_switch_is_off(plaintext, transport):
    ok, err = backends.send_webhook(PAYLOAD, url=SECRET_URL)
    assert not ok and FLAG.name in err
    assert transport.calls == []
    for secret in ("hunter2", "s3cr3t-path", "K3Y"):
        assert secret not in err


def test_stored_plaintext_splunk_is_not_sent_once_the_switch_is_off(plaintext, transport):
    ok, err = backends.send_splunk_hec(PAYLOAD, url=SECRET_URL, token="t")
    assert not ok and FLAG.name in err
    assert transport.calls == []


def test_plaintext_s3_endpoint_is_not_used_once_the_switch_is_off(plaintext):
    ok, err = backends.send_s3(
        PAYLOAD, "k", bucket="b", region=None, access_key_id="a",
        secret_access_key="s", endpoint_url="http://minio:9000",
    )
    assert not ok and FLAG.name in err


def test_plaintext_sent_with_the_switch_on_and_logged_redacted(plaintext, transport, caplog):
    plaintext(True)
    with caplog.at_level(logging.WARNING, logger="brutor-audit-export"):
        ok, err = backends.send_webhook(PAYLOAD, url=SECRET_URL)
        ok2, _ = backends.send_splunk_hec(PAYLOAD, url=SECRET_URL, token="t")
    assert ok and ok2 and err is None
    assert len(transport.calls) == 2
    text = caplog.text
    assert "http://siem.example:8088" in text
    for secret in ("hunter2", "alice", "s3cr3t-path", "K3Y", "collector"):
        assert secret not in text


def test_transport_errors_do_not_carry_the_url(plaintext, monkeypatch):
    plaintext(True)

    class _Client:
        def __init__(self, timeout=None, purpose=None):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def post(self, url, **_):
            raise httpx.ConnectError(f"cannot reach {url}")

    monkeypatch.setattr(backends, "outbound_client", _Client)
    ok, err = backends.send_webhook(PAYLOAD, url=SECRET_URL)
    assert not ok
    assert "siem.example" in err
    for secret in ("hunter2", "s3cr3t-path", "K3Y"):
        assert secret not in err


# --- redaction --------------------------------------------------------------------------


@pytest.mark.parametrize("url,shown", [
    (SECRET_URL, "http://siem.example:8088"),
    ("https://http-intake.logs.datadoghq.com/api/v2/logs?dd-api-key=abc", "https://http-intake.logs.datadoghq.com"),
    ("https://[2001:db8::1]:8443/x", "https://[2001:db8::1]:8443"),
    ("not a url", "<url>"),
    ("", "<url>"),
])
def test_redact_url(url, shown):
    assert redact_url(url) == shown


def test_no_backend_logs_a_raw_url():
    """Guard: every log call in the backends module that mentions a URL goes
    through `redact_url`."""
    import inspect
    import re

    source = inspect.getsource(backends)
    for call in re.findall(r"log\.\w+\((?:[^()]|\([^()]*\))*\)", source, flags=re.S):
        if re.search(r"\burl\b", call):
            assert "redact_url(" in call, call
