# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""No token, signed request or AWS credential ever reaches a log line, a repr or an error.

Each secret carries a marker; the test drives success and failure paths with
logging at DEBUG and searches everything the SDK wrote for the markers.
"""

from __future__ import annotations

import datetime
import logging
from pathlib import Path
from unittest import mock

import pytest

from brutor.auth import WorkloadAuth, WorkloadTokenError

from conftest import Clock, FakeServer, exchange_reply, make_jwt

EXCHANGE_PATH = "/v1/auth/token"
SUBJECT_MARKER = "MARKERSUBJECTq7Zx"
ISSUED_MARKER = "MARKERISSUEDk3Vw"
AWS_SECRET_MARKER = "marker-aws-signing-value"
AWS_SESSION_MARKER = "marker-aws-session-value"


def _subject(clock: Clock) -> str:
    return make_jwt({"sub": "w", "exp": int(clock.now) + 600, "m": SUBJECT_MARKER})


def _issued(clock: Clock) -> str:
    return make_jwt({"sub": "agent-1", "exp": int(clock.now) + 900, "m": ISSUED_MARKER})


def _payload_of(token: str) -> str:
    return token.split(".")[1]


def _texts(caplog: pytest.LogCaptureFixture, *more: str) -> str:
    lines = [r.getMessage() for r in caplog.records] + [repr(r.args) for r in caplog.records]
    return "\n".join(lines + list(more))


def _assert_clean(text: str, *tokens: str) -> None:
    for marker in (SUBJECT_MARKER, ISSUED_MARKER, AWS_SECRET_MARKER, AWS_SESSION_MARKER):
        assert marker not in text
    for token in tokens:
        assert token not in text
        assert _payload_of(token) not in text


def test_success_and_refresh_log_no_token(
    caplog: pytest.LogCaptureFixture, tmp_path: Path, server: FakeServer, clock: Clock
) -> None:
    caplog.set_level(logging.DEBUG)
    f = tmp_path / "token"
    subject, issued = _subject(clock), _issued(clock)
    f.write_text(subject)
    server.route("POST", EXCHANGE_PATH, exchange_reply(issued))
    auth = WorkloadAuth(source="file", token_file=str(f), exchange=True, gateway_url=server.url, tenant_id="default")
    assert auth.token() == issued
    clock.advance(450)
    auth.token()
    assert any(r.name.startswith("brutor.auth") for r in caplog.records)
    _assert_clean(_texts(caplog, repr(auth), str(auth)), subject, issued)
    assert "source='file'" in repr(auth)
    assert "subject='agent-1'" in repr(auth)


def test_failures_log_and_raise_no_token(
    caplog: pytest.LogCaptureFixture, tmp_path: Path, server: FakeServer, clock: Clock
) -> None:
    caplog.set_level(logging.DEBUG)
    f = tmp_path / "token"
    subject = _subject(clock)
    f.write_text(subject)
    server.json(
        "POST",
        EXCHANGE_PATH,
        400,
        {
            "error": "invalid_request",
            "error_description": "subject_token_invalid: no.",
            "brutor_code": "subject_token_invalid",
        },
    )
    auth = WorkloadAuth(source="file", token_file=str(f), exchange=True, gateway_url=server.url)
    with pytest.raises(WorkloadTokenError) as err:
        auth.token()
    _assert_clean(_texts(caplog, str(err.value), repr(err.value), repr(auth)), subject)


def test_aws_logs_no_signed_request_or_credential(
    caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch, server: FakeServer, clock: Clock
) -> None:
    caplog.set_level(logging.DEBUG)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDFAKEFORTESTS")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", AWS_SECRET_MARKER)
    monkeypatch.setenv("AWS_SESSION_TOKEN", AWS_SESSION_MARKER)
    issued = _issued(clock)
    server.route("POST", EXCHANGE_PATH, exchange_reply(issued))
    auth = WorkloadAuth(source="aws", gateway_url=server.url, aws_server_id="brutor:default:3fa9c2d1")
    with mock.patch("botocore.auth.get_current_datetime", return_value=datetime.datetime(2026, 11, 18, 12)):
        auth.token()
    sent = dict(server.to(EXCHANGE_PATH)[0].form())["subject_token"]
    # botocore's own loggers are not the SDK's; the SDK's records must be clean.
    sdk_records = [r for r in caplog.records if r.name.startswith("brutor.auth")]
    assert sdk_records
    text = "\n".join([r.getMessage() for r in sdk_records] + [repr(auth), str(auth)])
    _assert_clean(text, issued)
    assert sent not in text


def test_an_error_never_carries_the_subject(tmp_path: Path, server: FakeServer, clock: Clock) -> None:
    f = tmp_path / "token"
    subject = _subject(clock)
    f.write_text(subject)
    # A gateway that echoes the request body back in its error must not leak it either.
    server.route("POST", EXCHANGE_PATH, lambda r: (500, {"Content-Type": "text/plain"}, r.body))
    auth = WorkloadAuth(source="file", token_file=str(f), exchange=True, gateway_url=server.url)
    with pytest.raises(WorkloadTokenError) as err:
        auth.token()
    _assert_clean(str(err.value) + repr(err.value), subject)


def test_dpop_logs_and_reprs_no_key_token_or_proof(
    caplog: pytest.LogCaptureFixture, tmp_path: Path, server: FakeServer, clock: Clock
) -> None:
    import httpx
    from cryptography.hazmat.primitives import serialization

    from fake_gateway import Gateway, token_file

    caplog.set_level(logging.DEBUG)
    gateway = Gateway(server, clock)
    auth = WorkloadAuth(
        source="file",
        token_file=token_file(tmp_path, clock),
        dpop=True,
        gateway_url=server.url,
        public_url=gateway.public_url,
    )
    url = server.url + "/v1/chat/completions"
    proofs = [auth.dpop_proof("POST", url)]
    with httpx.Client(auth=auth.httpx_auth()) as client:
        client.post(url, json={})
    gateway.rotate_every_answer["resource"] = True
    with pytest.raises(WorkloadTokenError) as err, httpx.Client(auth=auth.httpx_auth()) as client:
        client.post(url, json={})
    proofs += [r.headers["DPoP"] for r in server.to("/v1/chat/completions")]
    assert auth._prover is not None
    assert auth._prover._key is not None
    private = auth._prover._key._private_key
    d = private.private_numbers().private_value.to_bytes(32, "big")
    from conftest import b64url

    secrets_ = [
        *gateway.issued,
        *proofs,
        b64url(d),
        d.hex(),
        private.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode(),
    ]
    text = _texts(
        caplog, repr(auth), str(auth), str(err.value), repr(err.value), repr(auth._prover), repr(auth._prover._key)
    )
    assert any(r.name.startswith("brutor.auth") for r in caplog.records)
    for secret in secrets_:
        assert secret not in text
    for proof in proofs:
        for part in proof.split("."):
            assert part not in text
