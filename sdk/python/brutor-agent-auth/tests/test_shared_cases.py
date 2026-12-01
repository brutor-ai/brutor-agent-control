# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The gateway's token exchange cases, the parts a client can run.

The same file drives the gateway's own tests, so the requests this SDK builds
and the requests the gateway accepts are held together by one fixture:

- every AWS case marked ``sdk_produces`` is produced exactly by the SDK, with
  botocore, the case's static fake credentials and a fixed clock;
- every AWS case's ``subject_token`` is the SDK's encoding of its ``request``;
- the exchange form the SDK posts is an accepted form case, for each subject
  token type the SDK sends;
- every error code of the exchange reaches the caller as its ``brutor_code``;
- every Brutor token case's expiry is what the SDK reads from the issued token.
"""

from __future__ import annotations

import datetime
import json
from typing import Any
from unittest import mock

import pytest

from brutor.auth import WorkloadAuth, WorkloadTokenError, _aws

from conftest import Clock, FakeServer, b64url_decode, exchange_reply, load_cases, make_jwt

CASES = load_cases()
AWS_CASES = CASES["aws_request_cases"]
PRODUCED = [c for c in AWS_CASES if c["sdk_produces"]]
# Cases whose subject is a request (the others are malformed encodings).
REQUEST_CASES = [c for c in AWS_CASES if "request" in c]
EXCHANGE_PATH = "/v1/auth/token"


def test_the_fixture_is_the_schema_this_sdk_reads() -> None:
    assert CASES["schema"] == "brutor/token-exchange-cases/1"
    assert len(PRODUCED) == 3


def _clock_of(case: dict[str, Any]) -> datetime.datetime:
    parsed = datetime.datetime.fromisoformat(case["clock"].replace("Z", "+00:00"))
    return parsed.astimezone(datetime.UTC).replace(tzinfo=None)


def _aws_env(monkeypatch: pytest.MonkeyPatch, case: dict[str, Any]) -> None:
    creds = case["credentials"]
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", creds["access_key_id"])
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", creds["secret_access_key"])
    monkeypatch.setenv("AWS_SESSION_TOKEN", creds["session_token"])


@pytest.mark.parametrize("case", PRODUCED, ids=[c["name"] for c in PRODUCED])
def test_the_sdk_produces_the_signed_request_exactly(case: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    _aws_env(monkeypatch, case)
    # The server id the SDK is configured with is the one the request names
    # (`server_id` is the tenant's issuer, which a case may deliberately miss).
    server_id = case["request"]["headers"]["X-Brutor-Server-Id"]
    with mock.patch("botocore.auth.get_current_datetime", return_value=_clock_of(case)):
        request = _aws.signed_get_caller_identity(server_id=server_id, region=case["region"])
    assert request == case["request"]
    assert json.loads(b64url_decode(_aws.encode_subject_token(request))) == case["request"]


@pytest.mark.parametrize("case", REQUEST_CASES, ids=[c["name"] for c in REQUEST_CASES])
def test_the_subject_token_is_the_sdk_encoding_of_the_request(case: dict[str, Any]) -> None:
    encoded = _aws.encode_subject_token(case["request"])
    assert "=" not in encoded
    assert json.loads(b64url_decode(encoded)) == json.loads(b64url_decode(case["subject_token"]))


@pytest.mark.parametrize("case", PRODUCED, ids=[c["name"] for c in PRODUCED])
def test_the_aws_source_exchanges_the_produced_request(
    case: dict[str, Any], monkeypatch: pytest.MonkeyPatch, server: FakeServer, clock: Clock
) -> None:
    _aws_env(monkeypatch, case)
    issued = make_jwt({"sub": "agent-1", "exp": int(clock.now) + 900})
    server.route("POST", EXCHANGE_PATH, exchange_reply(issued))
    auth = WorkloadAuth(
        source="aws",
        gateway_url=server.url,
        tenant_id="default",
        aws_server_id=case["request"]["headers"]["X-Brutor-Server-Id"],
        aws_region=case["region"],
    )
    with mock.patch("botocore.auth.get_current_datetime", return_value=_clock_of(case)):
        assert auth.token() == issued
    form = dict(server.to(EXCHANGE_PATH)[0].form())
    assert form["subject_token_type"] == "urn:brutor:aws-sts-signed-request"
    assert json.loads(b64url_decode(form["subject_token"])) == case["request"]


def _ok_form(name: str) -> dict[str, Any]:
    case = next(c for c in CASES["form_cases"] if c["name"] == name)
    assert case["expect"] == "ok"
    request: dict[str, Any] = case["request"]
    return request


FORM_BY_SOURCE = [
    ("file", "a_jwt_subject"),
    ("github_actions", "a_jwt_subject"),
    ("spiffe", "a_jwt_subject"),
    ("gcp", "an_id_token_subject"),
    ("entra", "an_access_token_subject"),
]


@pytest.mark.parametrize(("source", "case_name"), FORM_BY_SOURCE)
def test_the_exchange_form_is_an_accepted_form_case(source: str, case_name: str) -> None:
    from brutor.auth import _exchange

    accepted = _ok_form(case_name)
    subject = "eyJhbGciOiJFUzI1NiIsImtpZCI6ImsxIn0.eyJzdWIiOiJ4In0.c2ln"
    content_type, params = _exchange.form(subject, _exchange.SUBJECT_TOKEN_TYPES[source])
    assert content_type == accepted["content_type"]
    assert params == [tuple(p) for p in accepted["params"]]


def test_the_aws_exchange_form_is_an_accepted_form_case() -> None:
    from brutor.auth import _exchange

    accepted = _ok_form("an_aws_signed_request_subject")
    content_type, params = _exchange.form("e30", _exchange.SUBJECT_TOKEN_TYPES["aws"])
    assert content_type == accepted["content_type"]
    assert params == [tuple(p) for p in accepted["params"]]


def test_the_exchange_sends_no_authorization_and_names_the_group(
    server: FakeServer, clock: Clock, tmp_path: Any
) -> None:
    refused = next(c for c in CASES["form_cases"] if c["name"] == "an_authorization_header")
    assert refused["expect"]["brutor_code"] == "request_invalid"
    group = _ok_form("an_x_resource_group_header")["headers"]["X-Resource-Group"]

    token_file = tmp_path / "token"
    token_file.write_text(make_jwt({"sub": "w", "exp": int(clock.now) + 600}))
    server.route("POST", EXCHANGE_PATH, exchange_reply(make_jwt({"exp": int(clock.now) + 900})))
    auth = WorkloadAuth(
        source="file", token_file=str(token_file), exchange=True, gateway_url=server.url, resource_group=group
    )
    auth.token()
    sent = server.to(EXCHANGE_PATH)[0]
    assert "Authorization" not in sent.headers
    assert sent.headers["X-Resource-Group"] == group
    assert sent.headers["Content-Type"] == "application/x-www-form-urlencoded"


@pytest.mark.parametrize("row", CASES["error_codes"], ids=[r["brutor_code"] for r in CASES["error_codes"]])
def test_every_exchange_error_reaches_the_caller(
    row: dict[str, Any], server: FakeServer, clock: Clock, tmp_path: Any
) -> None:
    members = CASES["error_envelope"]["members"]
    envelope = dict(
        zip(members, (row["error"], f"{row['brutor_code']}: the gateway's sentence.", row["brutor_code"]), strict=True)
    )
    server.json("POST", EXCHANGE_PATH, row["status"], envelope)
    token_file = tmp_path / "token"
    subject = make_jwt({"sub": "w", "exp": int(clock.now) + 600})
    token_file.write_text(subject)
    auth = WorkloadAuth(source="file", token_file=str(token_file), exchange=True, gateway_url=server.url)
    with pytest.raises(WorkloadTokenError) as err:
        auth.token()
    assert err.value.brutor_code == row["brutor_code"]
    assert err.value.status == row["status"]
    assert err.value.error == row["error"]
    assert subject not in str(err.value)


BRUTOR_TOKEN_CASES = [c for c in CASES["brutor_token_cases"] if "claims" in c["expect"]]


def test_brutor_token_cases_are_read() -> None:
    assert BRUTOR_TOKEN_CASES


@pytest.mark.parametrize("case", BRUTOR_TOKEN_CASES, ids=[c["name"] for c in BRUTOR_TOKEN_CASES])
def test_the_sdk_reads_the_issued_token_expiry(
    case: dict[str, Any], server: FakeServer, clock: Clock, tmp_path: Any
) -> None:
    clock.now = float(case["now"])
    expect = case["expect"]
    issued = make_jwt(expect["claims"], expect["header"])
    server.route("POST", EXCHANGE_PATH, exchange_reply(issued, expect["expires_in"]))
    token_file = tmp_path / "token"
    # An AWS parent has no exp; the SDK's JWT subject always has one.
    parent_exp = case["parent_exp"] if case["parent_exp"] is not None else case["now"] + 3600
    token_file.write_text(make_jwt({"sub": case["parent_subject"], "exp": parent_exp}))
    auth = WorkloadAuth(source="file", token_file=str(token_file), exchange=True, gateway_url=server.url)
    assert auth.token() == issued
    assert auth.expires_at == float(expect["claims"]["exp"])
    lifetime = expect["claims"]["exp"] - case["now"]
    assert lifetime == expect["expires_in"]
    # Reused until half the lifetime has passed or 60 s remain, whichever is earlier.
    refresh_in = min(lifetime / 2, lifetime - 60)
    if refresh_in > 0:
        clock.advance(refresh_in - 1)
        auth.token()
        assert len(server.to(EXCHANGE_PATH)) == 1
        clock.advance(1)
    # A token with 60 s or less to live is due at once: the next call fetches again.
    auth.token()
    assert len(server.to(EXCHANGE_PATH)) == 2


REFUSED_TOKEN_CASES = [c for c in CASES["brutor_token_cases"] if "brutor_code" in c["expect"]]
STATUS_OF = {r["brutor_code"]: r for r in CASES["error_codes"]}


@pytest.mark.parametrize("case", REFUSED_TOKEN_CASES, ids=[c["name"] for c in REFUSED_TOKEN_CASES])
def test_a_refused_mint_reaches_the_caller(
    case: dict[str, Any], server: FakeServer, clock: Clock, tmp_path: Any
) -> None:
    clock.now = float(case["now"])
    row = STATUS_OF[case["expect"]["brutor_code"]]
    server.json(
        "POST",
        EXCHANGE_PATH,
        row["status"],
        {
            "error": row["error"],
            "error_description": f"{row['brutor_code']}: refused.",
            "brutor_code": row["brutor_code"],
        },
    )
    token_file = tmp_path / "token"
    token_file.write_text(
        make_jwt({"sub": case["parent_subject"], "exp": case.get("parent_exp") or int(clock.now) + 60})
    )
    auth = WorkloadAuth(source="file", token_file=str(token_file), exchange=True, gateway_url=server.url)
    with pytest.raises(WorkloadTokenError) as err:
        auth.token()
    assert err.value.brutor_code == case["expect"]["brutor_code"]
