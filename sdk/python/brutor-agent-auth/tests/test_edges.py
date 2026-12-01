# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Every refusal path: each one raises WorkloadTokenError, none returns a token."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any

import pytest

from brutor.auth import WorkloadAuth, WorkloadTokenError, _env, _http, _jwt, _sources

from conftest import Clock, FakeServer, make_jwt

EXCHANGE_PATH = "/v1/auth/token"
GITHUB_PATH = "/_apis/token"


def _github(monkeypatch: pytest.MonkeyPatch, server: FakeServer) -> None:
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", f"{server.url}{GITHUB_PATH}")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "request-token")


def test_an_empty_audience_is_refused(tmp_path: Path) -> None:
    with pytest.raises(WorkloadTokenError, match="audience"):
        WorkloadAuth("", source="file", token_file=str(tmp_path / "t"))


def test_spiffe_needs_a_socket() -> None:
    with pytest.raises(WorkloadTokenError, match="SPIFFE_ENDPOINT_SOCKET"):
        WorkloadAuth(source="spiffe")


def test_github_chosen_explicitly_needs_its_variables(clock: Clock) -> None:
    with pytest.raises(WorkloadTokenError, match="id-token: write"):
        WorkloadAuth(source="github_actions").token()


def test_a_github_url_without_a_query_gets_one(
    monkeypatch: pytest.MonkeyPatch, server: FakeServer, clock: Clock
) -> None:
    token = make_jwt({"sub": "repo:o/r", "exp": int(clock.now) + 300})
    server.json("GET", GITHUB_PATH, 200, {"value": token})
    _github(monkeypatch, server)
    assert WorkloadAuth().token() == token
    assert server.to(GITHUB_PATH)[0].query == {"audience": "brutor"}


@pytest.mark.parametrize(
    ("status", "body", "match"),
    [
        (500, b"{}", "HTTP 500"),
        (200, b"not json", "not JSON"),
        (200, b"[]", "no value"),
        (200, b'{"value": ""}', "no value"),
    ],
)
def test_github_answers_that_give_no_token(
    monkeypatch: pytest.MonkeyPatch, server: FakeServer, clock: Clock, status: int, body: bytes, match: str
) -> None:
    server.route("GET", GITHUB_PATH, lambda _r: (status, {}, body))
    _github(monkeypatch, server)
    with pytest.raises(WorkloadTokenError, match=match):
        WorkloadAuth().token()


@pytest.mark.parametrize(("status", "body"), [(404, "nope"), (200, "  ")])
def test_gcp_answers_that_give_no_token(
    monkeypatch: pytest.MonkeyPatch, server: FakeServer, clock: Clock, status: int, body: str
) -> None:
    server.text("GET", "/identity", status, body)
    monkeypatch.setattr(_sources, "GCP_IDENTITY_URL", f"{server.url}/identity")
    with pytest.raises(WorkloadTokenError, match="GCP metadata server"):
        WorkloadAuth(source="gcp").token()


def test_an_empty_token_file_is_refused(tmp_path: Path, clock: Clock) -> None:
    f = tmp_path / "token"
    f.write_text("\n")
    with pytest.raises(WorkloadTokenError, match="empty"):
        WorkloadAuth(source="file", token_file=str(f)).token()


class _Broken:
    def __init__(self, **_kw: Any) -> None:
        pass

    def __enter__(self) -> _Broken:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def fetch_jwt_svid(self, **_kw: Any) -> Any:
        raise RuntimeError("the agent is not running")


class _Empty(_Broken):
    def fetch_jwt_svid(self, **_kw: Any) -> Any:
        return types.SimpleNamespace(token="")


@pytest.mark.parametrize("client", [_Broken, _Empty])
def test_spiffe_failures(monkeypatch: pytest.MonkeyPatch, client: type, clock: Clock) -> None:
    module = types.ModuleType("spiffe")
    module.WorkloadApiClient = client  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "spiffe", module)
    with pytest.raises(WorkloadTokenError, match="no JWT-SVID"):
        WorkloadAuth(source="spiffe", spiffe_socket="unix:///x").token()


def test_an_unexpected_failure_inside_a_source_is_wrapped(monkeypatch: pytest.MonkeyPatch, clock: Clock) -> None:
    def boom(_s: object) -> str:
        raise ValueError("unexpected")

    monkeypatch.setattr(_sources, "fetch", boom)
    with pytest.raises(WorkloadTokenError, match=r"gcp source failed \(ValueError\)"):
        WorkloadAuth(source="gcp").token()


def test_credentials_that_cannot_be_loaded(monkeypatch: pytest.MonkeyPatch, clock: Clock) -> None:
    import botocore.session

    def broken(_self: object) -> None:
        raise RuntimeError("profile not found")

    monkeypatch.setattr(botocore.session.Session, "get_credentials", broken)
    auth = WorkloadAuth(source="aws", gateway_url="http://127.0.0.1:9", aws_server_id="brutor:default:1")
    with pytest.raises(WorkloadTokenError, match=r"could not be loaded \(RuntimeError\)"):
        auth.token()


def test_an_exchange_answer_without_a_token(tmp_path: Path, server: FakeServer, clock: Clock) -> None:
    f = tmp_path / "token"
    f.write_text(make_jwt({"sub": "w", "exp": int(clock.now) + 600}))
    server.json("POST", EXCHANGE_PATH, 200, {"token_type": "Bearer"})
    auth = WorkloadAuth(source="file", token_file=str(f), exchange=True, gateway_url=server.url)
    with pytest.raises(WorkloadTokenError, match="without an access_token"):
        auth.token()


def test_an_issued_token_already_expired_is_refused(tmp_path: Path, server: FakeServer, clock: Clock) -> None:
    f = tmp_path / "token"
    f.write_text(make_jwt({"sub": "w", "exp": int(clock.now) + 600}))
    server.json("POST", EXCHANGE_PATH, 200, {"access_token": make_jwt({"exp": int(clock.now)})})
    auth = WorkloadAuth(source="file", token_file=str(f), exchange=True, gateway_url=server.url)
    with pytest.raises(WorkloadTokenError, match="issued token has expired"):
        auth.token()


def test_a_long_or_foreign_description_is_left_out(tmp_path: Path, server: FakeServer, clock: Clock) -> None:
    f = tmp_path / "token"
    f.write_text(make_jwt({"sub": "w", "exp": int(clock.now) + 600}))
    server.json(
        "POST",
        EXCHANGE_PATH,
        400,
        {"error": "invalid_request", "error_description": "something else", "brutor_code": "request_invalid"},
    )
    auth = WorkloadAuth(source="file", token_file=str(f), exchange=True, gateway_url=server.url)
    with pytest.raises(WorkloadTokenError) as err:
        auth.token()
    assert str(err.value) == "the token exchange refused the request: HTTP 400 invalid_request, request_invalid"


def test_a_described_refusal_keeps_its_sentence(tmp_path: Path, server: FakeServer, clock: Clock) -> None:
    f = tmp_path / "token"
    f.write_text(make_jwt({"sub": "w", "exp": int(clock.now) + 600}))
    server.json(
        "POST",
        EXCHANGE_PATH,
        403,
        {
            "error": "access_denied",
            "error_description": "resource_group_required: name the group in X-Resource-Group.",
            "brutor_code": "resource_group_required",
        },
    )
    auth = WorkloadAuth(source="file", token_file=str(f), exchange=True, gateway_url=server.url)
    with pytest.raises(WorkloadTokenError, match=r"\(name the group in X-Resource-Group\.\)$"):
        auth.token()


def test_only_http_urls_are_requested() -> None:
    with pytest.raises(WorkloadTokenError, match="not http or https"):
        _http.request("GET", "file:///etc/passwd", what="thing", timeout=1)


@pytest.mark.parametrize("token", ["a.b", "a.!!!.c", "a.W10.c", "a..c"])
def test_malformed_jwts(token: str) -> None:
    with pytest.raises(WorkloadTokenError, match="not a JWT"):
        _jwt.claims(token, "token")


@pytest.mark.parametrize("exp", [True, "1795003200", None])
def test_an_exp_that_is_not_a_number(exp: object) -> None:
    with pytest.raises(WorkloadTokenError, match="no exp"):
        _jwt.expiry({"exp": exp}, "token")


def test_the_environment_registry_is_closed() -> None:
    with pytest.raises(KeyError):
        _env.read("HOME")
