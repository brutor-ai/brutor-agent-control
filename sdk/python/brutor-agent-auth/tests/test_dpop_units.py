# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The small parts of DPoP on their own: URLs, challenges, headers, nonce answers without a nonce."""

from __future__ import annotations

import io
import pickle
from email.message import Message
from pathlib import Path

import httpx
import pytest
import requests

from brutor.auth import WorkloadAuth, WorkloadTokenError, _adapters, _dpop, _urls
from fake_gateway import EXCHANGE_PATH, Gateway, token_file

from conftest import Clock, FakeServer, Recorded, Reply


@pytest.mark.parametrize(
    "url",
    [
        "https://[::1/x",
        "https://[]/x",
        "https://[zz::1]/x",
        "https://[1.2.3.4]/x",
        "https://[::1]x/x",
        "https://gw.example.com:80a/x",
        "https://gw.example.com:99999/x",
        "https://gw.example.com:٣/x",
        "https://gw example.com/x",
        "https://gw.example.com/a b",
        "https://gw.example.com/a\x00",
        "https://gw.example.com/é",
    ],
)
def test_urls_that_are_not_an_htu(url: str) -> None:
    with pytest.raises(_urls.HtuError) as err:
        _urls.normalise_htu(url)
    assert err.value.code == "unparseable"
    assert err.value.url == url


def test_a_non_string_is_not_an_htu() -> None:
    with pytest.raises(_urls.HtuError):
        _urls.normalise_htu(42)  # type: ignore[arg-type]


@pytest.mark.parametrize("url", ["mailto:x@example.com", "https://", "/v1/x", ""])
def test_an_origin_needs_an_http_url_with_a_host(url: str) -> None:
    with pytest.raises(ValueError, match="host"):
        _urls.origin(url)


def test_the_gateway_knows_its_urls() -> None:
    g = _urls.Gateway("https://GW.example.com:443/base/")
    assert g.origin == "https://gw.example.com"
    assert g.relative_path("https://gw.example.com/base") == "/"
    assert g.relative_path("https://gw.example.com/base/v1/x?y#z") == "/v1/x"
    assert g.is_exchange("https://gw.example.com/base/v1/auth/token")
    assert not g.is_exchange("https://gw.example.com/basement/v1/auth/token")
    assert not g.is_exchange("not a url")
    with pytest.raises(ValueError, match="gateway"):
        g.relative_path("not a url")


@pytest.mark.parametrize(
    ("value", "expect"),
    [
        ('DPoP error="use_dpop_nonce"', [("dpop", {"error": "use_dpop_nonce"})]),
        ("DPoP error=use_dpop_nonce, algs=ES256", [("dpop", {"error": "use_dpop_nonce", "algs": "ES256"})]),
        (
            'DPoP error_description="a \\"quoted\\" \\\\ value"',
            [("dpop", {"error_description": 'a "quoted" \\ value'})],
        ),
        ('Basic abc==, DPoP algs = "ES256"', [("basic", {"abc": "="}), ("dpop", {"algs": "ES256"})]),
        ('error="x"', []),
        ("Negotiate", [("negotiate", {})]),
        ('DPoP error="use_dpop_nonce", error="other"', [("dpop", {"error": "use_dpop_nonce"})]),
        ("@@@ DPoP", [("dpop", {})]),
        ('DPoP error="unterminated', [("dpop", {"error": "unterminated"})]),
    ],
)
def test_www_authenticate_challenges(value: str, expect: list[tuple[str, dict[str, str]]]) -> None:
    assert _dpop.challenges(value) == expect


def test_header_values_from_every_shape() -> None:
    message = Message()
    message["DPoP-Nonce"] = "a"
    message["DPoP-Nonce"] = "b"
    assert _dpop.header_values(message, "dpop-nonce") == ["a", "b"]
    assert _dpop.header_values(httpx.Headers([("DPoP-Nonce", "a"), ("dpop-nonce", "b")]), "DPoP-Nonce") == ["a", "b"]
    assert _dpop.header_values(requests.structures.CaseInsensitiveDict({"dpop-nonce": "c"}), "DPoP-Nonce") == ["c"]
    assert _dpop.header_values({"DPoP-Nonce": "d"}, "dpop-nonce") == ["d"]
    assert _dpop.header_values([("DPoP-Nonce", "e")], "dpop-nonce") == ["e"]
    assert _dpop.header_values(Message(), "DPoP-Nonce") == []


def test_the_prover_is_never_serialised(tmp_path: Path, clock: Clock) -> None:
    auth = WorkloadAuth(
        source="file", token_file=token_file(tmp_path, clock), dpop=True, gateway_url="https://gw.example.com"
    )
    prover = auth._prover
    assert prover is not None
    assert repr(prover) == "Prover(public_url='https://gw.example.com', jkt=None)"
    jkt = auth.dpop_jkt
    assert repr(prover) == f"Prover(public_url='https://gw.example.com', jkt={jkt!r})"
    with pytest.raises(TypeError, match="serialised"):
        pickle.dumps(prover)


def _challenge_without_nonce(_r: Recorded) -> Reply:
    www = 'DPoP error="use_dpop_nonce", error_description="dpop_nonce_missing"'
    return 401, {"WWW-Authenticate": www}, b"{}"


def _get(how: str, auth: WorkloadAuth, url: str) -> None:
    if how == "httpx":
        with httpx.Client(auth=auth.httpx_auth()) as client:
            client.get(url)
    else:
        with requests.Session() as session:
            session.auth = auth.requests_auth()
            session.get(url)


@pytest.mark.parametrize("how", ["httpx", "requests"])
def test_a_challenge_without_a_nonce_is_not_retried(how: str, server: FakeServer, tmp_path: Path, clock: Clock) -> None:
    Gateway(server, clock, public_url="https://gw.example.com")
    auth = WorkloadAuth(
        source="file",
        token_file=token_file(tmp_path, clock),
        dpop=True,
        gateway_url=server.url,
        public_url="https://gw.example.com",
    )
    auth.token()
    server.route("GET", "/v1/bare", _challenge_without_nonce)
    with pytest.raises(WorkloadTokenError, match="without sending one") as err:
        _get(how, auth, server.url + "/v1/bare")
    assert err.value.brutor_code == "dpop_nonce_missing"
    assert len(server.to("/v1/bare")) == 1


class _Unseekable(io.RawIOBase):
    def seekable(self) -> bool:
        return False


class _Broken(io.BytesIO):
    def tell(self) -> int:
        raise OSError("gone")


def test_which_bodies_can_be_rewound() -> None:
    assert _adapters._tell(None) == 0
    assert _adapters._tell(b"x") == 0
    assert _adapters._tell("x") == 0
    assert _adapters._tell(iter([b"x"])) is None
    assert _adapters._tell(_Unseekable()) is None
    assert _adapters._tell(_Broken(b"x")) is None
    buf = io.BytesIO(b"abc")
    buf.read(1)
    assert _adapters._tell(buf) == 1


def test_the_exchange_answer_is_parsed_once(server: FakeServer, tmp_path: Path, clock: Clock) -> None:
    # A 200 that is not JSON is refused as an answer without a token.
    server.route("POST", EXCHANGE_PATH, lambda _r: (200, {"DPoP-Nonce": "n1.x"}, b"not json"))
    auth = WorkloadAuth(source="file", token_file=token_file(tmp_path, clock), dpop=True, gateway_url=server.url)
    with pytest.raises(WorkloadTokenError, match="without an access_token"):
        auth.token()
    assert auth._prover is not None
    assert auth._prover.cached_nonce(server.url + EXCHANGE_PATH) == "n1.x"
