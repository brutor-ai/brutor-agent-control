# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The httpx and requests adapters against a gateway that plays the DPoP nonce dialogue."""

from __future__ import annotations

import asyncio
import io
import json
import sys
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest
import requests

from brutor.auth import WorkloadAuth, WorkloadTokenError
from fake_gateway import EXCHANGE_PATH, Gateway, decode, token_file

from conftest import Clock, FakeServer, make_jwt

PUBLIC = "https://gw.example.com"
CHAT = "/v1/chat/completions"
UPLOAD = "/v1/upload"


@pytest.fixture
def gateway(server: FakeServer, clock: Clock) -> Gateway:
    return Gateway(server, clock, public_url=PUBLIC)


@pytest.fixture
def auth(gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock) -> WorkloadAuth:
    return WorkloadAuth(
        source="file",
        token_file=token_file(tmp_path, clock),
        dpop=True,
        gateway_url=server.url,
        public_url=PUBLIC,
        tenant_id="default",
    )


def _requests_session(auth: WorkloadAuth) -> requests.Session:
    session = requests.Session()
    session.auth = auth.requests_auth()
    return session


def _send(how: str, auth: WorkloadAuth, method: str, url: str, **kwargs: object) -> int:
    """One request through the adapter ``how``; its status."""
    if how == "httpx":
        with httpx.Client(auth=auth.httpx_auth()) as client:
            return client.request(method, url, **kwargs).status_code  # type: ignore[arg-type]
    with _requests_session(auth) as session:
        return session.request(method, url, **kwargs).status_code  # type: ignore[arg-type]


# --- the dialogue through each adapter ---------------------------------------------------------


def test_httpx_signs_retries_once_then_reuses_the_nonce(
    auth: WorkloadAuth, server: FakeServer, gateway: Gateway
) -> None:
    with httpx.Client(auth=auth.httpx_auth()) as client:
        first = client.post(server.url + CHAT, json={"model": "m"})
        assert first.status_code == 200
        assert len(server.to(CHAT)) == 2, "one use_dpop_nonce round trip, invisible to the caller"
        assert first.json()["body"] == '{"model":"m"}'
        second = client.get(server.url + "/v1/proxy/llm/models", params={"limit": "10"})
        assert second.status_code == 200
        assert len(server.to("/v1/proxy/llm/models")) == 1, "the nonce of the last answer is reused"
    sent = server.to("/v1/proxy/llm/models")[0]
    assert sent.headers["X-Tenant-ID"] == "default"
    assert sent.headers["Authorization"].startswith("DPoP ")
    assert decode(sent.headers["DPoP"])[1]["htu"] == PUBLIC + "/v1/proxy/llm/models"


def test_requests_signs_retries_once_then_reuses_the_nonce(
    auth: WorkloadAuth, server: FakeServer, gateway: Gateway
) -> None:
    with _requests_session(auth) as session:
        first = session.post(server.url + CHAT, json={"model": "m"})
        assert first.status_code == 200
        assert len(server.to(CHAT)) == 2
        assert [r.status_code for r in first.history] == [401]
        second = session.put(server.url + CHAT, data=b"x")
        assert second.status_code == 200
        assert len(server.to(CHAT)) == 3
    proofs = [decode(r.headers["DPoP"])[1] for r in server.to(CHAT)]
    assert [p["htm"] for p in proofs] == ["POST", "POST", "PUT"]
    assert len({p["jti"] for p in proofs}) == 3


def test_async_httpx_signs_and_retries(auth: WorkloadAuth, server: FakeServer, gateway: Gateway) -> None:
    async def run() -> list[int]:
        async with httpx.AsyncClient(auth=auth.httpx_auth()) as client:
            a = await client.post(server.url + CHAT, json={})
            b = await client.post(server.url + CHAT, json={})
            return [a.status_code, b.status_code]

    assert asyncio.run(run()) == [200, 200]
    assert len(server.to(CHAT)) == 3


@pytest.mark.parametrize("how", ["httpx", "requests"])
def test_a_second_challenge_raises_and_sends_no_third_request(
    how: str, auth: WorkloadAuth, server: FakeServer, gateway: Gateway
) -> None:
    auth.token()
    gateway.rotate_every_answer["resource"] = True
    with pytest.raises(WorkloadTokenError) as err:
        _send(how, auth, "POST", server.url + CHAT, json={})
    assert (err.value.error, err.value.brutor_code, err.value.status) == ("use_dpop_nonce", "dpop_nonce_stale", 401)
    assert len(server.to(CHAT)) == 2
    assert auth.token() not in str(err.value)


@pytest.mark.parametrize("how", ["httpx", "requests"])
def test_other_refusals_are_returned_not_retried(
    how: str, auth: WorkloadAuth, server: FakeServer, gateway: Gateway
) -> None:
    auth.token()
    gateway.public_url = "https://other.example.com"  # every htu is now wrong
    if how == "httpx":
        with httpx.Client(auth=auth.httpx_auth()) as client:
            status = client.post(server.url + CHAT, json={}).status_code
    else:
        with _requests_session(auth) as session:
            status = session.post(server.url + CHAT, json={}).status_code
    assert status == 401
    assert len(server.to(CHAT)) == 1


# --- bodies that cannot be sent twice ----------------------------------------------------------


def _chunks() -> Iterator[bytes]:
    yield b"part-1;"
    yield b"part-2"


def test_httpx_does_not_resend_a_consumed_stream(auth: WorkloadAuth, server: FakeServer, gateway: Gateway) -> None:
    with httpx.Client(auth=auth.httpx_auth()) as client:
        with pytest.raises(WorkloadTokenError, match="stream") as err:
            client.post(server.url + UPLOAD, content=_chunks())
        assert err.value.error == "use_dpop_nonce"
        assert len(server.to(UPLOAD)) == 1
        # The nonce of that answer is kept: sending the stream again succeeds at once.
        ok = client.post(server.url + UPLOAD, content=_chunks())
        assert ok.status_code == 200
        assert ok.json()["body"] == "part-1;part-2"
        assert len(server.to(UPLOAD)) == 2


def test_async_httpx_does_not_resend_a_consumed_stream(
    auth: WorkloadAuth, server: FakeServer, gateway: Gateway
) -> None:
    async def chunks() -> AsyncIterator[bytes]:
        yield b"a"

    async def run() -> None:
        async with httpx.AsyncClient(auth=auth.httpx_auth()) as client:
            await client.post(server.url + UPLOAD, content=chunks())

    with pytest.raises(WorkloadTokenError, match="stream"):
        asyncio.run(run())
    assert len(server.to(UPLOAD)) == 1


def test_requests_does_not_resend_a_generator(auth: WorkloadAuth, server: FakeServer, gateway: Gateway) -> None:
    with _requests_session(auth) as session:
        with pytest.raises(WorkloadTokenError, match="stream"):
            session.post(server.url + UPLOAD, data=_chunks())
        assert len(server.to(UPLOAD)) == 1
        assert session.post(server.url + UPLOAD, data=_chunks()).status_code == 200


def test_requests_rewinds_a_seekable_file_for_the_retry(
    auth: WorkloadAuth, server: FakeServer, gateway: Gateway
) -> None:
    body = io.BytesIO(b"header-bytes" + b"x" * 5000)
    body.read(6)  # the caller already read past the start: the body is what follows
    with _requests_session(auth) as session:
        resp = session.post(server.url + UPLOAD, data=body)
    assert resp.status_code == 200
    first, second = server.to(UPLOAD)
    assert first.body == second.body == b"-bytes" + b"x" * 5000


def test_httpx_multipart_is_not_resent(
    auth: WorkloadAuth, server: FakeServer, gateway: Gateway, tmp_path: Path
) -> None:
    f = tmp_path / "upload.bin"
    f.write_bytes(b"data")
    with (
        httpx.Client(auth=auth.httpx_auth()) as client,
        f.open("rb") as fh,
        pytest.raises(WorkloadTokenError, match="stream"),
    ):
        client.post(server.url + UPLOAD, files={"file": fh})


# --- scope -------------------------------------------------------------------------------------


@pytest.mark.parametrize("how", ["httpx", "requests"])
def test_a_request_off_the_gateway_is_refused(how: str, auth: WorkloadAuth, server: FakeServer) -> None:
    other = server.url.replace("127.0.0.1", "localhost") + CHAT
    with pytest.raises(ValueError, match="gateway"):
        _send(how, auth, "GET", other)
    assert server.requests == []


@pytest.mark.parametrize("how", ["httpx", "requests"])
def test_the_exchange_is_not_sent_through_an_adapter(how: str, auth: WorkloadAuth, server: FakeServer) -> None:
    with pytest.raises(ValueError, match="exchange"):
        _send(how, auth, "POST", server.url + EXCHANGE_PATH)


def test_requests_strips_the_credentials_from_a_redirect(
    auth: WorkloadAuth, server: FakeServer, gateway: Gateway
) -> None:
    auth.token()
    auth.observe(server.url + CHAT, 200, {"DPoP-Nonce": gateway.nonces["resource"]})
    server.route("GET", "/v1/moved", lambda _r: (307, {"Location": "/v1/landing"}, b""))
    server.route("GET", "/v1/landing", lambda _r: (200, {}, b"landed"))
    with _requests_session(auth) as session:
        assert session.get(server.url + "/v1/moved").text == "landed"
    landing = server.to("/v1/landing")[0]
    assert "Authorization" not in landing.headers
    assert "DPoP" not in landing.headers


# --- Bearer and certificate-only adapters ------------------------------------------------------


def test_bearer_adapters_send_the_bearer_token(server: FakeServer, tmp_path: Path, clock: Clock) -> None:
    f = tmp_path / "t"
    token = make_jwt({"sub": "w", "exp": int(clock.now) + 600})
    f.write_text(token)
    server.route("GET", "/v1/x", lambda _r: (200, {}, b"ok"))
    auth = WorkloadAuth(source="file", token_file=str(f), resource_group="rg")
    with httpx.Client(auth=auth.httpx_auth()) as client:
        client.get(server.url + "/v1/x")
    with _requests_session(auth) as session:
        session.get(server.url + "/v1/x")
    for sent in server.to("/v1/x"):
        assert sent.headers["Authorization"] == f"Bearer {token}"
        assert sent.headers["X-Resource-Group"] == "rg"
        assert "DPoP" not in sent.headers


def test_bearer_adapters_stay_on_the_gateway_when_one_is_set(server: FakeServer, tmp_path: Path, clock: Clock) -> None:
    f = tmp_path / "t"
    f.write_text(make_jwt({"sub": "w", "exp": int(clock.now) + 600}))
    server.route(
        "POST",
        EXCHANGE_PATH,
        lambda _r: (
            200,
            {"Content-Type": "application/json"},
            json.dumps({"access_token": make_jwt({"exp": int(clock.now) + 900}), "token_type": "Bearer"}).encode(),
        ),
    )
    auth = WorkloadAuth(source="file", token_file=str(f), exchange=True, gateway_url=server.url)
    with pytest.raises(ValueError, match="gateway"), httpx.Client(auth=auth.httpx_auth()) as client:
        client.get("http://elsewhere.invalid/v1/x")


def test_an_adapter_without_its_library_says_so(monkeypatch: pytest.MonkeyPatch, auth: WorkloadAuth) -> None:
    monkeypatch.setitem(sys.modules, "httpx", None)
    with pytest.raises(WorkloadTokenError, match="httpx"):
        auth.httpx_auth()
    monkeypatch.setitem(sys.modules, "requests", None)
    with pytest.raises(WorkloadTokenError, match="requests"):
        auth.requests_auth()


def test_repr_of_the_adapters_names_no_secret(auth: WorkloadAuth) -> None:
    token = auth.token()
    for adapter in (auth.httpx_auth(), auth.requests_auth()):
        text = repr(adapter)
        assert token not in text
        assert "WorkloadAuth" in text
