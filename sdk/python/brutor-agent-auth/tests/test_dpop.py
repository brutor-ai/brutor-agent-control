# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""DPoP (RFC 9449) on the SDK's side: the key pair, the bound token, proofs, nonces, refusals."""

from __future__ import annotations

import copy
import json
import pickle
import sys
import threading
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from brutor.auth import WorkloadAuth, WorkloadTokenError, _dpop
from fake_gateway import EXCHANGE_PATH, Gateway, ath, decode, jkt, token_file, verify

from conftest import Clock, FakeServer, Recorded, Reply, b64url_decode, make_jwt

PUBLIC = "https://gw.example.com"


@pytest.fixture
def gateway(server: FakeServer, clock: Clock) -> Gateway:
    return Gateway(server, clock, public_url=PUBLIC)


def _auth(server: FakeServer, tmp_path: Path, clock: Clock, **kwargs: Any) -> WorkloadAuth:
    kwargs.setdefault("public_url", PUBLIC)
    return WorkloadAuth(
        source="file", token_file=token_file(tmp_path, clock), dpop=True, gateway_url=server.url, **kwargs
    )


def _claims(token: str) -> dict[str, Any]:
    parsed: dict[str, Any] = json.loads(b64url_decode(token.split(".")[1]))
    return parsed


# --- construction ------------------------------------------------------------------------------


def test_dpop_implies_the_exchange(tmp_path: Path, clock: Clock) -> None:
    auth = WorkloadAuth(source="file", token_file=token_file(tmp_path, clock), dpop=True, gateway_url=PUBLIC)
    assert auth.exchange is True
    assert auth.dpop is True


def test_dpop_with_the_exchange_turned_off_is_a_value_error(tmp_path: Path, clock: Clock) -> None:
    with pytest.raises(ValueError, match="exchange"):
        WorkloadAuth(source="file", token_file=token_file(tmp_path, clock), dpop=True, exchange=False)


def test_dpop_needs_the_gateway(tmp_path: Path, clock: Clock) -> None:
    with pytest.raises(WorkloadTokenError, match="BRUTOR_GATEWAY_URL"):
        WorkloadAuth(source="file", token_file=token_file(tmp_path, clock), dpop=True)


def test_the_public_url_defaults_to_the_gateway_and_reads_its_variable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, clock: Clock
) -> None:
    f = token_file(tmp_path, clock)
    auth = WorkloadAuth(source="file", token_file=f, dpop=True, gateway_url="http://core:8100/")
    assert auth.public_url == "http://core:8100"
    monkeypatch.setenv("BRUTOR_GATEWAY_PUBLIC_URL", "https://GW.example.com:443/")
    auth = WorkloadAuth(source="file", token_file=f, dpop=True, gateway_url="http://core:8100")
    assert auth.public_url == "https://gw.example.com"
    # Without dpop the variable is not read (the gateway's own variable may be in the environment).
    assert WorkloadAuth(source="file", token_file=f).public_url is None


def test_a_public_url_without_dpop_is_a_value_error(tmp_path: Path, clock: Clock) -> None:
    with pytest.raises(ValueError, match="public_url"):
        WorkloadAuth(source="file", token_file=token_file(tmp_path, clock), public_url=PUBLIC)


@pytest.mark.parametrize(
    "bad",
    ["https://gw.example.com/?a=1", "https://u:p@gw.example.com", "ftp://gw.example.com", "gw.example.com", "x"],
)
def test_a_public_url_that_cannot_be_an_htu_base_is_refused(bad: str, tmp_path: Path, clock: Clock) -> None:
    with pytest.raises(ValueError, match="public_url"):
        WorkloadAuth(
            source="file", token_file=token_file(tmp_path, clock), dpop=True, gateway_url=PUBLIC, public_url=bad
        )


def test_dpop_without_cryptography_says_how_to_install_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, clock: Clock
) -> None:
    monkeypatch.delitem(sys.modules, "brutor.auth._dpop")
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives", None)
    with pytest.raises(WorkloadTokenError, match=r"brutor-agent-auth\[pop\]"):
        WorkloadAuth(source="file", token_file=token_file(tmp_path, clock), dpop=True, gateway_url=PUBLIC)


# --- the exchange ------------------------------------------------------------------------------


def test_the_exchange_binds_the_token_after_one_nonce_round_trip(
    gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock
) -> None:
    auth = _auth(server, tmp_path, clock)
    token = auth.token()
    assert _claims(token)["cnf"]["jkt"] == auth.dpop_jkt
    sent = server.to(EXCHANGE_PATH)
    assert len(sent) == 2, "the first proof has no nonce; the gateway answers use_dpop_nonce once"
    first, second = (decode(r.headers["DPoP"])[1] for r in sent)
    assert "nonce" not in first
    assert second["nonce"] == "n1.token-0"
    assert first["jti"] != second["jti"]
    assert second["htu"] == PUBLIC + EXCHANGE_PATH
    assert second["htm"] == "POST"
    assert "ath" not in second
    assert "Authorization" not in sent[1].headers
    # The exchange form is unchanged; the proof is a header.
    assert dict(sent[1].form())["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange"
    # A refresh reuses the cached nonce: one request, the same key.
    clock.advance(450)
    again = auth.token()
    assert again != token
    assert len(server.to(EXCHANGE_PATH)) == 3
    assert _claims(again)["cnf"]["jkt"] == auth.dpop_jkt


def test_an_unbound_answer_is_refused(gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock) -> None:
    gateway.token_type = "Bearer"
    with pytest.raises(WorkloadTokenError, match="token_type") as err:
        _auth(server, tmp_path, clock).token()
    assert err.value.status == 200


def test_a_token_bound_to_another_key_is_refused(
    gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock
) -> None:
    gateway.bind = False
    with pytest.raises(WorkloadTokenError, match=r"cnf\.jkt"):
        _auth(server, tmp_path, clock).token()


def test_the_token_type_is_case_insensitive(gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock) -> None:
    gateway.token_type = "dpop"
    assert _auth(server, tmp_path, clock).token()


def test_a_second_nonce_challenge_at_the_exchange_raises(
    gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock
) -> None:
    gateway.rotate_every_answer["token"] = True
    with pytest.raises(WorkloadTokenError) as err:
        _auth(server, tmp_path, clock).token()
    assert err.value.error == "use_dpop_nonce"
    assert err.value.brutor_code == "dpop_nonce_stale"
    assert err.value.status == 400
    assert len(server.to(EXCHANGE_PATH)) == 2


def test_a_nonce_challenge_without_a_nonce_is_not_retried(server: FakeServer, tmp_path: Path, clock: Clock) -> None:
    body = {
        "error": "use_dpop_nonce",
        "error_description": "use_dpop_nonce: dpop_nonce_missing: x",
        "brutor_code": "dpop_nonce_missing",
    }
    server.json("POST", EXCHANGE_PATH, 400, body)
    with pytest.raises(WorkloadTokenError) as err:
        _auth(server, tmp_path, clock).token()
    assert err.value.brutor_code == "dpop_nonce_missing"
    assert len(server.to(EXCHANGE_PATH)) == 1


def test_an_invalid_proof_answer_is_not_retried(server: FakeServer, tmp_path: Path, clock: Clock) -> None:
    body = {
        "error": "invalid_dpop_proof",
        "error_description": "dpop_htu: the proof's htu must be https://x/v1/auth/token",
        "brutor_code": "dpop_htu",
    }
    server.route(
        "POST",
        EXCHANGE_PATH,
        lambda _r: (400, {"Content-Type": "application/json", "DPoP-Nonce": "n1.a"}, json.dumps(body).encode()),
    )
    with pytest.raises(WorkloadTokenError) as err:
        _auth(server, tmp_path, clock).token()
    assert (err.value.error, err.value.brutor_code, err.value.status) == ("invalid_dpop_proof", "dpop_htu", 400)
    assert "https://x/v1/auth/token" in str(err.value)
    assert len(server.to(EXCHANGE_PATH)) == 1


def test_an_ath_member_is_never_sent_to_the_exchange(
    gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock
) -> None:
    _auth(server, tmp_path, clock).token()
    assert not any(p.get("ath_at_exchange") for p in gateway.proofs)


# --- resource requests -------------------------------------------------------------------------


def test_headers_carry_a_dpop_token_and_a_proof(
    gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock
) -> None:
    auth = _auth(server, tmp_path, clock, tenant_id="default", resource_group="rg-loans")
    url = server.url + "/v1/chat/completions?stream=false"
    headers = auth.headers("POST", url)
    token = auth.token()
    assert set(headers) == {"Authorization", "DPoP", "X-Tenant-ID", "X-Resource-Group"}
    assert headers["Authorization"] == f"DPoP {token}"
    header, payload = verify(headers["DPoP"])
    assert jkt(header["jwk"]) == auth.dpop_jkt == _claims(token)["cnf"]["jkt"]
    assert payload["htu"] == PUBLIC + "/v1/chat/completions"
    assert payload["htm"] == "POST"
    assert payload["ath"] == ath(token)
    assert "nonce" not in payload, "no resource nonce yet"


def test_the_manual_flow_observe_then_retry_once(
    gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock
) -> None:
    auth = _auth(server, tmp_path, clock)
    url = server.url + "/v1/chat/completions"
    statuses = []
    for _attempt in range(2):
        req = urllib.request.Request(url, data=b"{}", method="POST", headers=auth.headers("POST", url))
        try:
            with urllib.request.urlopen(req) as resp:
                status, headers, body = resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as e:
            with e:
                status, headers, body = e.code, e.headers, e.read()
        statuses.append(status)
        if not auth.observe(url, status, headers, body):
            break
    assert statuses == [401, 200]
    # The next request carries the nonce of the last answer at once.
    assert auth._prover is not None
    assert decode(auth.dpop_proof("GET", url))[1]["nonce"] == gateway.nonces["resource"]


def test_dpop_headers_need_the_method_and_the_url(
    gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock
) -> None:
    auth = _auth(server, tmp_path, clock)
    with pytest.raises(ValueError, match="method and url"):
        auth.headers()
    with pytest.raises(ValueError, match="method and url"):
        auth.headers("GET")


def test_a_url_off_the_gateway_is_never_signed(
    gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock
) -> None:
    auth = _auth(server, tmp_path, clock)
    for url in ("https://elsewhere.example.com/v1/x", server.url.replace("127.0.0.1", "localhost") + "/v1/x"):
        with pytest.raises(ValueError, match="gateway"):
            auth.headers("GET", url)
        with pytest.raises(ValueError, match="gateway"):
            auth.dpop_proof("GET", url)


def test_a_gateway_behind_a_path_prefix(tmp_path: Path, clock: Clock) -> None:
    auth = WorkloadAuth(
        source="file",
        token_file=token_file(tmp_path, clock),
        dpop=True,
        gateway_url="https://proxy.example.com/brutor/",
    )
    assert auth._prover is not None
    proof = auth._prover.proof("GET", "https://proxy.example.com/brutor/v1/models?x=1", access_token="t")
    assert decode(proof)[1]["htu"] == "https://proxy.example.com/brutor/v1/models"
    assert auth._prover.audience("https://proxy.example.com/brutor/v1/auth/token") == "token"
    assert auth._prover.audience("https://proxy.example.com/v1/auth/token") == "resource"
    with pytest.raises(ValueError, match="gateway"):
        auth._prover.proof("GET", "https://proxy.example.com/other/v1/models", access_token="t")


def test_an_empty_path_is_the_root(tmp_path: Path, clock: Clock) -> None:
    auth = WorkloadAuth(
        source="file", token_file=token_file(tmp_path, clock), dpop=True, gateway_url="http://core:8100"
    )
    assert auth._prover is not None
    assert decode(auth._prover.proof("GET", "http://core:8100", access_token="t"))[1]["htu"] == "http://core:8100/"


def test_dpop_proof_signs_resource_requests_with_ath_and_the_exchange_without(
    gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock
) -> None:
    auth = _auth(server, tmp_path, clock)
    resource = decode(auth.dpop_proof("DELETE", server.url + "/v1/x#frag"))[1]
    assert resource["ath"] == ath(auth.token())
    assert resource["htu"] == PUBLIC + "/v1/x"
    assert resource["htm"] == "DELETE"
    exchange = decode(auth.dpop_proof("POST", server.url + EXCHANGE_PATH))[1]
    assert "ath" not in exchange
    assert exchange["nonce"] == gateway.nonces["token"]


def test_the_method_is_sent_as_given(gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock) -> None:
    auth = _auth(server, tmp_path, clock)
    assert decode(auth.dpop_proof("post", server.url + "/v1/x"))[1]["htm"] == "post"
    with pytest.raises(ValueError, match="method"):
        auth.dpop_proof("", server.url + "/v1/x")


# --- nonces ------------------------------------------------------------------------------------


@pytest.mark.parametrize("value", ['n1."quoted"', "n1 space", "n1\x7f", "", "é", "x" * 1025])
def test_a_nonce_outside_the_rfc_grammar_is_never_kept(value: str, tmp_path: Path, clock: Clock) -> None:
    auth = WorkloadAuth(source="file", token_file=token_file(tmp_path, clock), dpop=True, gateway_url=PUBLIC)
    assert auth._prover is not None
    auth.observe(PUBLIC + "/v1/x", 200, {"DPoP-Nonce": value})
    assert auth._prover.cached_nonce(PUBLIC + "/v1/x") is None


def test_nonces_are_kept_per_origin_and_audience(tmp_path: Path, clock: Clock) -> None:
    auth = WorkloadAuth(source="file", token_file=token_file(tmp_path, clock), dpop=True, gateway_url=PUBLIC)
    prover = auth._prover
    assert prover is not None
    auth.observe(PUBLIC + "/v1/a", 200, {"dpop-nonce": "n1.r"})
    auth.observe(PUBLIC + EXCHANGE_PATH, 400, [("DPoP-Nonce", "n1.t")])
    assert prover.cached_nonce("HTTPS://GW.EXAMPLE.COM:443/v1/b") == "n1.r"
    assert prover.cached_nonce(PUBLIC + EXCHANGE_PATH) == "n1.t"
    assert prover.cached_nonce("https://gw.example.com:8443/v1/b") is None


@pytest.mark.parametrize(
    ("url", "status", "headers", "body", "expect"),
    [
        (
            "/v1/x",
            401,
            {"WWW-Authenticate": 'DPoP error="use_dpop_nonce", error_description="dpop_nonce_stale"'},
            b"",
            True,
        ),
        ("/v1/x", 401, {"WWW-Authenticate": 'Bearer realm="x", DPoP algs="ES256", error="use_dpop_nonce"'}, b"", True),
        (
            "/v1/x",
            401,
            {"WWW-Authenticate": 'DPoP error="invalid_dpop_proof", error_description="dpop_htu"'},
            b"",
            False,
        ),
        ("/v1/x", 401, {"WWW-Authenticate": 'Bearer error="use_dpop_nonce"'}, b"", False),
        ("/v1/x", 400, {}, b'{"error": "use_dpop_nonce"}', False),
        ("/v1/x", 200, {"WWW-Authenticate": 'DPoP error="use_dpop_nonce"'}, b"", False),
        (EXCHANGE_PATH, 400, {}, b'{"error": "use_dpop_nonce", "brutor_code": "dpop_nonce_missing"}', True),
        (EXCHANGE_PATH, 400, {}, b'{"error": "invalid_dpop_proof"}', False),
        (EXCHANGE_PATH, 400, {}, b"not json", False),
        (EXCHANGE_PATH, 400, {}, None, False),
        (EXCHANGE_PATH, 401, {"WWW-Authenticate": 'DPoP error="use_dpop_nonce"'}, b"", False),
    ],
)
def test_what_counts_as_a_nonce_challenge(
    url: str, status: int, headers: dict[str, str], body: bytes | None, expect: bool, tmp_path: Path, clock: Clock
) -> None:
    auth = WorkloadAuth(source="file", token_file=token_file(tmp_path, clock), dpop=True, gateway_url=PUBLIC)
    assert auth.observe(PUBLIC + url, status, headers, body) is expect


def test_observe_without_dpop_is_a_value_error(tmp_path: Path, clock: Clock) -> None:
    auth = WorkloadAuth(source="file", token_file=token_file(tmp_path, clock))
    with pytest.raises(ValueError, match="dpop"):
        auth.observe(PUBLIC, 200, {})
    with pytest.raises(ValueError, match="dpop"):
        auth.dpop_proof("GET", PUBLIC)


# --- the key pair ------------------------------------------------------------------------------


def test_invalidate_drops_the_token_and_the_key_pair(
    gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock
) -> None:
    auth = _auth(server, tmp_path, clock)
    token, key = auth.token(), auth.dpop_jkt
    auth.invalidate()
    again = auth.token()
    assert again != token
    assert auth.dpop_jkt != key
    assert _claims(again)["cnf"]["jkt"] == auth.dpop_jkt


def test_the_key_pair_is_never_serialised(gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock) -> None:
    auth = _auth(server, tmp_path, clock)
    auth.token()
    for attempt in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError, match="serialised"):
            attempt(auth)
    assert auth._prover is not None
    key = auth._prover._key
    assert key is not None
    for attempt in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError, match="serialised"):
            attempt(key)
    assert repr(key) == f"DpopKey(jkt={key.jkt!r})"


def test_one_key_and_one_exchange_under_concurrent_use(
    gateway: Gateway, server: FakeServer, tmp_path: Path, clock: Clock
) -> None:
    auth = _auth(server, tmp_path, clock)
    url = server.url + "/v1/chat/completions"
    proofs: list[str] = []
    lock = threading.Lock()

    def work() -> None:
        for _ in range(20):
            h = auth.headers("POST", url)
            with lock:
                proofs.append(h["DPoP"])

    threads = [threading.Thread(target=work) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(server.to(EXCHANGE_PATH)) == 2
    assert len({decode(p)[1]["jti"] for p in proofs}) == 160
    assert len({json.dumps(decode(p)[0]["jwk"], sort_keys=True) for p in proofs}) == 1


def test_the_proof_signature_uses_es256_raw_r_s(tmp_path: Path, clock: Clock) -> None:
    key = _dpop.DpopKey.generate()
    proof = key.proof("GET", "https://gw.example.com/v1/x", iat=1, access_token=None, nonce=None)
    _head, _body, sig = proof.split(".")
    assert "=" not in proof
    assert len(b64url_decode(sig)) == 64
    verify(proof)
    assert decode(proof)[0] == {"typ": "dpop+jwt", "alg": "ES256", "jwk": key.jwk}


def test_a_key_proof_refuses_a_bad_htu() -> None:
    key = _dpop.DpopKey.generate()
    with pytest.raises(_dpop.HtuError):
        key.proof("GET", "https://gw.example.com/v1/x?q", iat=1, access_token=None, nonce=None)


def _exchange_with(status: int, body: dict[str, Any], clock: Clock) -> Any:
    def reply(r: Recorded) -> Reply:
        return status, {"Content-Type": "application/json"}, json.dumps(body).encode()

    return reply


def test_an_exchange_answer_without_token_type_is_refused(server: FakeServer, tmp_path: Path, clock: Clock) -> None:
    server.route(
        "POST", EXCHANGE_PATH, _exchange_with(200, {"access_token": make_jwt({"exp": int(clock.now) + 900})}, clock)
    )
    with pytest.raises(WorkloadTokenError, match="token_type"):
        _auth(server, tmp_path, clock).token()
