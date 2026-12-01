# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The gateway's DPoP proof cases, the parts a client runs.

The same file drives the gateway's own verifier, so the proofs this SDK makes
and the proofs the gateway accepts are held together by one fixture:

- every ``proof_shape`` row: the decoded header and payload the SDK produces;
- every ``nonce_dialogue`` row: the SDK's requests against the recorded
  answers, through the token exchange or through each HTTP adapter;
- the thumbprint vectors (RFC 7638) and the ``htu`` normaliser vectors.
"""

from __future__ import annotations

import json
import time
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest
import requests

from brutor.auth import WorkloadAuth, WorkloadTokenError, _dpop
from fake_gateway import decode, jkt, token_file, verify

from conftest import Clock, FakeServer, Recorded, Reply, load_dpop_cases, make_jwt

CASES = load_dpop_cases()
SHAPES = [c for c in CASES["sdk_cases"] if c["kind"] == "proof_shape"]
DIALOGUES = [c for c in CASES["sdk_cases"] if c["kind"] == "nonce_dialogue"]
EXCHANGE_PATH = "/v1/auth/token"


def test_the_fixture_is_the_schema_this_sdk_reads() -> None:
    assert CASES["schema"] == "brutor/dpop-proof-cases/1"
    assert len(SHAPES) == 8
    assert len(DIALOGUES) == 4
    assert {c["kind"] for c in CASES["sdk_cases"]} == {"proof_shape", "nonce_dialogue"}


# --- thumbprints -------------------------------------------------------------------------------


@pytest.mark.parametrize("name", sorted(CASES["keys"]))
def test_the_thumbprint_of_each_fixture_key(name: str) -> None:
    key = CASES["keys"][name]
    assert _dpop.thumbprint_input(key["jwk"]) == key["thumbprint_input"]
    assert _dpop.thumbprint(key["jwk"]) == key["jkt"]


@pytest.mark.parametrize("case", CASES["thumbprint_cases"], ids=[c["name"] for c in CASES["thumbprint_cases"]])
def test_thumbprint_vectors(case: dict[str, Any]) -> None:
    assert _dpop.thumbprint(case["jwk"]) == case["jkt"]


@pytest.mark.parametrize("jwk", [{"kty": "RSA", "n": "x", "e": "AQAB"}, {"kty": "EC", "crv": "P-256", "x": "a"}, {}])
def test_a_key_the_thumbprint_does_not_know_is_refused(jwk: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="thumbprint"):
        _dpop.thumbprint(jwk)


def test_the_sdk_key_thumbprint_is_rfc_7638() -> None:
    key = _dpop.DpopKey.generate()
    assert key.jkt == jkt(key.jwk)
    assert set(key.jwk) == {"kty", "crv", "x", "y"}


# --- htu ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("case", CASES["htu_cases"], ids=[c["input"] for c in CASES["htu_cases"]])
def test_htu_normaliser_vectors(case: dict[str, Any]) -> None:
    if "normalised" in case:
        assert _dpop.normalise_htu(case["input"]) == case["normalised"]
        # Normalising is idempotent.
        assert _dpop.normalise_htu(case["normalised"]) == case["normalised"]
    else:
        with pytest.raises(_dpop.HtuError) as err:
            _dpop.normalise_htu(case["input"])
        assert err.value.code == case["error"]


# --- proof shapes ------------------------------------------------------------------------------


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _auth_for(case: dict[str, Any], tmp_path: Any, clock: Clock) -> WorkloadAuth:
    return WorkloadAuth(
        source="file",
        token_file=token_file(tmp_path, clock),
        dpop=True,
        gateway_url=_origin(case["url"]),
        public_url=case["public_url"],
    )


@pytest.mark.parametrize("case", SHAPES, ids=[c["name"] for c in SHAPES])
def test_proof_shape(case: dict[str, Any], tmp_path: Any, clock: Clock) -> None:
    auth = _auth_for(case, tmp_path, clock)
    prover = auth._prover
    assert prover is not None
    if case["cached_nonce"] is not None:
        nonce_url = _origin(case["url"]) + (EXCHANGE_PATH if case["audience"] == "token" else "/v1/x")
        assert auth.observe(nonce_url, 200, {"DPoP-Nonce": case["cached_nonce"]}) is False
    assert prover.audience(case["url"]) == case["audience"]
    proofs = [prover.proof(case["method"], case["url"], access_token=case["access_token"]) for _ in range(3)]
    expect = case["expect"]
    jtis = set()
    for proof in proofs:
        header, payload = verify(proof)
        assert header["typ"] == expect["header"]["typ"]
        assert header["alg"] == expect["header"]["alg"]
        assert sorted(header) == expect["header"]["members"]
        assert sorted(header["jwk"]) == expect["header"]["jwk_members"]
        assert sorted(payload) == expect["payload"]["members"]
        for member in ("htm", "htu", "ath", "nonce"):
            if member in expect["payload"]:
                assert payload[member] == expect["payload"][member], member
        assert payload["iat"] == int(clock.now)
        assert isinstance(payload["iat"], int)
        lo, hi = expect["jti"]["min_chars"], expect["jti"]["max_chars"]
        assert lo <= len(payload["jti"]) <= hi
        jtis.add(payload["jti"])
    assert len(jtis) == len(proofs), "a new jti for every proof"


def test_a_thousand_proofs_never_repeat_a_jti(tmp_path: Any, clock: Clock) -> None:
    auth = _auth_for(SHAPES[0], tmp_path, clock)
    assert auth._prover is not None
    seen = {decode(auth._prover.proof("POST", SHAPES[0]["url"], access_token="t"))[1]["jti"] for _ in range(1000)}
    assert len(seen) == 1000


# --- the nonce dialogue ------------------------------------------------------------------------


class Script:
    """A route that plays a case's recorded answers in order and records each proof."""

    def __init__(self, answers: list[dict[str, Any]], clock: Clock) -> None:
        self.answers = list(answers)
        self.clock = clock
        self.proofs: list[dict[str, Any]] = []
        self.calls = 0

    def __call__(self, r: Recorded) -> Reply:
        self.calls += 1
        proof = r.headers["DPoP"]
        _header, payload = verify(proof)
        self.proofs.append({"payload": payload, "jwk": _header["jwk"], "body": r.body})
        if not self.answers:
            return 500, {}, b'{"error": "no more answers: the SDK sent a request too many"}'
        answer = self.answers.pop(0)
        body = dict(answer["body"])
        if answer["status"] == 200 and r.path == EXCHANGE_PATH:
            body = {
                "access_token": make_jwt(
                    {"sub": "agent-1", "exp": int(self.clock.now) + 900, "cnf": {"jkt": jkt(_header["jwk"])}}
                ),
                "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
                "token_type": "DPoP",
                "expires_in": 900,
            }
        headers = {"Content-Type": "application/json", **answer["headers"]}
        return answer["status"], headers, json.dumps(body).encode()


def _bound_exchange(clock: Clock) -> Any:
    """An exchange that always issues a bound token and sends no DPoP-Nonce (the case sets the cache)."""

    def reply(r: Recorded) -> Reply:
        header, _payload = verify(r.headers["DPoP"])
        token = make_jwt({"sub": "agent-1", "exp": int(clock.now) + 900, "cnf": {"jkt": jkt(header["jwk"])}})
        body = {"access_token": token, "token_type": "DPoP", "expires_in": 900}
        return 200, {"Content-Type": "application/json"}, json.dumps(body).encode()

    return reply


def _seed(auth: WorkloadAuth, gateway: str, cached: list[dict[str, Any]]) -> None:
    for entry in cached:
        if entry["nonce"] is not None:
            path = EXCHANGE_PATH if entry["audience"] == "token" else "/v1/seed"
            auth.observe(gateway + path, 200, {"DPoP-Nonce": entry["nonce"]})


def _cached(auth: WorkloadAuth, gateway: str) -> list[dict[str, Any]]:
    assert auth._prover is not None
    return [
        {"audience": "token", "nonce": auth._prover.cached_nonce(gateway + EXCHANGE_PATH)},
        {"audience": "resource", "nonce": auth._prover.cached_nonce(gateway + "/v1/seed")},
    ]


def _send(how: str, auth: WorkloadAuth, method: str, url: str) -> int:
    if how == "httpx":
        with httpx.Client(auth=auth.httpx_auth()) as client:
            return client.request(method, url, content=b'{"model": "m"}').status_code
    if how == "requests":
        with requests.Session() as session:
            session.auth = auth.requests_auth()
            return session.request(method, url, data=b'{"model": "m"}').status_code
    if how == "token":
        auth.token()
        return 200
    raise AssertionError(how)


def _ways(case: dict[str, Any]) -> list[str]:
    return ["token"] if urlsplit(case["request"]["url"]).path == EXCHANGE_PATH else ["httpx", "requests"]


DIALOGUE_RUNS = [(c, how) for c in DIALOGUES for how in _ways(c)]


@pytest.mark.parametrize(("case", "how"), DIALOGUE_RUNS, ids=[f"{c['name']} [{h}]" for c, h in DIALOGUE_RUNS])
def test_nonce_dialogue(case: dict[str, Any], how: str, server: FakeServer, tmp_path: Any, clock: Clock) -> None:
    path = urlsplit(case["request"]["url"]).path
    method = case["request"]["method"]
    script = Script(case["answers"], clock)
    auth = WorkloadAuth(source="file", token_file=token_file(tmp_path, clock), dpop=True, gateway_url=server.url)
    if how == "token":
        _seed(auth, server.url, case["cached_nonces"])
        server.route(method, path, script)
    else:
        server.route("POST", EXCHANGE_PATH, _bound_exchange(clock))
        auth.token()
        _seed(auth, server.url, case["cached_nonces"])
        server.route(method, path, script)
    expect = case["expect"]
    if expect["error"] is None:
        assert _send(how, auth, method, server.url + path) == 200
    else:
        with pytest.raises(WorkloadTokenError) as err:
            _send(how, auth, method, server.url + path)
        assert type(err.value).__name__ == expect["error"]["type"]
        assert err.value.error == expect["error"]["code"]
        assert err.value.brutor_code == expect["error"]["reason"]
        for proof in script.proofs:
            assert json.dumps(proof["payload"]) not in str(err.value)
    assert script.calls == expect["requests"]
    assert [p["payload"].get("nonce") for p in script.proofs] == expect["proof_nonces"]
    if expect["new_jti_on_retry"]:
        assert script.proofs[0]["payload"]["jti"] != script.proofs[1]["payload"]["jti"]
        # The same key signs the retry, and the same body is sent again.
        assert script.proofs[0]["jwk"] == script.proofs[1]["jwk"]
        assert script.proofs[0]["body"] == script.proofs[1]["body"]
    assert _cached(auth, server.url) == expect["cached_nonces_after"]


def test_the_dialogue_rows_cover_the_three_rules() -> None:
    names = " ".join(c["name"] for c in DIALOGUES)
    assert "400 use_dpop_nonce" in names
    assert "401 use_dpop_nonce" in names
    assert "second use_dpop_nonce" in names
    assert "replaces the cached nonce of its audience only" in names


def test_iat_is_the_wall_clock_in_whole_seconds(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    # Without the test clock: iat is the real time, an integer.
    path = tmp_path / "t"
    path.write_text(make_jwt({"sub": "w", "exp": int(time.time()) + 600}))
    auth = WorkloadAuth(source="file", token_file=str(path), dpop=True, gateway_url="https://gw.example.com")
    assert auth._prover is not None
    before = int(time.time())
    iat = decode(auth._prover.proof("GET", "https://gw.example.com/v1/x", access_token="t"))[1]["iat"]
    assert before <= iat <= int(time.time())
