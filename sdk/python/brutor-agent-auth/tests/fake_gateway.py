# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A gateway that speaks DPoP (RFC 9449) as the real one does, on the local fake server.

It verifies every proof the SDK sends (the signature with the header's key,
``typ``, ``alg``, ``htm``, ``htu`` against the public URL, ``iat``, ``ath``,
the key's thumbprint against the token's ``cnf.jkt``, ``jti`` reuse) and plays
the server nonce dialogue: a proof without the current nonce of its audience
is answered ``use_dpop_nonce`` (400 with a JSON ``error`` at the token
exchange, 401 with ``WWW-Authenticate: DPoP error="use_dpop_nonce"`` on a
governed route), every answer carries ``DPoP-Nonce``.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from conftest import Clock, FakeServer, Recorded, Reply, b64url, b64url_decode, make_jwt

EXCHANGE_PATH = "/v1/auth/token"
RESOURCE_PATHS = ("/v1/chat/completions", "/v1/proxy/llm/models", "/v1/upload")
WWW_NONCE = 'DPoP error="use_dpop_nonce", error_description="{reason}", algs="ES256 EdDSA"'


def decode(proof: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """The header and payload of a compact JWS, unverified."""
    head, body, _sig = proof.split(".")
    return json.loads(b64url_decode(head)), json.loads(b64url_decode(body))


def verify(proof: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """The header and payload of an ES256 proof whose signature verifies with its own ``jwk``."""
    head_b64, body_b64, sig_b64 = proof.split(".")
    header, payload = decode(proof)
    assert header["typ"] == "dpop+jwt"
    assert header["alg"] == "ES256"
    jwk = header["jwk"]
    assert set(jwk) == {"kty", "crv", "x", "y"}, "a public key only"
    public = ec.EllipticCurvePublicNumbers(
        int.from_bytes(b64url_decode(jwk["x"]), "big"),
        int.from_bytes(b64url_decode(jwk["y"]), "big"),
        ec.SECP256R1(),
    ).public_key()
    raw = b64url_decode(sig_b64)
    assert len(raw) == 64, "ES256 signatures are r || s, 32 bytes each"
    der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
    public.verify(der, f"{head_b64}.{body_b64}".encode("ascii"), ec.ECDSA(hashes.SHA256()))
    return header, payload


def jkt(jwk: dict[str, Any]) -> str:
    """RFC 7638: SHA-256 of the required members, sorted, no white space."""
    required = {"EC": ("crv", "kty", "x", "y"), "OKP": ("crv", "kty", "x")}[jwk["kty"]]
    canonical = json.dumps({k: jwk[k] for k in required}, separators=(",", ":"), sort_keys=True)
    return b64url(hashlib.sha256(canonical.encode("utf-8")).digest())


def ath(token: str) -> str:
    return b64url(hashlib.sha256(token.encode("ascii")).digest())


@dataclass
class Gateway:
    """The DPoP side of the gateway. ``nonces`` are the current nonce of each audience."""

    server: FakeServer
    clock: Clock
    public_url: str = "https://gw.example.com"
    nonces: dict[str, str] = field(default_factory=lambda: {"token": "n1.token-0", "resource": "n1.resource-0"})
    # When set, an audience's nonce changes before every request is judged: every proof is then challenged.
    rotate_every_answer: dict[str, bool] = field(default_factory=lambda: {"token": False, "resource": False})
    seen_jti: set[str] = field(default_factory=set)
    proofs: list[dict[str, Any]] = field(default_factory=list)
    issued: list[str] = field(default_factory=list)
    token_type: str = "DPoP"
    bind: bool = True
    counter: int = 0

    def __post_init__(self) -> None:
        self.server.route("POST", EXCHANGE_PATH, self._exchange)
        for path in RESOURCE_PATHS:
            for method in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                self.server.route(method, path, self._resource)

    def rotate(self, audience: str) -> str:
        self.counter += 1
        self.nonces[audience] = f"n1.{audience}-{self.counter}"
        return self.nonces[audience]

    def _after(self, audience: str) -> dict[str, str]:
        return {"DPoP-Nonce": self.nonces[audience]}

    def _check(self, r: Recorded, audience: str, token: str | None) -> tuple[str | None, dict[str, Any]]:
        """None and the proof's facts when it verifies; else the refusal's reason."""
        if self.rotate_every_answer[audience]:
            self.rotate(audience)
        fields = r.headers.get_all("DPoP") or []
        if len(fields) != 1:
            return "dpop_proof_missing" if not fields else "dpop_proof_multiple", {}
        header, payload = verify(fields[0])
        facts = {"header": header, "payload": payload, "audience": audience, "path": r.path, "method": r.method}
        self.proofs.append(facts)
        nonce = payload.get("nonce")
        checks = [
            (payload["htm"] != r.method, "dpop_htm"),
            (payload["htu"] != self.public_url + r.path, "dpop_htu"),
            (abs(self.clock.now - payload["iat"]) > 60, "dpop_iat"),
            (nonce is None, "use_dpop_nonce:dpop_nonce_missing"),
            (nonce != self.nonces[audience], "use_dpop_nonce:dpop_nonce_stale"),
        ]
        if token is not None:
            claims = json.loads(b64url_decode(token.split(".")[1]))
            checks += [
                (payload.get("ath") != ath(token), "dpop_ath"),
                (claims["cnf"]["jkt"] != jkt(header["jwk"]), "dpop_key_mismatch"),
            ]
        elif "ath" in payload:
            facts["ath_at_exchange"] = True
        checks.append((payload["jti"] in self.seen_jti, "dpop_replayed"))
        for failed, reason in checks:
            if failed:
                return reason, facts
        self.seen_jti.add(payload["jti"])
        return None, facts

    def _exchange(self, r: Recorded) -> Reply:
        reason, facts = self._check(r, "token", None)
        headers = {"Content-Type": "application/json", "Cache-Control": "no-store"}
        if reason is not None:
            if reason.startswith("use_dpop_nonce:"):
                code = reason.split(":", 1)[1]
                error = "use_dpop_nonce"
            else:
                code, error = reason, "invalid_dpop_proof"
            body = {"error": error, "error_description": f"{error}: {code}: refused.", "brutor_code": code}
            return 400, {**headers, **self._after("token")}, json.dumps(body).encode()
        claims: dict[str, Any] = {"sub": "agent-1", "exp": int(self.clock.now) + 900, "jti": f"t{len(self.issued)}"}
        if self.bind:
            claims["cnf"] = {"jkt": jkt(facts["header"]["jwk"])}
        token = make_jwt(claims)
        self.issued.append(token)
        body = {
            "access_token": token,
            "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "token_type": self.token_type,
            "expires_in": 900,
        }
        return 200, {**headers, **self._after("token")}, json.dumps(body).encode()

    def _resource(self, r: Recorded) -> Reply:
        authorization = r.headers.get("Authorization", "")
        scheme, _, token = authorization.partition(" ")
        if scheme != "DPoP" or token not in self.issued:
            return 401, {"WWW-Authenticate": 'DPoP algs="ES256 EdDSA", error="invalid_token"'}, b"{}"
        reason, _facts = self._check(r, "resource", token)
        if reason is None:
            body = {"ok": True, "path": r.path, "body": r.body.decode("utf-8", "replace")}
            return 200, {"Content-Type": "application/json", **self._after("resource")}, json.dumps(body).encode()
        if reason.startswith("use_dpop_nonce:"):
            code = reason.split(":", 1)[1]
            www = WWW_NONCE.format(reason=code)
            body = {"code": "use_dpop_nonce", "reason": code}
        else:
            code = reason
            www = f'DPoP algs="ES256 EdDSA", error="invalid_dpop_proof", error_description="{code}"'
            body = {"code": "invalid_dpop_proof", "reason": code}
        headers = {"Content-Type": "application/json", "WWW-Authenticate": www, **self._after("resource")}
        return 401, headers, json.dumps(body).encode()

    def answered(self, path: str) -> list[Recorded]:
        return self.server.to(path)


def token_file(tmp_path: Any, clock: Clock) -> str:
    """A projected token file holding a workload JWT valid for ten minutes."""
    path = tmp_path / "workload-token"
    path.write_text(make_jwt({"sub": "system:serviceaccount:agents:screener", "exp": int(clock.now) + 600}))
    return str(path)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")
