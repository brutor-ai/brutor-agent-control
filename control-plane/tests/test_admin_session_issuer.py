# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
An administrator's session is an ES256 token of the `admin-session` issuer,
shaped exactly as the Core Gateway verifies it:

* JOSE header: `alg` ES256, `kid` (the issuer's key that signs now), `typ`
  `brutor-admin+jwt`, and no other member;
* claims: `iss` `urn:brutor:control-plane:admin-session`; `aud` an array that
  names the control plane and the Core Gateway; integer `iat` and `exp`,
  eight hours apart; `jti` (the session row); payload `typ` `admin`; no
  `type` claim.

The control plane verifies its sessions with the issuer's keys and nothing
else: a token signed with any shared secret, a token of another issuer, and
a token whose key was retired are refused, by the session check, by the
tenant layer and by the sign-out. `JWT_SECRET` and `JWT_ALGORITHM` are not
the control plane's variables.
"""

from __future__ import annotations

import base64
import json
import os
from datetime import datetime, timedelta, timezone

import jwt
import pytest

from app.composition.principals import PRINCIPALS
from app.core.admin_user.services.unified_auth_service import UnifiedAuthService
from app.services import issuer_keys as ik
from tests.admin_endpoint_harness import build_admin_harness


@pytest.fixture(scope="module")
def h():
    ik.clear_cache()
    harness = build_admin_harness([])
    yield harness
    harness.close()
    ik.clear_cache()


def _header(token: str) -> dict:
    head = token.split(".")[0]
    return json.loads(base64.urlsafe_b64decode(head + "=" * (-len(head) % 4)))


def _signing_kid(h) -> str:
    s = h.Factory()
    try:
        return ik._signing_row(s, ik.ADMIN_SESSION, datetime.now(timezone.utc)).kid
    finally:
        s.close()


def _logins(h):
    yield "tenant", h.headers("t1")["Authorization"].split(" ", 1)[1]
    if PRINCIPALS.has_platform_wide():
        yield "system", h.sys_headers()["Authorization"].split(" ", 1)[1]


def test_a_session_is_an_es256_token_of_the_admin_session_issuer(h):
    for who, token in _logins(h):
        header = _header(token)
        assert header == {"alg": "ES256", "kid": _signing_kid(h), "typ": "brutor-admin+jwt"}, who
        s = h.Factory()
        try:
            claims = ik.verify(s, ik.ADMIN_SESSION, token)
        finally:
            s.close()
        assert claims["iss"] == "urn:brutor:control-plane:admin-session"
        assert claims["aud"] == ["urn:brutor:control-plane", "urn:brutor:core-gateway"]
        assert claims["typ"] == "admin" and "type" not in claims and claims["jti"]
        assert isinstance(claims["iat"], int) and claims["exp"] - claims["iat"] == 8 * 3600
        assert claims["admin_type"] == ("tenant" if who == "tenant" else "system")


def test_the_login_answer_says_how_long_the_session_lives(h):
    r = h.client.post("/v1/admin/users/tenant/login",
                      json={"username": "admin_t1", "password": "Secret123!", "tenant_id": "t1"})
    assert r.status_code == 200 and r.json()["expires_in"] == 8 * 3600


def _forged(h, key, algorithm, **header):
    """The claims of a real session, re-signed with another key."""
    s = h.Factory()
    try:
        claims = ik.verify(s, ik.ADMIN_SESSION, h.headers("t1")["Authorization"].split(" ", 1)[1])
    finally:
        s.close()
    return jwt.encode(claims, key, algorithm=algorithm,
                      headers={"kid": _signing_kid(h), "typ": "brutor-admin+jwt", **header})


@pytest.mark.parametrize("algorithm", ["HS256", "HS384", "HS512"])
def test_a_session_signed_with_a_shared_secret_is_refused_everywhere(h, algorithm):
    forged = _forged(h, os.environ.get("JWT_SECRET", "test-jwt-secret-not-for-production") * 2, algorithm)
    headers = {"Authorization": f"Bearer {forged}"}
    assert h.client.get("/v1/admin/users/me", headers=headers).status_code == 401
    s = h.Factory()
    try:
        assert UnifiedAuthService().verify_token(forged, s) is None
        assert UnifiedAuthService().logout(forged, s) is False
    finally:
        s.close()


def test_a_session_signed_with_a_key_the_issuer_never_had_is_refused(h):
    from cryptography.hazmat.primitives.asymmetric import ec

    forged = _forged(h, ec.generate_private_key(ec.SECP256R1()), "ES256")
    assert h.client.get("/v1/admin/users/me", headers={"Authorization": f"Bearer {forged}"}).status_code == 401


def test_a_sign_in_token_is_no_session(h):
    s = h.Factory()
    try:
        token = ik.sign(s, ik.SIGN_IN, {"typ": "admin", "jti": "x", "user_id": "u", "admin_type": "tenant",
                                        "tenant_id": "t1"}, timedelta(minutes=5))
        assert UnifiedAuthService().verify_token(token, s) is None
    finally:
        s.close()
    assert h.client.get("/v1/admin/users/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_the_tenant_layer_reads_the_tenant_from_a_verified_session_only(h):
    from types import SimpleNamespace

    from starlette.datastructures import Headers

    from app.services.tenant.tenant_service import TenantService

    good = h.headers("t2")["Authorization"]
    forged = "Bearer " + _forged(h, "s" * 64, "HS256")
    s = h.Factory()
    try:
        for header, expected in ((good, ("t2", "jwt")), (forged, (None, None))):
            request = SimpleNamespace(headers=Headers({"Authorization": header}), cookies={}, state=SimpleNamespace())
            assert TenantService.get_tenant_from_request(request, s) == expected
    finally:
        s.close()


def test_a_session_ends_with_its_key(h):
    """A key retired now ends every session it signed (a key that may be
    compromised): stage a successor, then retire the signing key."""
    token = h.headers("t1")["Authorization"]
    assert h.client.get("/v1/admin/users/me", headers={"Authorization": token}).status_code == 200
    s = h.Factory()
    try:
        old = _signing_kid(h)
        ik.stage(s, ik.ADMIN_SESSION, "test")
        s.commit()
        ik.retire(s, ik.ADMIN_SESSION, old)
        s.commit()
    finally:
        s.close()
    ik.clear_cache()
    assert h.client.get("/v1/admin/users/me", headers={"Authorization": token}).status_code == 401
    # Until the successor's activation nothing signs: no session is made.
    r = h.client.post("/v1/admin/users/tenant/login",
                      json={"username": "admin_t2", "password": "Secret123!", "tenant_id": "t2"})
    assert r.status_code == 503 and r.json()["detail"]["code"] == "sign_in_unavailable"


def test_jwt_secret_and_jwt_algorithm_are_not_the_control_planes():
    import importlib

    from app import env_vars

    names = {v.name for v in vars(env_vars).values() if hasattr(v, "name") and hasattr(v, "exact")}
    assert "JWT_SECRET" not in names and "JWT_ALGORITHM" not in names
    with pytest.raises(ImportError):
        importlib.import_module("app.core.jwt_settings")
