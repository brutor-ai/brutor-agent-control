# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The Admin Console's browser session, over HTTP.

A sign-in from a browser page (a request with `Origin`) is answered with an
HttpOnly, Secure, SameSite=Strict `__Host-` cookie and a body that carries no
token at all; a sign-in without `Origin` (a script) still gets its token in
the body and no cookie. A write authenticated by the cookie needs a listed
origin and the session's CSRF token; a bearer header needs neither. The
second factor's short-lived token travels in a cookie of its own for a
browser.
"""

import re

import pytest
from fastapi.testclient import TestClient

from app.api.v1.endpoints.admin.mfa import create_2fa_login_router, create_mfa_router
from app.api.v1.endpoints.auth.session import create_admin_session_router
from app.core.admin_user import browser_session
from tests.admin_endpoint_harness import PASSWORD, build_admin_harness
from tests.totp_codes import next_code, totp_steps  # noqa: F401 (totp_steps: an autouse fixture)

CONSOLE = "https://admin.suite.test"
STRANGER = "https://evil.suite.test"
LOGIN = "/v1/admin/users/tenant/login"
CREDENTIALS = {"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1"}
JWT = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")


@pytest.fixture
def harness(monkeypatch):
    monkeypatch.setenv("BRUTOR_CORS_ORIGINS", CONSOLE)
    h = build_admin_harness([create_mfa_router(), create_2fa_login_router(), create_admin_session_router()])
    yield h
    h.close()


def browser(h) -> TestClient:
    """A client that keeps Secure cookies (an https base) and sends the console's Origin."""
    return TestClient(h.app, base_url="https://testserver", headers={"Origin": CONSOLE})


def set_cookies(response):
    return [value for key, value in response.headers.multi_items() if key.lower() == "set-cookie"]


def cookie_named(response, name):
    found = [c for c in set_cookies(response) if c.startswith(name + "=")]
    assert len(found) == 1, set_cookies(response)
    return found[0]


def attributes(cookie):
    parts = [p.strip() for p in cookie.split(";")]
    return {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else True) for p in parts[1:]}


def sign_in(client):
    r = client.post(LOGIN, json=CREDENTIALS)
    assert r.status_code == 200, r.text
    return r


# --- delivery -------------------------------------------------------------------------


def test_a_script_signs_in_with_the_token_in_the_body_and_no_cookie(harness):
    r = harness.client.post(LOGIN, json=CREDENTIALS)
    assert r.status_code == 200
    assert r.json()["access_token"]
    assert set_cookies(r) == []


def test_a_browser_gets_an_httponly_strict_host_cookie_and_no_token(harness):
    r = sign_in(browser(harness))
    body = r.json()
    assert "access_token" not in body and "token" not in body and "temp_token" not in body
    assert not JWT.search(r.text), "no token in a browser's answer"
    assert body["csrf_token"] and body["session_expires_at"]
    assert body["admin_type"] == "tenant" and body["tenant_id"] == "t1"
    cookie = cookie_named(r, browser_session.SESSION_COOKIE)
    attrs = attributes(cookie)
    assert attrs.get("httponly") is True and attrs.get("secure") is True
    assert attrs.get("samesite", "").lower() == "strict"
    assert attrs.get("path") == "/" and "domain" not in attrs
    assert 0 < int(attrs["max-age"]) <= 24 * 3600
    assert browser_session.SESSION_COOKIE.startswith("__Host-")


#: The largest cookie a browser keeps: name and value together, in bytes
#: (RFC 6265bis section 5.6, step 4; Chrome, Firefox and Safari drop a larger
#: one without a word, and the sign-in then "succeeds" with no session).
COOKIE_NAME_AND_VALUE_LIMIT = 4096
#: The largest attribute value a browser keeps (RFC 6265bis section 5.6).
COOKIE_ATTRIBUTE_LIMIT = 1024


def test_the_session_cookie_fits_a_browser_for_an_admin_holding_every_permission(harness):
    """The harness's administrator holds every registered permission: the
    largest session any role can make. 0.11.33 put the permission list in
    the token, made a 4.6 kB cookie, and every browser dropped it."""
    r = sign_in(browser(harness))
    cookie = cookie_named(r, browser_session.SESSION_COOKIE)
    name_and_value = cookie.split(";", 1)[0]
    assert len(name_and_value.encode()) - 1 <= COOKIE_NAME_AND_VALUE_LIMIT, len(name_and_value)
    for name, value in attributes(cookie).items():
        assert value is True or len(str(value).encode()) <= COOKIE_ATTRIBUTE_LIMIT, name


def test_the_session_token_carries_no_permission_list(harness):
    """What an administrator may do is read from the database on every
    request; a list in the token would only grow the cookie with every
    permission the product adds."""
    token = harness.client.post(LOGIN, json=CREDENTIALS).json()["access_token"]
    claims = browser_session._unverified_claims(token)
    assert "permissions" not in claims
    assert {"typ", "user_id", "admin_type", "tenant_id", "jti"} <= set(claims)


def test_a_session_cookie_a_browser_would_drop_is_never_sent(monkeypatch):
    """Should a token ever outgrow a cookie, the sign-in fails loudly (500
    `session_cookie_too_large`) instead of "succeeding" into a cookie the
    browser throws away."""
    from starlette.responses import Response

    from app.core.refusal import Refusal

    with pytest.raises(Refusal) as refused:
        browser_session._set(Response(), browser_session.SESSION_COOKIE, "x" * 4100, 60)
    assert refused.value.status_code == 500
    assert "session_cookie_too_large" in str(refused.value.detail)


def test_a_browser_sign_in_from_an_unlisted_origin_is_refused_without_a_cookie(harness):
    client = TestClient(harness.app, base_url="https://testserver", headers={"Origin": STRANGER})
    r = client.post(LOGIN, json=CREDENTIALS)
    assert r.status_code == 403
    assert r.json()["detail"]["code"] == "origin_not_allowed"
    assert set_cookies(r) == []


# --- reading and writing with the cookie ----------------------------------------------


def test_the_cookie_reads_without_a_csrf_token(harness):
    client = browser(harness)
    sign_in(client)
    assert client.get("/v1/admin/users/me").status_code == 200


def test_the_session_route_gives_the_csrf_token_and_the_expiry(harness):
    client = browser(harness)
    body = sign_in(client).json()
    r = client.get("/v1/admin/session")
    assert r.status_code == 200, r.text
    assert r.json()["csrf_token"] == body["csrf_token"]
    assert r.json()["expires_at"] == body["session_expires_at"]
    assert r.json()["admin_type"] == "tenant" and r.json()["tenant_id"] == "t1"
    assert not JWT.search(r.text)


def test_the_session_route_is_401_without_a_session(harness):
    r = browser(harness).get("/v1/admin/session")
    assert r.status_code == 401 and r.json()["detail"]["code"] == "session_required"


def test_a_write_with_the_cookie_needs_the_csrf_token(harness):
    client = browser(harness)
    sign_in(client)
    r = client.post("/v1/admin/users/logout")
    assert r.status_code == 403 and r.json()["detail"]["code"] == "csrf_failed"
    r = client.post("/v1/admin/users/logout", headers={"X-CSRF-Token": "not-the-token"})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "csrf_failed"
    # The session is still open: the refused writes did nothing.
    assert client.get("/v1/admin/users/me").status_code == 200


def test_a_write_with_the_cookie_needs_a_listed_origin_even_with_the_token(harness):
    client = browser(harness)
    token = sign_in(client).json()["csrf_token"]
    r = client.post("/v1/admin/users/logout", headers={"X-CSRF-Token": token, "Origin": STRANGER})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "csrf_failed"


def test_a_csrf_token_of_another_session_is_refused(harness):
    first = browser(harness)
    other = browser(harness)
    sign_in(first)
    token_of_other = sign_in(other).json()["csrf_token"]
    r = first.post("/v1/admin/users/logout", headers={"X-CSRF-Token": token_of_other})
    assert r.status_code == 403


def test_the_csrf_token_is_a_keyring_mac_of_the_session_id(harness):
    """The token names the version of the `session-csrf` key it was made
    under and is that key's HMAC-SHA256 of the session's id; nothing of it
    comes from `JWT_SECRET`."""
    import base64
    import hashlib
    import hmac

    from app.env_vars import ENCRYPTION_KEY
    from app.services.keyring.purpose import Purpose
    from app.services.keyring.runtime import now, runtime

    client = browser(harness)
    body = sign_in(client).json()
    kid, _, mac = body["csrf_token"].partition(".")
    ring = runtime().keyring(ENCRYPTION_KEY.exact().encode(), sealing=False)
    key = ring.derive(Purpose.SESSION_CSRF, b"admin-console", now())
    assert kid == key.kid
    jti = browser_session._unverified_claims(client.cookies.get(browser_session.SESSION_COOKIE))["jti"]
    expected = base64.urlsafe_b64encode(hmac.new(key.key, jti.encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    assert mac == expected


def test_a_csrf_token_under_a_key_id_the_keyring_does_not_have_is_refused(harness):
    client = browser(harness)
    token = sign_in(client).json()["csrf_token"]
    _, _, mac = token.partition(".")
    r = client.post("/v1/admin/users/logout", headers={"X-CSRF-Token": f"kr-000000000000.{mac}"})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "csrf_failed"
    r = client.post("/v1/admin/users/logout", headers={"X-CSRF-Token": mac})
    assert r.status_code == 403 and r.json()["detail"]["code"] == "csrf_failed"


def test_sign_out_with_the_cookie_ends_the_session_and_expires_the_cookie(harness):
    client = browser(harness)
    token = sign_in(client).json()["csrf_token"]
    r = client.post("/v1/admin/users/logout", headers={"X-CSRF-Token": token})
    assert r.status_code == 200, r.text
    assert attributes(cookie_named(r, browser_session.SESSION_COOKIE)).get("max-age") == "0"
    assert client.get("/v1/admin/users/me").status_code == 401


def test_a_dead_session_cookie_is_answered_401_and_expired(harness):
    r = browser(harness).get("/v1/admin/users/me", headers={"Cookie": f"{browser_session.SESSION_COOKIE}=not.a.token"})
    assert r.status_code == 401 and r.json()["detail"]["code"] == "session_ended"
    assert attributes(cookie_named(r, browser_session.SESSION_COOKIE)).get("max-age") == "0"


def test_a_bearer_header_wins_over_the_cookie_and_needs_no_csrf_token(harness):
    token = harness.client.post(LOGIN, json=CREDENTIALS).json()["access_token"]
    client = browser(harness)
    both = {"Authorization": f"Bearer {token}", "Cookie": f"{browser_session.SESSION_COOKIE}=not.a.token"}
    r = client.get("/v1/admin/session", headers=both)
    assert r.status_code == 200 and r.json()["csrf_token"] is None
    r = client.post("/v1/admin/users/logout", headers=both)
    assert r.status_code == 200


# --- the second factor ----------------------------------------------------------------


def _enrol(harness) -> str:
    token = harness.client.post(LOGIN, json=CREDENTIALS).json()["access_token"]
    bearer = {"Authorization": f"Bearer {token}"}
    secret = harness.client.post("/v1/admin/users/me/2fa/setup", headers=bearer, json={"current_password": PASSWORD}).json()["secret"]
    r = harness.client.post("/v1/admin/users/me/2fa/verify", headers=bearer, json={"code": next_code(secret)})
    assert r.status_code == 200, r.text
    return secret


def test_a_browser_second_factor_travels_in_its_own_cookie(harness):
    secret = _enrol(harness)
    client = browser(harness)
    r = client.post(LOGIN, json=CREDENTIALS)
    assert r.status_code == 200 and r.json()["requires_2fa"] is True
    assert "temp_token" not in r.json() and not JWT.search(r.text)
    attrs = attributes(cookie_named(r, browser_session.CHALLENGE_COOKIE))
    assert attrs.get("httponly") is True and attrs.get("samesite", "").lower() == "strict"
    assert 0 < int(attrs["max-age"]) <= 15 * 60

    r = client.post("/v1/admin/users/login/2fa", json={"code": next_code(secret)})
    assert r.status_code == 200, r.text
    assert "token" not in r.json() and not JWT.search(r.text) and r.json()["csrf_token"]
    cookie_named(r, browser_session.SESSION_COOKIE)
    assert attributes(cookie_named(r, browser_session.CHALLENGE_COOKIE)).get("max-age") == "0"
    assert client.get("/v1/admin/users/me").status_code == 200


def test_a_browser_second_step_without_its_cookie_is_401(harness):
    secret = _enrol(harness)
    r = browser(harness).post(
        "/v1/admin/users/login/2fa", json={"code": next_code(secret), "temp_token": "ignored"}
    )
    assert r.status_code == 401


def test_a_script_second_factor_still_takes_the_token_in_the_body(harness):
    secret = _enrol(harness)
    r = harness.client.post(LOGIN, json=CREDENTIALS)
    temp = r.json()["temp_token"]
    r = harness.client.post("/v1/admin/users/login/2fa", json={"temp_token": temp, "code": next_code(secret)})
    assert r.status_code == 200 and r.json()["token"]
    assert set_cookies(r) == []


def test_a_browser_enrolment_at_sign_in_reads_its_cookie_and_ends_in_a_session(harness):
    from app.database.models.tenant import Tenant

    harness.seed(lambda s: s.query(Tenant).filter(Tenant.id == "t1").update({"mfa_policy": "required_admins"}))
    client = browser(harness)
    r = client.post(LOGIN, json=CREDENTIALS)
    assert r.status_code == 200 and r.json()["requires_2fa_enrollment"] is True
    assert "temp_token" not in r.json() and not JWT.search(r.text)
    cookie_named(r, browser_session.CHALLENGE_COOKIE)

    r = client.post("/v1/admin/users/login/2fa/enroll/setup", json={})
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    r = client.post("/v1/admin/users/login/2fa/enroll/verify", json={"code": next_code(secret)})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["recovery_codes"] and body["csrf_token"]
    assert "access_token" not in body and not JWT.search(r.text)
    cookie_named(r, browser_session.SESSION_COOKIE)
    assert client.get("/v1/admin/users/me").status_code == 200


# --- a console on plain-HTTP loopback (the package's http://localhost:3002) -------------

LOCAL_CONSOLE = "http://localhost:3002"


@pytest.fixture
def local(monkeypatch):
    monkeypatch.setenv("BRUTOR_CORS_ORIGINS", f"{CONSOLE},{LOCAL_CONSOLE}")
    h = build_admin_harness([create_mfa_router(), create_2fa_login_router(), create_admin_session_router()])
    yield h
    h.close()


def local_browser(h, origin=LOCAL_CONSOLE) -> TestClient:
    """A browser on plain HTTP: it keeps no Secure cookie (Safari before 27 on http://localhost)."""
    return TestClient(h.app, base_url="http://testserver", headers={"Origin": origin})


@pytest.mark.parametrize(
    "origin, loopback",
    [
        ("http://localhost:3002", True),
        ("http://LOCALHOST:3002", True),
        ("http://admin.localhost:3002", True),
        ("http://127.0.0.1:3002", True),
        ("http://127.8.9.10", True),
        ("http://[::1]:3002", True),
        ("https://localhost:3002", False),
        ("http://localhost.example.com:3002", False),
        ("http://192.168.1.20:3002", False),
        ("http://admin.example.com", False),
        ("", False),
        ("null", False),
    ],
)
def test_which_origins_are_plain_http_loopback(origin, loopback):
    assert browser_session.is_loopback_http(origin) is loopback


def test_a_loopback_console_gets_a_session_cookie_without_secure_that_a_plain_http_browser_keeps(local):
    client = local_browser(local)
    r = sign_in(client)
    cookie = cookie_named(r, browser_session.LOOPBACK_SESSION_COOKIE)
    attrs = attributes(cookie)
    assert "secure" not in attrs
    assert attrs.get("httponly") is True and attrs.get("samesite", "").lower() == "strict"
    assert attrs.get("path") == "/" and "domain" not in attrs
    assert not any(c.startswith("__Host-brutor_admin_session=") for c in set_cookies(r))
    assert len(cookie.split(";", 1)[0]) - 1 <= COOKIE_NAME_AND_VALUE_LIMIT
    # The browser sends it back: the session holds, and a write needs the CSRF token.
    session = client.get("/v1/admin/session")
    assert session.status_code == 200 and session.json()["csrf_token"] == r.json()["csrf_token"]
    assert client.post("/v1/admin/users/logout").status_code == 403
    out = client.post("/v1/admin/users/logout", headers={"X-CSRF-Token": r.json()["csrf_token"]})
    assert out.status_code == 200
    assert attributes(cookie_named(out, browser_session.LOOPBACK_SESSION_COOKIE)).get("max-age") == "0"
    assert client.get("/v1/admin/session").status_code == 401


def test_an_https_console_still_gets_the_secure_host_cookie(local):
    r = sign_in(browser(local))
    assert attributes(cookie_named(r, browser_session.SESSION_COOKIE)).get("secure") is True
    assert not any(c.startswith(browser_session.LOOPBACK_SESSION_COOKIE + "=") for c in set_cookies(r))


def test_the_loopback_cookie_counts_only_from_a_listed_loopback_origin(local):
    """A cookie without `Secure` is accepted only where it is issued: from
    the https console, from an unlisted loopback origin, or with no Origin at
    all, the loopback name is no credential."""
    client = local_browser(local)
    sign_in(client)
    kept = client.cookies.get(browser_session.LOOPBACK_SESSION_COOKIE)
    assert kept
    jar = {"Cookie": f"{browser_session.LOOPBACK_SESSION_COOKIE}={kept}"}
    for origin in (CONSOLE, "http://localhost:4000"):
        r = TestClient(local.app, base_url="http://testserver").get(
            "/v1/admin/session", headers={**jar, "Origin": origin}
        )
        assert r.status_code == 401, origin
    r = TestClient(local.app, base_url="http://testserver").get("/v1/admin/session", headers=jar)
    assert r.status_code == 401


def test_a_dead_loopback_cookie_is_answered_401_and_that_cookie_expired(local):
    r = local_browser(local).get(
        "/v1/admin/users/me", headers={"Cookie": f"{browser_session.LOOPBACK_SESSION_COOKIE}=not.a.token"}
    )
    assert r.status_code == 401 and r.json()["detail"]["code"] == "session_ended"
    attrs = attributes(cookie_named(r, browser_session.LOOPBACK_SESSION_COOKIE))
    assert attrs.get("max-age") == "0" and "secure" not in attrs


def test_a_loopback_second_factor_travels_in_the_loopback_challenge_cookie(local):
    secret = _enrol(local)
    client = local_browser(local)
    r = client.post(LOGIN, json=CREDENTIALS)
    assert r.status_code == 200 and r.json()["requires_2fa"] is True
    assert "secure" not in attributes(cookie_named(r, browser_session.LOOPBACK_CHALLENGE_COOKIE))
    r = client.post("/v1/admin/users/login/2fa", json={"code": next_code(secret)})
    assert r.status_code == 200, r.text
    cookie_named(r, browser_session.LOOPBACK_SESSION_COOKIE)
    assert client.get("/v1/admin/users/me").status_code == 200
