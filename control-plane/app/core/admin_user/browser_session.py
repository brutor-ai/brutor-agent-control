# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The Admin Console's browser session: an HttpOnly cookie and a CSRF token.

A browser never holds an administrator's token where a script can read it.

* **Which caller is a browser.** A request that carries an `Origin` header
  comes from a browser page: browsers add it to every cross-origin request and
  to every same-origin request that is not a GET or HEAD, and a page cannot
  remove or forge it. A sign-in from a browser is answered with cookies and a
  body without any token; a sign-in without `Origin` (a script, a CLI) is
  answered with the token in the body, as before, and sets no cookie. A browser
  sign-in from an origin that is not listed in `BRUTOR_CORS_ORIGINS` is refused
  (403 `origin_not_allowed`).
* **Where tenants have an address each** (`app/services/tenant/address.py`),
  the one listed origin is the address's own, whatever the setting says.
* **The session cookie** `__Host-brutor_admin_session` holds the session
  token: `HttpOnly` (no script reads it), `Secure`, `SameSite=Strict`,
  `Path=/`, no `Domain` (the `__Host-` prefix makes the browser enforce the
  last three), and `Max-Age` the token's own lifetime.
* **The second-step cookie** `__Host-brutor_admin_challenge` holds the
  short-lived token a password step hands out when a second factor or an
  enrolment is owed, with the same attributes; the second step reads it from
  there for a browser and from the body for anyone else.
* **A console on plain-HTTP loopback** (`http://localhost`, `*.localhost`,
  `127.0.0.0/8`, `[::1]`: the package's default `http://localhost:3002`) gets
  the same two cookies without `Secure`, and so without the `__Host-` prefix
  that requires it: `brutor_admin_session` and `brutor_admin_challenge`,
  still `HttpOnly`, `SameSite=Strict`, `Path=/`, no `Domain`. Safari before
  27 keeps no `Secure` cookie from an `http://` address, loopback included,
  and there the sign-in would "succeed" into no session. The traffic never
  leaves the machine, so `Secure` protects nothing there. These names are
  read only from a request whose `Origin` is a listed plain-HTTP loopback
  origin; anywhere else only the `__Host-` cookie counts.
* **The size.** A browser keeps a cookie only when its name and value
  together are at most 4096 bytes (RFC 6265bis section 5.6) and drops a
  larger one without a word. The session token therefore carries no
  permission list (the database says what an administrator may do), and a
  cookie that would not fit is never sent: the sign-in is refused 500
  `session_cookie_too_large` instead.
* **CSRF.** A request authenticated by the cookie that is not GET, HEAD or
  OPTIONS must come from a listed origin and carry `X-CSRF-Token`: the
  HMAC-SHA256 of the session's id under the installation keyring's
  `session-csrf` key, prefixed with the key id of the version that made it
  (`<kid>.<mac>`; a token bound to the session, never stored). A version
  keeps verifying the tokens it made for as long as a session lives. The sign-in answer and
  `GET /v1/admin/session` give it to the page, which holds it in memory only.
  `SameSite=Strict` already keeps the cookie off cross-site requests; the
  token and the origin check also stop a sibling host of the same site.
* **Precedence.** An `Authorization: Bearer` header wins over the cookie: a
  page cannot make a browser send a header it does not hold, so such a request
  needs no CSRF token.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional
from urllib.parse import urlsplit

from fastapi import HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from starlette.responses import Response

from app.core.refusal import Refusal
from app.env_vars import ENCRYPTION_KEY
from app.services.tenant import address

SESSION_COOKIE = "__Host-brutor_admin_session"
CHALLENGE_COOKIE = "__Host-brutor_admin_challenge"
#: The same two cookies for a console on plain-HTTP loopback (no `Secure`).
LOOPBACK_SESSION_COOKIE = "brutor_admin_session"
LOOPBACK_CHALLENGE_COOKIE = "brutor_admin_challenge"
#: The largest cookie a browser keeps: name and value, in bytes (RFC 6265bis 5.6).
COOKIE_NAME_AND_VALUE_LIMIT = 4096
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})

#: The body members that carry a token. None of them reaches a browser.
_TOKEN_MEMBERS = ("access_token", "token")
_CHALLENGE_MEMBER = "temp_token"

#: The keyring context of the Admin Console's CSRF key (the Portal's is
#: `portal`: a console token never passes at the Portal).
_CSRF_CONTEXT = b"admin-console"


@dataclass(frozen=True)
class CookieNames:
    """The cookies of one kind of console address, and whether they are `Secure`."""

    session: str
    challenge: str
    secure: bool


#: An https:// console, or any that is not on plain-HTTP loopback.
HOST_COOKIES = CookieNames(SESSION_COOKIE, CHALLENGE_COOKIE, secure=True)
#: A console on plain-HTTP loopback.
LOOPBACK_COOKIES = CookieNames(LOOPBACK_SESSION_COOKIE, LOOPBACK_CHALLENGE_COOKIE, secure=False)


def is_loopback_http(origin: str) -> bool:
    """`origin` is plain HTTP on a loopback host: `localhost` or a name
    under it, an address of 127.0.0.0/8, or `[::1]`."""
    try:
        parts = urlsplit(origin)
        host = (parts.hostname or "").lower()
    except ValueError:
        return False
    if parts.scheme != "http" or not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def cookie_names(request: Request) -> CookieNames:
    """The cookies a browser request is answered and read with: the
    loopback ones for a listed plain-HTTP loopback origin, else the
    `__Host-` ones."""
    origin = request.headers.get("origin") or ""
    if origin_is_listed(request) and is_loopback_http(origin):
        return LOOPBACK_COOKIES
    return HOST_COOKIES


@dataclass(frozen=True)
class Presented:
    """The credential a request presents, and how."""

    token: str
    via: str  # "bearer" or "cookie"
    #: The cookie it came in (a cookie only), so a refusal expires that one.
    cookie: Optional[CookieNames] = None

    @property
    def is_cookie(self) -> bool:
        return self.via == "cookie"


def is_browser(request: Request) -> bool:
    """The request comes from a browser page (it carries `Origin`)."""
    return bool(request.headers.get("origin"))


def origin_is_listed(request: Request) -> bool:
    origin = request.headers.get("origin")
    return bool(origin) and origin in address.origins()


def require_listed_origin(request: Request) -> None:
    """403 `origin_not_allowed` unless the request's `Origin` is listed."""
    if not origin_is_listed(request):
        raise Refusal(
            403,
            "origin_not_allowed",
            "This page's origin may not use the admin API: list it in BRUTOR_CORS_ORIGINS."
            if address.current() is None else "This page is not the one at this address.",
        )


def presented(request: Request) -> Optional[Presented]:
    """The bearer token of the `Authorization` header, else the session
    cookie, else None."""
    header = request.headers.get("authorization") or ""
    scheme, _, value = header.partition(" ")
    if scheme.lower() == "bearer" and value.strip():
        return Presented(value.strip(), "bearer")
    cookie = request.cookies.get(SESSION_COOKIE)
    if cookie:
        return Presented(cookie, "cookie", HOST_COOKIES)
    names = cookie_names(request)
    if names is LOOPBACK_COOKIES:
        cookie = request.cookies.get(names.session)
        if cookie:
            return Presented(cookie, "cookie", names)
    return None


def presented_token(request: Request) -> Optional[str]:
    found = presented(request)
    return found.token if found else None


# --- CSRF ---------------------------------------------------------------------------


def _master() -> bytes:
    return (ENCRYPTION_KEY.exact() or "").encode("utf-8")


def _mac(key: bytes, session_id: str) -> str:
    mac = hmac.new(key, session_id.encode(), hashlib.sha256).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()


def csrf_token(session_id: str) -> str:
    """The CSRF token of the session `session_id` (the token's `jti`), under
    the encrypting version of the `session-csrf` key."""
    from app.services.keyring.purpose import Purpose
    from app.services.keyring.runtime import now, runtime

    key = runtime().keyring(_master(), sealing=True).derive(Purpose.SESSION_CSRF, _CSRF_CONTEXT, now())
    return f"{key.kid}.{_mac(key.key, session_id)}"


def csrf_token_holds(sent: str, session_id: str) -> bool:
    """Whether `sent` is the CSRF token of `session_id` under a version of
    the `session-csrf` key that still verifies (a version the keyring does
    not know yet makes it read the key table once)."""
    from app.services.keyring.errors import KeyringError, UnknownKid
    from app.services.keyring.purpose import Purpose
    from app.services.keyring.runtime import runtime

    kid, dot, mac = sent.partition(".")
    if not dot or not kid or not mac or not session_id:
        return False

    def derive():
        return runtime().keyring(_master(), sealing=False).derive_with(kid, Purpose.SESSION_CSRF, _CSRF_CONTEXT)

    try:
        try:
            key = derive()
        except UnknownKid:
            if not runtime().unknown_kid(kid):
                return False
            key = derive()
    except KeyringError:
        return False
    return hmac.compare_digest(mac.encode(), _mac(key.key, session_id).encode())


def check_csrf(request: Request, claims: Mapping[str, Any]) -> None:
    """For a request authenticated by the session cookie: a write must come
    from a listed origin and carry the session's CSRF token (403
    `csrf_failed` otherwise). Reads pass."""
    if request.method.upper() in SAFE_METHODS:
        return
    session_id = claims.get("jti")
    sent = request.headers.get(CSRF_HEADER) or ""
    if (
        not origin_is_listed(request)
        or not isinstance(session_id, str)
        or not session_id
        or not csrf_token_holds(sent, session_id)
    ):
        raise Refusal(
            403,
            "csrf_failed",
            "This request was not sent by the Admin Console: sign in again if it keeps happening.",
        )


# --- cookies ------------------------------------------------------------------------


def _set(response: Response, name: str, value: str, max_age: int, secure: bool = True) -> None:
    """Set a cookie a browser keeps, or refuse: a cookie whose name and
    value outgrow `COOKIE_NAME_AND_VALUE_LIMIT` would be dropped by every
    browser without a word, and the sign-in would "succeed" into nothing."""
    if len(name.encode()) + len(value.encode()) > COOKIE_NAME_AND_VALUE_LIMIT:
        raise Refusal(
            500,
            "session_cookie_too_large",
            "The session does not fit in a browser cookie, so this sign-in cannot complete. "
            "Report it: the session token outgrew 4096 bytes.",
        )
    response.set_cookie(
        name, value, max_age=max(0, max_age), path="/", secure=secure, httponly=True, samesite="strict"
    )


def _expire(response: Response, name: str, secure: bool) -> None:
    response.delete_cookie(name, path="/", secure=secure, httponly=True, samesite="strict")


def clear(response: Response, request: Request) -> None:
    """Expire both cookies, of the kind this request is answered with."""
    names = cookie_names(request)
    for name in (names.session, names.challenge):
        _expire(response, name, names.secure)


def clearing_headers(found: Presented) -> Dict[str, str]:
    """The `Set-Cookie` header that expires the session cookie `found` came
    in, for a 401."""
    names = found.cookie or HOST_COOKIES
    response = Response()
    _expire(response, names.session, names.secure)
    return {"Set-Cookie": response.headers["set-cookie"]}


def _unverified_claims(token: str) -> Dict[str, Any]:
    """The claims of a token this process has just signed (no check needed)."""
    import jwt

    return jwt.decode(token, options={"verify_signature": False})


def _seconds_left(claims: Mapping[str, Any]) -> int:
    expires = claims.get("exp")
    if expires is None:
        return 0
    return int(float(expires) - datetime.now(timezone.utc).timestamp())


def deliver(request: Request, result: Dict[str, Any]) -> Any:
    """The answer of a sign-in step (`result`, as the route built it).

    One that issues a session also says what its administrator is in this
    installation (`installation_standing`), as `GET /v1/admin/users/me` does
    when the session is restored: every principal's sign-in ends here.

    Not a browser: `result` itself. A browser: the same body without any
    token, plus `csrf_token` and `session_expires_at` when a session was
    issued; the session or second-step token goes into its cookie. A browser
    from an origin that is not listed is refused before anything is sent.
    """
    token = next((result[key] for key in _TOKEN_MEMBERS if result.get(key)), None)
    if token:
        from app.core.admin_user.dependencies import installation_standing

        result = {**result, "admin": {**result["admin"], **installation_standing(result["admin_type"])}}
    if not is_browser(request):
        return result
    require_listed_origin(request)
    body = {key: value for key, value in result.items() if key not in _TOKEN_MEMBERS and key != _CHALLENGE_MEMBER}
    challenge = result.get(_CHALLENGE_MEMBER)
    claims = _unverified_claims(token) if token else None
    if claims is not None:
        body.pop("expires_in", None)
        body.pop("token_type", None)
        body["csrf_token"] = csrf_token(str(claims.get("jti") or ""))
        body["session_expires_at"] = datetime.fromtimestamp(float(claims["exp"]), timezone.utc).isoformat()
    response = JSONResponse(content=jsonable_encoder(body))
    names = cookie_names(request)
    if token and claims is not None:
        _set(response, names.session, token, _seconds_left(claims), names.secure)
        _expire(response, names.challenge, names.secure)
    if challenge:
        _set(response, names.challenge, challenge, _seconds_left(_unverified_claims(challenge)), names.secure)
    return response


def second_step_token(request: Request, from_body: Optional[str]) -> str:
    """The second-step token of a request: the cookie for a browser, the body
    for anyone else. 401 when there is none."""
    token = request.cookies.get(cookie_names(request).challenge) if is_browser(request) else from_body
    if not token:
        raise HTTPException(401, "The sign-in has to start again: no second-step token was presented.")
    return token
