# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Which redirect URIs an OAuth client may have.

Two rules, one module:

* `stored_problem` — what an `oauth_app_clients` row may hold at all (the
  model's validator and the database's check constraint hold the same): an
  absolute `http` or `https` URI, or a private-use URI of a native
  application (RFC 8252 §7.1). No fragment, no white space.
* `registration_problem` — what dynamic client registration accepts, which is
  narrower: `https` for any host; `http` only for a loopback host, any port
  (RFC 8252 §7.3); a private-use URI only for an `application_type` of
  `native`. No user information.

A private-use URI is `<scheme>:/<path>`: the scheme a reverse domain name the
application controls, lower case, with at least one dot (`com.example.app`),
never `http`, `https`, `javascript`, `data` or `file`; and, as there is no
naming authority, a single slash after the scheme (RFC 8252 §7.1).

Loopback hosts are `127.0.0.1`, `[::1]` and `localhost`. RFC 8252 §8.3 does
not recommend `localhost`, because a machine may resolve it elsewhere; it is
accepted all the same because the MCP authorization specification requires a
server to accept `localhost` redirects from its clients, and the redirect is
followed only by the user's own browser on the user's own machine, where a
`localhost` that resolves elsewhere is already a compromise of that machine.
Other addresses of `127.0.0.0/8` are refused.
"""

from __future__ import annotations

import re
from typing import Optional
from urllib.parse import urlsplit

#: A reverse domain name: lower-case labels joined by dots, at least two.
PRIVATE_USE_SCHEME = re.compile(r"[a-z][a-z0-9+-]*(\.[a-z0-9][a-z0-9+-]*)+")
#: Never a private-use scheme, whatever its form.
FORBIDDEN_SCHEMES = frozenset({"http", "https", "javascript", "data", "file", "vbscript", "blob", "about"})
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
MAX_LENGTH = 2000

#: The database's form of `stored_problem` (Postgres): the check constraint
#: `ck_oauth_app_clients_redirect_uri`.
STORED_SQL = (
    "redirect_uri !~ '[#[:space:]]' AND ("
    "redirect_uri ~ '^https?://[^/?]+' OR "
    "redirect_uri ~ '^[a-z][a-z0-9+-]*(\\.[a-z0-9][a-z0-9+-]*)+:/([^/]|$)')"
)


def _private_use_problem(uri: str, scheme: str) -> Optional[str]:
    if scheme in FORBIDDEN_SCHEMES or not PRIVATE_USE_SCHEME.fullmatch(scheme):
        return f"{uri}: a private-use scheme is a reverse domain name in lower case, such as com.example.app"
    rest = uri[len(scheme) + 1:]
    if not rest.startswith("/") or rest.startswith("//"):
        return f"{uri}: a private-use redirect has a single slash after the scheme (com.example.app:/callback)"
    return None


def _common_problem(uri: str) -> Optional[str]:
    if not isinstance(uri, str) or not uri or len(uri) > MAX_LENGTH or any(c.isspace() for c in uri):
        return f"a redirect URI is a URI of at most {MAX_LENGTH} characters without spaces"
    if "#" in uri:
        return f"{uri}: a redirect URI must not contain a fragment"
    if ":" not in uri:
        return f"{uri}: a redirect URI must be absolute"
    return None


def stored_problem(uri: str) -> Optional[str]:
    """Why `uri` cannot be a client's redirect URI at all, or None."""
    problem = _common_problem(uri)
    if problem:
        return problem
    scheme = uri.split(":", 1)[0]
    if scheme in ("http", "https"):
        return None if urlsplit(uri).netloc else f"{uri}: an http(s) redirect URI needs a host"
    return _private_use_problem(uri, scheme)


def registration_problem(uri: str, application_type: str) -> Optional[str]:
    """Why dynamic client registration refuses `uri`, or None."""
    problem = _common_problem(uri)
    if problem:
        return problem
    scheme = uri.split(":", 1)[0]
    parts = urlsplit(uri)
    if scheme in ("http", "https"):
        if "@" in parts.netloc:
            return f"{uri}: a redirect URI must not carry user information"
        try:
            host = parts.hostname
            parts.port  # noqa: B018 - a malformed port raises
        except ValueError:
            return f"{uri}: the port is not a number"
        if not host:
            return f"{uri}: an http(s) redirect URI needs a host"
        if scheme == "http" and host not in LOOPBACK_HOSTS:
            return f"{uri}: http is allowed only for a loopback host (127.0.0.1, [::1], localhost)"
        return None
    if application_type != "native":
        return f"{uri}: a private-use scheme is allowed only for a native application"
    return _private_use_problem(uri, scheme)
