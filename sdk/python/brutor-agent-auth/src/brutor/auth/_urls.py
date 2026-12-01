# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""URLs as DPoP compares them (RFC 3986 normalisation), and which URLs are the gateway's."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

EXCHANGE_PATH = "/v1/auth/token"
_UNRESERVED = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
_SUB_DELIMS = frozenset("!$&'()*+,;=")
_PATH_CHARS = _UNRESERVED | _SUB_DELIMS | frozenset(":@/")
_HOST_CHARS = _UNRESERVED | _SUB_DELIMS
_URL = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([^?#]*)(\?[^#]*)?(#.*)?", re.S)
_DEFAULT_PORTS = {"http": 80, "https": 443}


class HtuError(ValueError):
    """A URL that cannot be an ``htu``. ``code``: query, fragment, userinfo, scheme or unparseable."""

    def __init__(self, code: str, url: str) -> None:
        super().__init__(f"not a DPoP htu ({code})")
        self.code = code
        self.url = url


def normalise_htu(url: str) -> str:
    """The URL as RFC 3986 sections 6.2.2 and 6.2.3 normalise it, as the gateway compares an ``htu``.

    Scheme and host lower-cased, the default port removed, percent-escapes of
    unreserved characters decoded and the others' hex upper-cased, an empty
    path made ``/``. No dot-segment removal, no case folding of the path. A
    query, a fragment, userinfo or a scheme other than http and https is refused.
    """
    match = _URL.fullmatch(url) if isinstance(url, str) else None
    if match is None:
        raise HtuError("unparseable", str(url))
    scheme, authority, path, query, fragment = match.groups()
    scheme = scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise HtuError("scheme", url)
    if query is not None:
        raise HtuError("query", url)
    if fragment is not None:
        raise HtuError("fragment", url)
    if "@" in authority:
        raise HtuError("userinfo", url)
    host, port = _split_authority(authority, url)
    if port is not None and port != _DEFAULT_PORTS[scheme]:
        host = f"{host}:{port}"
    return f"{scheme}://{host}{_normalise_path(path, url) or '/'}"


def _split_authority(authority: str, url: str) -> tuple[str, int | None]:
    if authority.startswith("["):
        end = authority.find("]")
        literal, rest = authority[1:end], authority[end + 1 :]
        if end < 0 or not literal or not re.fullmatch(r"[0-9A-Fa-f:.]+", literal) or ":" not in literal:
            raise HtuError("unparseable", url)
        host = f"[{literal.lower()}]"
    else:
        host, sep, port_text = authority.partition(":")
        rest = sep + port_text
        if not host or not set(host) <= _HOST_CHARS:
            raise HtuError("unparseable", url)
        host = host.lower()
    if not rest or rest == ":":
        return host, None
    if not rest.startswith(":") or not rest[1:].isascii() or not rest[1:].isdigit():
        raise HtuError("unparseable", url)
    port = int(rest[1:])
    if port > 65535:
        raise HtuError("unparseable", url)
    return host, port


def _normalise_path(path: str, url: str) -> str:
    out: list[str] = []
    i = 0
    while i < len(path):
        ch = path[i]
        if ch == "%":
            hexdigits = path[i + 1 : i + 3]
            if len(hexdigits) != 2 or not all(c in "0123456789abcdefABCDEF" for c in hexdigits):
                raise HtuError("unparseable", url)
            decoded = chr(int(hexdigits, 16))
            out.append(decoded if decoded in _UNRESERVED else "%" + hexdigits.upper())
            i += 3
            continue
        if ch not in _PATH_CHARS:
            raise HtuError("unparseable", url)
        out.append(ch)
        i += 1
    return "".join(out)


def origin(url: str) -> str:
    """``scheme://host[:port]`` of an http(s) URL, normalised; ValueError for anything else."""
    parts = urlsplit(url)
    try:
        return normalise_htu(f"{parts.scheme}://{parts.netloc}")[: -len("/")]
    except HtuError:
        raise ValueError("the URL is not an http or https URL with a host") from None


class Gateway:
    """Which URLs are the gateway's: its origin, and below its path when it has one."""

    def __init__(self, gateway_url: str) -> None:
        self.origin = origin(gateway_url)
        self.path = urlsplit(gateway_url).path.rstrip("/")

    def relative_path(self, url: str) -> str:
        """The request path below the gateway's own path; ValueError when the URL is not on the gateway."""
        try:
            same = origin(url) == self.origin
        except ValueError:
            same = False
        path = urlsplit(url).path or "/"
        if not same or (self.path and path != self.path and not path.startswith(self.path + "/")):
            raise ValueError("the URL is not on the gateway (gateway_url): the SDK signs requests to the gateway only")
        return path[len(self.path) :] or "/"

    def is_exchange(self, url: str) -> bool:
        try:
            return self.relative_path(url) == EXCHANGE_PATH
        except ValueError:
            return False
