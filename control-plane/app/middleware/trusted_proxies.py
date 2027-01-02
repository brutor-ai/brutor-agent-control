# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Whose forwarded headers the Control Plane believes (BRUTOR_TRUSTED_PROXIES)

A request's client IP is the TCP peer's address unless the peer is in
`BRUTOR_TRUSTED_PROXIES`; then it is the right-most `X-Forwarded-For`
address that is not itself a trusted proxy. `X-Forwarded-Proto` and
`X-Forwarded-Host` are used only when the peer is a trusted proxy. Unset or
empty: no forwarded header is believed. The Core Gateway reads the same
variable by the same rules.

The details:

- every `X-Forwarded-For` header, in order, joined; entries trimmed, empty
  ones dropped, a port (`1.2.3.4:80`, `[2001:db8::1]:80`) removed;
- walked from the right: a trusted proxy is skipped, the first address that
  is not one is the client; an entry that is not an address stops the walk
  and the client is the peer; when every entry is a trusted proxy, the
  left-most one is the client;
- `X-Forwarded-Proto`, `X-Forwarded-Host`: the right-most value of the last
  header, used only when it is `http`/`https`, or a plausible `host[:port]`;
- an IPv4-mapped IPv6 address is the IPv4 address. `Forwarded`, `X-Real-IP`
  and the like are never read.

A proxy missing from the list makes every caller the proxy. So a request
that carries a forwarded header (`FORWARDED_HEADERS`, the client certificate's
included) from a peer that is not a trusted proxy is detected
(`untrusted_forwarding`) and logged at WARN, at most once a minute; with
`BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED` it is refused with 400
`forwarded_header_from_untrusted_peer`. The Core Gateway applies the same
check (and counts and raises it in the Assurance Inbox).

One implementation: `TrustedProxyMiddleware` (outermost, `app/app.py`)
rewrites the ASGI scope (`client`, `scheme`, `Host`), and `client_ip` is the
one helper every audit row, DCR and session reads the client's address
through. Uvicorn's and Gunicorn's own proxy-header handling is switched off
(`app/launcher.py`, `gunicorn.conf.py`).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import threading
import time
from dataclasses import dataclass
from functools import lru_cache
from typing import Iterable, List, Optional, Sequence, Tuple, Union

from app import env_vars

logger = logging.getLogger(__name__)

# The headers a proxy sets to say who the caller is (an address or a client
# certificate). From a peer that is not a trusted proxy, any of them means a
# proxy that is not listed, or a caller writing its own. The Core Gateway's
# list is the same.
FORWARDED_HEADERS = (
    "x-forwarded-for",
    "forwarded",
    "x-real-ip",
    "true-client-ip",
    "cf-connecting-ip",
    "x-forwarded-client-cert",
)
UNTRUSTED_FORWARDING_CODE = "forwarded_header_from_untrusted_peer"
_LOG_INTERVAL_S = 60.0

_Address = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
_Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
Headers = Iterable[Tuple[bytes, bytes]]

# Set in the scope once the middleware has resolved it, so `client_ip` does
# not resolve a second time.
_RESOLVED = "brutor.trusted_proxies.resolved"

ACCEPTED = "comma-separated IP addresses and CIDR ranges (no host names, no *)"


def _network(entry: str) -> Optional[_Network]:
    try:
        network = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return None
    if isinstance(network, ipaddress.IPv6Network) and network.prefixlen >= 96:
        mapped = network.network_address.ipv4_mapped
        if mapped is not None:
            return ipaddress.ip_network(f"{mapped}/{network.prefixlen - 96}")
    return network


def check(raw: str) -> Optional[str]:
    """What the variable must be, when `raw` is not that (the env registry's
    check: refused at start, the value is never printed)."""
    for entry in raw.split(","):
        entry = entry.strip()
        if entry and _network(entry) is None:
            return ACCEPTED
    return None


@lru_cache(maxsize=8)
def parse_trusted(raw: str) -> Tuple[_Network, ...]:
    """The trusted networks of a value of the variable (invalid entries are
    refused by `check` before anything reads them; here they are skipped)."""
    return tuple(n for n in (_network(e.strip()) for e in raw.split(",") if e.strip()) if n is not None)


def _configured() -> Tuple[_Network, ...]:
    return parse_trusted(",".join(env_vars.BRUTOR_TRUSTED_PROXIES.items()))


def _address(text: str) -> Optional[_Address]:
    """An address, without a port; IPv4-mapped IPv6 as IPv4."""
    text = text.strip()
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return None
        text = text[1:end]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return None
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        return address.ipv4_mapped
    return address


def _trusted(address: Optional[_Address], networks: Sequence[_Network]) -> bool:
    return address is not None and any(address in network for network in networks)


def _values(headers: Headers, name: bytes) -> List[str]:
    return [value.decode("latin-1") for key, value in headers if key.lower() == name]


def _last_value(headers: Headers, name: bytes) -> Optional[str]:
    values = _values(headers, name)
    if not values:
        return None
    parts = [part.strip() for part in values[-1].split(",")]
    return parts[-1] if parts else None


def _plausible_host(value: str) -> bool:
    if not value or not value.isascii() or any(c.isspace() or c in "/\\@?#" for c in value):
        return False
    host, port = value, None
    if value.startswith("["):
        end = value.find("]")
        if end == -1:
            return False
        host, rest = value[: end + 1], value[end + 1 :]
        if rest:
            if not rest.startswith(":"):
                return False
            port = rest[1:]
    elif ":" in value:
        host, _, port = value.rpartition(":")
    if not host or (port is not None and not (port.isdigit() and 1 <= int(port) <= 65535)):
        return False
    return True


@dataclass(frozen=True)
class Resolved:
    client: Optional[str]
    # None: keep what the connection says.
    scheme: Optional[str] = None
    host: Optional[str] = None


def resolve(peer: Optional[str], headers: Headers, trusted: Sequence[_Network]) -> Resolved:
    """The client, scheme and host of a request from `peer` with `headers`."""
    headers = list(headers)
    peer_address = _address(peer) if peer else None
    shown_peer = str(peer_address) if peer_address is not None else peer
    if not _trusted(peer_address, trusted):
        return Resolved(shown_peer)

    entries = [e.strip() for v in _values(headers, b"x-forwarded-for") for e in v.split(",") if e.strip()]
    client = shown_peer
    if entries:
        walked: Optional[_Address] = None
        for entry in reversed(entries):
            address = _address(entry)
            if address is None:
                walked = None
                break
            walked = address
            if not _trusted(address, trusted):
                break
        if walked is not None:
            client = str(walked)

    scheme = (_last_value(headers, b"x-forwarded-proto") or "").lower()
    host = _last_value(headers, b"x-forwarded-host")
    return Resolved(
        client,
        scheme if scheme in ("http", "https") else None,
        host if host is not None and _plausible_host(host) else None,
    )


@dataclass(frozen=True)
class UntrustedForwarding:
    """A forwarded header that came from a peer that is not a trusted proxy."""

    header: str
    peer: str


def untrusted_forwarding(peer: Optional[str], headers: Headers, trusted: Sequence[_Network]) -> Optional[UntrustedForwarding]:
    """The first of `FORWARDED_HEADERS` a request from `peer` carries when
    `peer` is not a trusted proxy; None from a trusted proxy, without a peer,
    or without such a header."""
    if not peer:
        return None
    peer_address = _address(peer)
    if _trusted(peer_address, trusted):
        return None
    present = {key.lower() for key, _ in headers}
    for name in FORWARDED_HEADERS:
        if name.encode() in present:
            return UntrustedForwarding(name, str(peer_address) if peer_address is not None else peer)
    return None


class _Reports:
    """When this process last logged the finding."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._last: Optional[float] = None

    def due(self, now: float) -> bool:
        with self._lock:
            if self._last is not None and now - self._last < _LOG_INTERVAL_S:
                return False
            self._last = now
            return True

    def reset(self) -> None:
        with self._lock:
            self._last = None


_REPORTS = _Reports()


def reset_reports() -> None:
    """Forget when the finding was last logged (tests)."""
    _REPORTS.reset()


def _report(found: UntrustedForwarding) -> None:
    if _REPORTS.due(time.monotonic()):
        logger.warning(
            "a request carried %s from %s, which is not in BRUTOR_TRUSTED_PROXIES: the header is "
            "not believed and the caller is recorded as that address. If a proxy sits in front "
            "of the Control Plane, list it in BRUTOR_TRUSTED_PROXIES. Reported at most once a "
            "minute.",
            found.header,
            found.peer,
        )


async def _refuse(send) -> None:
    body = json.dumps(
        {
            "detail": "the request carries a forwarded header from a peer that is not a trusted proxy "
            "(BRUTOR_TRUSTED_PROXIES); send it directly, or through a listed proxy",
            "code": UNTRUSTED_FORWARDING_CODE,
        }
    ).encode()
    await send(
        {
            "type": "http.response.start",
            "status": 400,
            "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body})


def _peer(scope) -> Optional[str]:
    client = scope.get("client")
    return client[0] if client else None


def client_ip(request) -> Optional[str]:
    """The client's IP address of a request (None without a request or a
    peer). The one place any code asks for it."""
    if request is None:
        return None
    scope = request.scope
    if scope.get(_RESOLVED):
        return _peer(scope)
    if not scope.get("client"):
        return None
    return resolve(_peer(scope), scope.get("headers") or [], _configured()).client


def from_trusted_proxy(scope) -> bool:
    """Whether a request arrives from a listed proxy: its peer, before
    `TrustedProxyMiddleware` has put the client's address there."""
    return _trusted(_address(_peer(scope) or ""), _configured())


def was_forwarded(scope) -> bool:
    """Whether any proxy, listed or not, says that it passed the request on."""
    return any(key.lower().decode("latin-1") in FORWARDED_HEADERS for key, _ in scope["headers"])


def without_forwarded_host(scope) -> dict:
    """`scope` without `X-Forwarded-Host`: for an application that goes by the
    host it was sent, whoever passed the request on."""
    return {**scope, "headers": [(k, v) for k, v in scope["headers"] if k.lower() != b"x-forwarded-host"]}


class TrustedProxyMiddleware:
    """Applies the rules to the ASGI scope: `client`, `scheme`, `Host`."""

    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] in ("http", "websocket") and not scope.get(_RESOLVED):
            # In place, as Uvicorn's own proxy-header middleware does: the
            # middleware outside shares this scope (its `state`).
            client = scope.get("client")
            if client:
                headers = list(scope.get("headers") or [])
                trusted = _configured()
                found = untrusted_forwarding(client[0], headers, trusted)
                if found is not None:
                    _report(found)
                    if env_vars.BRUTOR_TRUSTED_PROXIES_STRICT_ENABLED.flag():
                        if scope["type"] == "http":
                            await _refuse(send)
                        else:
                            await send({"type": "websocket.close", "code": 1008})
                        return
                resolved = resolve(client[0], headers, trusted)
                port = client[1] if resolved.client == client[0] else 0
                scope["client"] = (resolved.client, port)
                if resolved.scheme:
                    scope["scheme"] = (
                        resolved.scheme.replace("http", "ws") if scope["type"] == "websocket" else resolved.scheme
                    )
                if resolved.host:
                    scope["headers"] = [(k, v) for k, v in headers if k.lower() != b"host"] + [
                        (b"host", resolved.host.encode("latin-1"))
                    ]
            scope[_RESOLVED] = True
        await self.app(scope, receive, send)
