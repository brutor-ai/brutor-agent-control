# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""HTTP through the standard library: no redirects, a size cap, a deadline.

The timeout of a request is a deadline for all of it: the connection, the
answer's head and its body. Each socket operation waits at most for what is
left of it, and the body is read in pieces with the deadline checked between
them, so a server that trickles its answer cannot hold a call longer.
"""

from __future__ import annotations

import math
import socket
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from email.message import Message
from typing import Any
from urllib.parse import urlsplit

from brutor.auth._errors import WorkloadTokenError

# No answer the SDK reads is anywhere near this.
MAX_BODY = 1024 * 1024
# The body is read in pieces of this size, the deadline checked between them.
_CHUNK = 16 * 1024


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes
    headers: Message = field(default_factory=Message)  # case-insensitive names


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is answered as it is: credentials never follow it to another host."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


def check_timeout(value: object, what: str = "timeout") -> float:
    """``value`` as seconds: a positive, finite number, else WorkloadTokenError."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise WorkloadTokenError(f"the {what} must be a number of seconds")
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise WorkloadTokenError(f"the {what} must be a positive, finite number of seconds")
    return seconds


class _Expired(Exception):
    pass


def request(
    method: str,
    url: str,
    *,
    what: str,
    timeout: float,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    direct: bool = False,
    context: ssl.SSLContext | None = None,
) -> Response:
    """One request, finished within ``timeout`` seconds. ``direct`` skips any
    proxy (link-local metadata servers); ``context`` is the TLS context of an
    https request (the SVID's, over mTLS).

    Any status is returned; a transport failure or the deadline raises.
    ``what`` names the endpoint in errors.
    """
    seconds = check_timeout(timeout)
    if urlsplit(url).scheme not in ("http", "https"):
        raise WorkloadTokenError(f"the {what} URL is not http or https")
    deadline = time.monotonic() + seconds
    handlers: list[urllib.request.BaseHandler] = [_NoRedirect()]
    if direct:
        handlers.append(urllib.request.ProxyHandler({}))
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})  # noqa: S310 (scheme checked)
    late = WorkloadTokenError(f"the {what} did not answer within {seconds:g} s")
    try:
        with opener.open(req, timeout=seconds) as resp:
            return Response(resp.status, _read(resp, what, deadline), resp.headers)
    except urllib.error.HTTPError as e:
        with e:
            try:
                return Response(e.code, _read(e, what, deadline), e.headers)
            except _Expired:
                raise late from None
    except _Expired:
        raise late from None
    except TimeoutError:
        raise late from None
    except (urllib.error.URLError, OSError) as e:
        reason = getattr(e, "reason", e)
        if isinstance(reason, (TimeoutError, socket.timeout)):
            raise late from None
        raise WorkloadTokenError(f"the {what} is unreachable ({type(reason).__name__})") from None


def _socket_of(resp: Any) -> socket.socket | None:
    """The answer's socket, to shorten its timeout to what is left."""
    raw = getattr(getattr(resp, "fp", None), "raw", None)
    sock = getattr(raw, "_sock", None)
    return sock if isinstance(sock, socket.socket) else None


def _read(resp: object, what: str, deadline: float) -> bytes:
    # `read1` returns what has arrived; `read(n)` would wait for all n bytes,
    # and a trickling server would never let the deadline be checked.
    read = (
        getattr(resp, "read1", None) or getattr(getattr(resp, "fp", None), "read1", None) or getattr(resp, "read", None)
    )
    if read is None:
        return b""
    sock = _socket_of(resp)
    data = bytearray()
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise _Expired
        if sock is not None and sock.fileno() != -1:
            # Closed once the body is complete: nothing left to wait for.
            sock.settimeout(left)
        try:
            piece: bytes = read(min(_CHUNK, MAX_BODY + 1 - len(data)))
        except TimeoutError:
            raise _Expired from None
        if not piece:
            return bytes(data)
        data += piece
        if len(data) > MAX_BODY:
            raise WorkloadTokenError(f"the {what}'s answer is too large")
