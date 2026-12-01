# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Adapters that sign every request: ``httpx.Auth``, a ``requests`` auth and a ``requests`` TLS adapter.

Neither library is a dependency: each adapter imports its library when it is
asked for. Every request gets the headers of ``WorkloadAuth.headers`` for its
method and URL. With DPoP, every answer's ``DPoP-Nonce`` is kept, and a
``use_dpop_nonce`` answer is sent again once, with that answer's nonce and a
new proof; a second one raises ``WorkloadTokenError``. A request body that is
a stream (a generator, an iterator, a multipart upload in httpx) cannot be
sent twice: then the first ``use_dpop_nonce`` raises instead, and the nonce
is kept, so sending the request again succeeds at once.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from brutor.auth._errors import WorkloadTokenError

if TYPE_CHECKING:
    from brutor.auth._auth import WorkloadAuth

CREDENTIAL_HEADERS = ("Authorization", "DPoP")


def nonce_error(reason: str, status: int, *, kind: str) -> WorkloadTokenError:
    """``kind``: ``second`` (a second use_dpop_nonce), ``no_nonce`` (no usable DPoP-Nonce) or ``stream``."""
    if kind == "second":
        message = f"the gateway asked for a new DPoP nonce twice in a row: HTTP {status} use_dpop_nonce, {reason}"
    elif kind == "no_nonce":
        message = f"the gateway asked for a new DPoP nonce without sending one: HTTP {status} use_dpop_nonce, {reason}"
    else:
        message = (
            f"the gateway asked for a new DPoP nonce (HTTP {status} use_dpop_nonce, {reason}) and the request "
            "body is a stream, which cannot be sent twice; the nonce is kept, so sending the request again succeeds"
        )
    return WorkloadTokenError(message, error="use_dpop_nonce", brutor_code=reason, status=status)


def _import(name: str) -> Any:
    try:
        return __import__(name)
    except ImportError:
        raise WorkloadTokenError(f"this adapter needs {name}: pip install {name}") from None


def httpx_auth(auth: WorkloadAuth) -> Any:
    httpx = _import("httpx")

    class WorkloadHttpxAuth(httpx.Auth):  # type: ignore[misc,name-defined]
        requires_request_body = False
        requires_response_body = False

        def __init__(self, owner: WorkloadAuth) -> None:
            self._owner = owner

        def _sign(self, request: Any, nonce: str | None = None) -> None:
            for name, value in self._owner._request_headers(request.method, str(request.url), nonce).items():
                request.headers[name] = value

        def auth_flow(self, request: Any) -> Any:
            self._sign(request)
            response = yield request
            if not self._owner.dpop:
                return
            url = str(request.url)
            reason = self._owner._observe(url, response.status_code, response.headers, None)
            if reason is None:
                return
            nonce = self._owner._fresh_nonce(response.headers)
            if nonce is None:
                raise nonce_error(reason, response.status_code, kind="no_nonce")
            if not _httpx_replayable(httpx, request):
                raise nonce_error(reason, response.status_code, kind="stream")
            self._sign(request, nonce)
            retried = yield request
            again = self._owner._observe(url, retried.status_code, retried.headers, None)
            if again is not None:
                raise nonce_error(again, retried.status_code, kind="second")

        def __repr__(self) -> str:
            return f"WorkloadHttpxAuth({self._owner!r})"

    return WorkloadHttpxAuth(auth)


def _httpx_replayable(httpx: Any, request: Any) -> bool:
    """Whether the body is in memory (bytes, JSON, a form): a stream or an upload is read only once."""
    try:
        request.content  # noqa: B018 (raises RequestNotRead for a body that is a stream)
    except httpx.RequestNotRead:
        return False
    return True


def requests_auth(auth: WorkloadAuth) -> Any:
    _import("requests")
    from requests.auth import AuthBase  # noqa: PLC0415 (requests is optional)

    class WorkloadRequestsAuth(AuthBase):
        def __init__(self, owner: WorkloadAuth) -> None:
            self._owner = owner

        def _sign(self, prepared: Any, nonce: str | None = None) -> None:
            for name, value in self._owner._request_headers(prepared.method, prepared.url, nonce).items():
                prepared.headers[name] = value

        def __call__(self, prepared: Any) -> Any:
            self._sign(prepared)
            position = _tell(prepared.body)
            prepared.register_hook("response", self._make_hook(position))
            return prepared

        def _make_hook(self, position: int | None) -> Any:
            def hook(response: Any, **kwargs: Any) -> Any:
                prepared = response.request
                if response.is_redirect:
                    # A redirect is followed without the gateway's credentials.
                    for name in CREDENTIAL_HEADERS:
                        prepared.headers.pop(name, None)
                if not self._owner.dpop:
                    return response
                url = prepared.url
                reason = self._owner._observe(url, response.status_code, response.headers, None)
                if reason is None:
                    return response
                nonce = self._owner._fresh_nonce(response.headers)
                body = prepared.body
                replayable = body is None or isinstance(body, (bytes, str)) or position is not None
                response.content  # noqa: B018 (read the answer so its connection goes back to the pool)
                response.close()
                if nonce is None:
                    raise nonce_error(reason, response.status_code, kind="no_nonce")
                if not replayable:
                    raise nonce_error(reason, response.status_code, kind="stream")
                if body is not None and not isinstance(body, (bytes, str)):
                    body.seek(position)
                retry = prepared.copy()
                self._sign(retry, nonce)
                retry.hooks = {"response": []}
                retried = response.connection.send(retry, **kwargs)
                retried.history.append(response)
                retried.request = retry
                again = self._owner._observe(url, retried.status_code, retried.headers, None)
                if again is not None:
                    retried.content  # noqa: B018
                    retried.close()
                    raise nonce_error(again, retried.status_code, kind="second")
                return retried

            return hook

        def __repr__(self) -> str:
            return f"WorkloadRequestsAuth({self._owner!r})"

    return WorkloadRequestsAuth(auth)


def _tell(body: Any) -> int | None:
    """The position of a seekable file body (rewound for the retry); None for a body that cannot be."""
    if body is None or isinstance(body, (bytes, str)):
        return 0
    seekable = getattr(body, "seekable", None)
    tell = getattr(body, "tell", None)
    if callable(seekable) and callable(tell) and hasattr(body, "seek"):
        try:
            if seekable():
                position: int = tell()
                return position
        except (OSError, ValueError):
            return None
    return None


def requests_adapter(auth: WorkloadAuth) -> Any:
    _import("requests")
    from requests.adapters import HTTPAdapter  # noqa: PLC0415

    class WorkloadTLSAdapter(HTTPAdapter):
        """Connections made with the WorkloadAuth's mTLS context (the current SVID and trust)."""

        def __init__(self, owner: WorkloadAuth, **kwargs: Any) -> None:
            self._owner = owner
            super().__init__(**kwargs)

        def init_poolmanager(self, *args: Any, **kwargs: Any) -> None:
            kwargs["ssl_context"] = self._owner.ssl_context()
            super().init_poolmanager(*args, **kwargs)

        def cert_verify(self, conn: Any, url: str, verify: Any, cert: Any) -> None:
            # The context verifies the server; requests' own CA bundle and client certificate do not apply.
            return None

        def __repr__(self) -> str:
            return f"WorkloadTLSAdapter({self._owner!r})"

    return WorkloadTLSAdapter(auth)
