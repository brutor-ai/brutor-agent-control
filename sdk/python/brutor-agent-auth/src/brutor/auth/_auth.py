# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""``WorkloadAuth``: a token valid now, refreshed before it expires."""

from __future__ import annotations

import importlib
import logging
import math
import ssl
import threading
import time
from collections.abc import Hashable
from types import TracebackType
from typing import TYPE_CHECKING, Any, NoReturn

from brutor.auth import _adapters, _aws, _env, _exchange, _http, _jwt, _mtls, _sources, _urls
from brutor.auth._errors import WorkloadTokenError

if TYPE_CHECKING:
    from brutor.auth._dpop import DpopKey, Prover

log = logging.getLogger("brutor.auth")

# The wall clock (epoch seconds). Tests replace it.
_now = time.time

# A token is reused until half its lifetime has passed or this many seconds remain, whichever is earlier.
REFRESH_BEFORE_EXPIRY_S = 60.0
# A failed refresh keeps the current token while it has at least this long left.
KEEP_ON_FAILURE_S = 30.0


def _pick(value: str | None, variable: str) -> str | None:
    """An explicit argument wins (an empty string means none); otherwise the variable."""
    if value is not None:
        return value or None
    return _env.read(variable)


def _flag(value: bool | None, variable: str) -> bool:
    """An explicit argument wins; otherwise the variable, ``true`` or ``false`` (unset: false)."""
    if value is not None:
        return bool(value)
    text = _env.read(variable)
    if text is None or text == "false":
        return False
    if text == "true":
        return True
    raise WorkloadTokenError(f"{variable} must be true or false")


#: Seconds each request the SDK makes may take in all, unless set otherwise.
DEFAULT_TIMEOUT = 10.0


def _timeout(value: float | None) -> float:
    """The argument wins; otherwise ``BRUTOR_WORKLOAD_TIMEOUT_SECS``; otherwise
    ``DEFAULT_TIMEOUT``. A positive, finite number of seconds, or refused."""
    if value is not None:
        return _http.check_timeout(value)
    text = _env.read("BRUTOR_WORKLOAD_TIMEOUT_SECS")
    if text is None:
        return DEFAULT_TIMEOUT
    try:
        seconds = float(text)
    except ValueError:
        seconds = math.nan
    if not math.isfinite(seconds) or seconds <= 0:
        raise WorkloadTokenError("BRUTOR_WORKLOAD_TIMEOUT_SECS must be a positive, finite number of seconds")
    return seconds


class WorkloadAuth:
    """A workload token for the gateway, from the platform the agent runs on.

    ``source`` is ``"spiffe"``, ``"file"``, ``"github_actions"``, ``"gcp"``,
    ``"entra"`` or ``"aws"``; None reads ``BRUTOR_WORKLOAD_SOURCE`` and then
    detects SPIFFE, a projected token file or GitHub Actions from the
    environment (the cloud sources are never guessed). ``exchange`` None
    exchanges only where the gateway requires it (Entra, AWS); True always
    trades the workload token for a short-lived Brutor token.
    ``aws_sts_fips`` signs the ``aws`` request for the region's FIPS STS
    endpoint (``BRUTOR_AWS_STS_FIPS_ENABLED``); it is refused at once where
    AWS has none.

    ``dpop`` binds the exchanged token to a key pair held in memory and proves
    the key on every request (RFC 9449); ``public_url``
    (``BRUTOR_GATEWAY_PUBLIC_URL``, default the gateway URL) is the base of each
    proof's ``htu``. ``mtls`` presents the SPIFFE X.509-SVID on every
    connection made with ``ssl_context()``; the gateway's server certificate is
    verified against ``gateway_ca_file`` (``BRUTOR_GATEWAY_CA_FILE``) or else the
    Workload API's trust bundles, and must carry ``gateway_spiffe_id``
    (``BRUTOR_GATEWAY_SPIFFE_ID``) when one is set.
    ``timeout`` is the seconds each request the SDK makes (to the platform's
    token endpoint and to the exchange) may take in all, connection, answer
    and body (``BRUTOR_WORKLOAD_TIMEOUT_SECS``, default 10).
    """

    def __init__(
        self,
        audience: str = "brutor",
        *,
        source: str | None = None,
        gateway_url: str | None = None,
        tenant_id: str | None = None,
        resource_group: str | None = None,
        exchange: bool | None = None,
        token_file: str | None = None,
        spiffe_socket: str | None = None,
        entra_resource: str | None = None,
        aws_server_id: str | None = None,
        aws_region: str | None = None,
        aws_sts_fips: bool | None = None,
        timeout: float | None = None,
        dpop: bool = False,
        public_url: str | None = None,
        mtls: bool = False,
        gateway_ca_file: str | None = None,
        gateway_spiffe_id: str | None = None,
    ) -> None:
        if not audience:
            raise WorkloadTokenError("audience must name the issuer's workload audience")
        _check_combinations(
            dpop=dpop, exchange=exchange, public_url=public_url, mtls=mtls, pinned=(gateway_ca_file, gateway_spiffe_id)
        )
        if dpop:
            exchange = True
        chosen = source or _env.read("BRUTOR_WORKLOAD_SOURCE") or _sources.detect()
        if chosen not in _sources.SOURCES:
            raise WorkloadTokenError(f"unknown source {chosen!r}; one of {', '.join(_sources.SOURCES)}")
        if chosen in _sources.EXCHANGE_ONLY:
            if exchange is False:
                raise WorkloadTokenError(f"the {chosen} source authenticates only through the exchange")
            exchange = True
        self.source = chosen
        self.audience = audience
        self.exchange = bool(exchange)
        gateway = _pick(gateway_url, "BRUTOR_GATEWAY_URL")
        self.gateway_url = gateway.rstrip("/") if gateway else None
        self.tenant_id = _pick(tenant_id, "BRUTOR_TENANT_ID")
        self.resource_group = _pick(resource_group, "BRUTOR_RESOURCE_GROUP")
        self.aws_region = _pick(aws_region, "AWS_REGION")
        self.aws_sts_fips = _flag(aws_sts_fips, "BRUTOR_AWS_STS_FIPS_ENABLED")
        if chosen == "aws" and self.aws_sts_fips:
            _aws.sts_host(self.aws_region, fips=True)  # refused here, where AWS has no FIPS endpoint
        self.timeout = _timeout(timeout)
        if self.exchange and not self.gateway_url:
            raise WorkloadTokenError("the token exchange needs the gateway: set gateway_url= or BRUTOR_GATEWAY_URL")
        self._gateway = _urls.Gateway(self.gateway_url) if self.gateway_url else None
        self._setup_dpop(dpop, public_url)
        self._setup_mtls(mtls, gateway_ca_file, gateway_spiffe_id, spiffe_socket)
        self._settings = _source_settings(
            chosen=chosen,
            audience=audience,
            timeout=self.timeout,
            aws_region=self.aws_region,
            aws_sts_fips=self.aws_sts_fips,
            needs={
                "file": (token_file, "BRUTOR_WORKLOAD_TOKEN_FILE", "token_file"),
                "spiffe": (spiffe_socket, "SPIFFE_ENDPOINT_SOCKET", "spiffe_socket"),
                "entra": (entra_resource, "BRUTOR_ENTRA_RESOURCE", "entra_resource"),
                "aws": (aws_server_id, "BRUTOR_AWS_SERVER_ID", "aws_server_id"),
            },
        )
        self._lock = threading.Lock()
        self._token: str | None = None
        self._subject: str | None = None
        self._expires_at = 0.0
        self._refresh_at = 0.0

    def _setup_dpop(self, dpop: bool, public_url: str | None) -> None:
        self.dpop = bool(dpop)
        self.public_url: str | None = None
        self._prover: Prover | None = None
        if self.dpop:
            assert self.gateway_url is not None  # noqa: S101 (the exchange needs it, checked before)
            base = _pick(public_url, "BRUTOR_GATEWAY_PUBLIC_URL") or self.gateway_url
            self._prover = _new_prover(base, self.gateway_url)
            self.public_url = self._prover.public_url

    def _setup_mtls(self, mtls: bool, ca_file: str | None, spiffe_id: str | None, spiffe_socket: str | None) -> None:
        self.mtls = bool(mtls)
        self.gateway_ca_file = _pick(ca_file, "BRUTOR_GATEWAY_CA_FILE") if self.mtls else None
        pinned = _pick(spiffe_id, "BRUTOR_GATEWAY_SPIFFE_ID") if self.mtls else None
        self.gateway_spiffe_id = _mtls.check_spiffe_id(pinned) if pinned else None
        self._mtls: _mtls.Material | None = None
        if not self.mtls:
            return
        if self.gateway_url and not self.gateway_url.lower().startswith("https://"):
            raise ValueError("mtls=True needs an https gateway_url (the gateway's mTLS listener)")
        socket_path = _pick(spiffe_socket, "SPIFFE_ENDPOINT_SOCKET")
        if not socket_path:
            raise WorkloadTokenError("mtls needs the SPIFFE Workload API: spiffe_socket= or SPIFFE_ENDPOINT_SOCKET")
        self._mtls = _mtls.Material(
            socket_path=socket_path,
            timeout=self.timeout,
            ca_file=self.gateway_ca_file,
            spiffe_id=self.gateway_spiffe_id,
        )

    @property
    def expires_at(self) -> float:
        """When the current token expires, in epoch seconds; 0.0 before the first token."""
        return self._expires_at

    def token(self) -> str:
        """A token valid now. Raises ``WorkloadTokenError`` rather than return an expired one."""
        with self._lock:
            return self._token_locked()

    def _token_locked(self) -> str:
        """``token()`` with the lock held."""
        now = _now()
        if self._token is not None and now < self._refresh_at:
            return self._token
        try:
            token, payload, expires_at = self._fetch(now)
        except WorkloadTokenError as e:
            if self._token is not None and self._expires_at - now >= KEEP_ON_FAILURE_S:
                log.warning(
                    "brutor.auth: refreshing the %s token failed (%s); the current one has %d s left",
                    self.source,
                    e.brutor_code or "no code",
                    int(self._expires_at - now),
                )
                return self._token
            self._clear()
            raise
        lifetime = expires_at - now
        self._token = token
        self._expires_at = expires_at
        self._refresh_at = min(now + lifetime / 2, expires_at - REFRESH_BEFORE_EXPIRY_S)
        sub = payload.get("sub")
        self._subject = sub if isinstance(sub, str) else None
        log.debug(
            "brutor.auth: new %s token%s, expires at %d (in %d s)",
            self.source,
            " (exchanged)" if self.exchange else "",
            int(expires_at),
            int(lifetime),
        )
        return token

    def headers(self, method: str | None = None, url: str | None = None) -> dict[str, str]:
        """The request's credential headers, plus ``X-Tenant-ID`` and ``X-Resource-Group`` when set.

        ``Authorization: Bearer <token>``; with ``dpop``, ``Authorization: DPoP <token>``
        and a ``DPoP`` proof for this ``method`` and ``url`` (both required); with
        ``mtls`` and no exchange, no ``Authorization`` at all (the certificate is
        the credential).
        """
        return self._request_headers(method, url, None)

    def _request_headers(self, method: str | None, url: str | None, nonce: str | None) -> dict[str, str]:
        if url is not None and self._gateway is not None:
            self._gateway.relative_path(url)  # ValueError off the gateway: credentials stay on it
            if self._gateway.is_exchange(url):
                raise ValueError("the token exchange is the SDK's own request: it is not signed for callers")
        out: dict[str, str] = {}
        if self._prover is not None:
            if not method or not url:
                raise ValueError("with dpop, headers() needs the request's method and url")
            token, key = self._bound()
            out["Authorization"] = f"DPoP {token}"
            out["DPoP"] = self._prover.proof(method, url, access_token=token, key=key, nonce=nonce)
        elif not (self.mtls and not self.exchange):
            out["Authorization"] = f"Bearer {self.token()}"
        if self.tenant_id:
            out["X-Tenant-ID"] = self.tenant_id
        if self.resource_group:
            out["X-Resource-Group"] = self.resource_group
        return out

    def _bound(self) -> tuple[str, DpopKey]:
        """The token and the key it is bound to, read together (an invalidate cannot come between)."""
        assert self._prover is not None  # noqa: S101 (dpop only)
        with self._lock:
            return self._token_locked(), self._prover.key()

    def _dpop_prover(self, what: str) -> Prover:
        if self._prover is None:
            raise ValueError(f"{what} needs dpop=True")
        return self._prover

    def dpop_proof(self, method: str, url: str) -> str:
        """A DPoP proof for one request: ``htu`` is the public URL followed by the URL's path (query and
        fragment removed), ``ath`` binds the current token (none for the token exchange itself), and
        ``nonce`` is the last ``DPoP-Nonce`` the gateway sent for the request's origin and audience."""
        prover = self._dpop_prover("dpop_proof")
        if prover.audience(url) == "token":
            return prover.proof(method, url, access_token=None)
        token, key = self._bound()
        return prover.proof(method, url, access_token=token, key=key)

    @property
    def dpop_jkt(self) -> str | None:
        """The RFC 7638 thumbprint of the DPoP public key (the ``cnf.jkt`` of a bound token); None without dpop."""
        return self._prover.key().jkt if self._prover is not None else None

    def observe(self, url: str, status: int, headers: Any, body: bytes | None = None) -> bool:
        """Keep the answer's ``DPoP-Nonce``; True when the answer is ``use_dpop_nonce``.

        For callers who send requests themselves with ``headers()``: call it with
        every answer from the gateway, and on True send the request once more with
        new ``headers()`` (they carry the new nonce). ``headers`` is any mapping or
        message of the answer's headers; ``body`` is needed for the token exchange only.
        """
        return self._observe(url, status, headers, body) is not None

    def _observe(self, url: str, status: int, headers: Any, body: bytes | None) -> str | None:
        return self._dpop_prover("observe").observe(url, status, headers, body)

    def _fresh_nonce(self, headers: Any) -> str | None:
        return self._dpop_prover("a DPoP nonce").fresh_nonce(headers)

    def ssl_context(self) -> ssl.SSLContext:
        """The mTLS client context: TLS 1.3, the current X.509-SVID, the gateway verified.

        One context for the life of this object: it follows every SVID and trust
        bundle rotation, so it can be given to a long-lived client
        (``httpx.Client(verify=auth.ssl_context())``).
        """
        if self._mtls is None:
            raise ValueError("ssl_context() needs mtls=True")
        return self._mtls.context()

    def httpx_auth(self) -> Any:
        """An ``httpx.Auth`` that signs every request (sync and async clients)."""
        return _adapters.httpx_auth(self)

    def requests_auth(self) -> Any:
        """A ``requests`` auth that signs every request (``session.auth = auth.requests_auth()``)."""
        return _adapters.requests_auth(self)

    def requests_adapter(self) -> Any:
        """A ``requests`` transport adapter whose connections use ``ssl_context()`` (mtls=True)."""
        if self._mtls is None:
            raise ValueError("requests_adapter() needs mtls=True")
        return _adapters.requests_adapter(self)

    def invalidate(self) -> None:
        """Drop the cached token and, with dpop, the key pair; the next call makes new ones."""
        with self._lock:
            self._clear()
            if self._prover is not None:
                self._prover.drop_key()

    def close(self) -> None:
        """Stop the Workload API source and remove the mTLS files. Also done at exit."""
        if self._mtls is not None:
            self._mtls.close()

    def __enter__(self) -> WorkloadAuth:
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None:
        self.close()

    def _mtls_material_dir(self) -> Any:
        return self._mtls.directory if self._mtls is not None else None

    def _clear(self) -> None:
        self._token = None
        self._subject = None
        self._expires_at = 0.0
        self._refresh_at = 0.0

    def _fetch(self, now: float) -> tuple[str, dict[str, Any], float]:
        try:
            credential = _sources.fetch(self._settings)
        except WorkloadTokenError:
            raise
        except Exception as e:
            raise WorkloadTokenError(f"the {self.source} source failed ({type(e).__name__})") from None
        if self.exchange:
            assert self.gateway_url is not None  # noqa: S101 (checked at construction)
            subject_type = _exchange.SUBJECT_TOKEN_TYPES[self.source]
            if subject_type != _exchange.AWS_SIGNED_REQUEST:
                subject_exp = _jwt.expiry(_jwt.claims(credential, "workload token"), "workload token")
                if subject_exp <= now:
                    raise WorkloadTokenError("the workload token has expired")
            mtls_exchange = self._mtls is not None and self.gateway_url.lower().startswith("https://")
            token = _exchange.exchange(
                gateway_url=self.gateway_url,
                subject_token=credential,
                subject_token_type=subject_type,
                tenant_id=self.tenant_id,
                resource_group=self.resource_group,
                timeout=self.timeout,
                context=self.ssl_context() if mtls_exchange else None,
                prover=self._prover,
                key=self._prover.key() if self._prover is not None else None,
            )
            what = "issued token"
        else:
            token, what = credential, "workload token"
        payload = _jwt.claims(token, what)
        expires_at = _jwt.expiry(payload, what)
        if expires_at <= now:
            raise WorkloadTokenError(f"the {what} has expired")
        return token, payload, expires_at

    def __repr__(self) -> str:
        return (
            f"WorkloadAuth(source={self.source!r}, subject={self._subject!r}, expires_at={self._expires_at!r}, "
            f"dpop={self.dpop!r}, mtls={self.mtls!r})"
        )

    __str__ = __repr__

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        _never_serialised()

    def __copy__(self) -> NoReturn:
        _never_serialised()

    def __deepcopy__(self, memo: object) -> NoReturn:
        _never_serialised()


def _check_combinations(
    *, dpop: bool, exchange: bool | None, public_url: str | None, mtls: bool, pinned: tuple[str | None, str | None]
) -> None:
    """Arguments that cannot go together are a programming error: ValueError."""
    if dpop and exchange is False:
        raise ValueError("dpop=True proves the key at the token exchange: it cannot be used with exchange=False")
    if public_url is not None and not dpop:
        raise ValueError("public_url is the base of DPoP proofs: it applies with dpop=True")
    if any(p is not None for p in pinned) and not mtls:
        raise ValueError(
            "gateway_ca_file and gateway_spiffe_id verify the gateway over mTLS: they apply with mtls=True"
        )


def _source_settings(
    *,
    chosen: str,
    audience: str,
    timeout: float,
    aws_region: str | None,
    aws_sts_fips: bool,
    needs: dict[str, tuple[str | None, str, str]],
) -> _sources.Settings:
    """The source's settings; ``needs``: the one setting each source cannot do without (argument, variable, field)."""
    extra: dict[str, str] = {}
    if chosen in needs:
        argument, variable, field = needs[chosen]
        value = _pick(argument, variable)
        if not value:
            raise WorkloadTokenError(f"the {chosen} source needs {field}= or {variable}")
        extra[field] = value
    return _sources.Settings(
        source=chosen, audience=audience, timeout=timeout, aws_region=aws_region, aws_sts_fips=aws_sts_fips, **extra
    )


def _clock() -> float:
    """The wall clock of DPoP proofs: the module's ``_now``, read at each call (tests replace it)."""
    return _now()


def _never_serialised() -> NoReturn:
    raise TypeError("WorkloadAuth holds its token and keys in memory only; it is never serialised or copied")


def _new_prover(public_url: str, gateway_url: str) -> Prover:
    try:
        dpop = importlib.import_module("brutor.auth._dpop")
    except ImportError:
        raise WorkloadTokenError("dpop needs cryptography: pip install 'brutor-agent-auth[pop]'") from None
    try:
        dpop.normalise_htu(public_url)
    except ValueError as e:
        code = getattr(e, "code", "unparseable")
        raise ValueError(
            f"public_url must be an http or https URL without query, fragment or userinfo ({code})"
        ) from None
    prover: Prover = dpop.Prover(public_url=public_url, gateway_url=gateway_url, clock=_clock)
    return prover


_shared: dict[tuple[tuple[str, Hashable], ...], WorkloadAuth] = {}
_shared_lock = threading.Lock()


def workload_token(**kwargs: Any) -> str:
    """A token valid now, from one ``WorkloadAuth`` per distinct arguments for the whole process."""
    key = tuple(sorted(kwargs.items()))
    with _shared_lock:
        auth = _shared.get(key)
        if auth is None:
            auth = WorkloadAuth(**kwargs)
            _shared[key] = auth
    return auth.token()


def _reset_shared() -> None:
    with _shared_lock:
        _shared.clear()
