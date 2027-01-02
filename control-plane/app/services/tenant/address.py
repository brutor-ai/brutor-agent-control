# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The address a request came to, where addresses belong to tenants.

An installation has one address for everybody: nothing here is set, and every
question below is answered as if it had not been asked. An extension whose
tenants have an address each decides, in front of the application, whose the
address of a request is, and puts it here for that request (`at`). From then
on the address has the last word: a credential, a header, a path or a body
that means another tenant is refused.

**Who asks.**

* Whoever has verified a credential: `admits`. One that does not belong to the
  address is answered as one that nobody knows, in the same words, so that an
  address says nothing about the credentials of another.
* Whoever serves an object to somebody without a credential (a photo, an
  icon): `shows`.
* A sign-in, for the tenant it is for: `tenant_to_sign_in`.
* The origin checks, for the pages that may call this address: `origins`.
* Whoever writes an address down (a link, a callback, a card), for the
  tenant's own: `public_url`. It never comes from the request.
"""

from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Iterator, Optional, Sequence

from app.core.refusal import Refusal

# What a tenant's address can be for.
CONSOLE = "console"
GATEWAY = "gateway"
PORTAL = "portal"

#: In the path of a published address: the tenant whose address it is.
SELF = "self"


@dataclass(frozen=True)
class RequestAddress:
    """Whose the address of a request is."""

    #: The tenant whose address it is. None: no tenant's.
    tenant_id: Optional[str] = None
    #: The administrators of the installation itself sign in here.
    installation: bool = False
    #: The address as a browser writes it (`https://host`), when it has pages.
    origin: Optional[str] = None


_current: ContextVar[Optional[RequestAddress]] = ContextVar("brutor_request_address", default=None)


@contextmanager
def at(address: RequestAddress) -> Iterator[None]:
    """Serve what is inside as a request that came to `address`."""
    token = _current.set(address)
    try:
        yield
    finally:
        _current.reset(token)


def current() -> Optional[RequestAddress]:
    """The address of this request; None where addresses are nobody's."""
    return _current.get()


def admits(*, installation_wide: bool, tenant_id: Optional[str]) -> bool:
    """Whether a verified credential belongs to the address of this request:
    a tenant's to its tenant's, an administrator of the installation to the
    installation's own."""
    address = _current.get()
    if address is None:
        return True
    if installation_wide:
        return address.installation
    return bool(tenant_id) and tenant_id == address.tenant_id


def shows(tenant_id: Optional[str]) -> bool:
    """Whether something of `tenant_id` may be shown at this address to
    whoever has its link."""
    address = _current.get()
    return address is None or address.installation or (bool(tenant_id) and tenant_id == address.tenant_id)


def signs_in(admin_type: Optional[str]) -> bool:
    """Whether administrators of this type (`tenant`, `system`) sign in at
    this address; None: whoever it may be."""
    address = _current.get()
    return address is None or admin_type is None or (admin_type == "tenant") is not address.installation


def mismatch() -> Refusal:
    """The request names a tenant that is not the address's. The same for a
    tenant that exists and one that does not."""
    return Refusal(403, "tenant_mismatch", "This request names another tenant than the one this address belongs to.")


def tenant_to_sign_in(named: Optional[str]) -> Optional[str]:
    """The tenant a sign-in is for: the address's, which the sign-in need not
    name and may not contradict; `named` where addresses are nobody's."""
    address = _current.get()
    if address is None:
        return named
    if address.tenant_id is None or (named and named not in (SELF, address.tenant_id)):
        raise mismatch()
    return address.tenant_id


def bound(secret: str) -> str:
    """`secret` as it is hashed: tied to the address it was made at, so that it
    is unknown at every other one."""
    address = _current.get()
    return secret if address is None else f"{address.tenant_id or ''}\n{secret}"


def origins() -> Sequence[str]:
    """The origins of the pages that may use this address with a session: its
    own; `BRUTOR_CORS_ORIGINS` where addresses are nobody's."""
    address = _current.get()
    if address is not None:
        return (address.origin,) if address.origin else ()
    from app.env_vars import BRUTOR_CORS_ORIGINS

    return BRUTOR_CORS_ORIGINS.items()


def public_url(tenant_id: Optional[str], surface: str, db: Any = None) -> Optional[str]:
    """The tenant's own address for `surface`, without a trailing slash; None
    where tenants have none, and the installation's one address is meant.
    `db`: a session whose uncommitted writes count, for a tenant in the making."""
    from app.composition.hooks import HOOKS, TENANT_ADDRESS

    hook = HOOKS.one(TENANT_ADDRESS)
    return hook(tenant_id=tenant_id, surface=surface, db=db) if hook is not None and tenant_id else None
