# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Addresses that a tenant's private network has.

An extension may let a tenant say that an address is reached through a network
of the tenant's own, and in no other way (the hook point `TENANT_NETWORKS`).
This module is what the outbound policy and its clients ask then. Without an
extension nothing here is used. The Core Gateway's is
`services/tenant_networks.rs`; the two promise the same, whatever `Networks`
answers:

* **Before anything else.** The rules are asked for every request and every
  redirect, before a list, before DNS and before a proxy of the installation's.
  An address that one covers goes through its network or fails.
* **Nobody else's connection.** Connections belong to the tenant, its rules and
  what the call is for.
* **Who named the address counts** (`Asked`). What a stranger names never enters
  a network, an answer of the internet leads into none, and a server's redirect
  in a network stays in it.
* **What is said** names a host only where an administrator of the tenant typed
  it (`Reason`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Optional, Protocol, Tuple, Union

from app.services.url_reading import Unreadable, read_url

#: What a call can be for. The other end may let only some of them in.
PURPOSES = frozenset({"mcp", "models", "a2a", "identity", "webhooks", "knowledge", "registry", "guardrails", "skills", "exports"})

RULES_UNKNOWN = "bridge_rules_unknown"
NOT_FOR_THIS_CALL = "bridge_not_for_this_call"
TARGET_CERTIFICATE = "bridge_target_certificate"
CONNECTION_LOST = "bridge_connection_lost"


class Reason(str):
    """Why an address of a private network was not called: a sentence for the
    tenant's administrator, with its code. `typed`: an administrator typed the
    address, so that it may be shown."""

    code: str
    typed: bool

    def __new__(cls, code: str, text: str, typed: bool = True) -> "Reason":
        made = super().__new__(cls, text)
        made.code, made.typed = code, typed
        return made


@dataclass(frozen=True)
class Asked:
    """What a client is for, and who named the addresses that it calls."""

    #: None: it says nothing, and enters no network.
    purpose: Optional[str] = None
    #: The addresses were read from an answer of the server at this URL: they lead
    #: to the internet or into the network that this server is in.
    answer_of: Optional[str] = None
    #: The addresses belong to the thing at this URL, and are called in a network
    #: at the same host and port only.
    beside: Optional[str] = None
    #: A stranger, an end user or a model named them.
    by_a_stranger: bool = False

    def __post_init__(self) -> None:
        if self.purpose is not None and self.purpose not in PURPOSES:
            raise ValueError(f"no purpose of a call: {self.purpose}")


@dataclass(frozen=True)
class NamedBy:
    """Who named one address. `kind`: administrator, other, answer or redirect;
    `network`: for the last two, the one the server is in."""

    kind: str
    network: Optional[str] = None


ADMINISTRATOR, OTHER = NamedBy("administrator"), NamedBy("other")


@dataclass(frozen=True)
class Through:
    """Through this network, or nowhere."""

    network: str


@dataclass(frozen=True)
class Stop:
    code: str


#: No rule covers the address: as without private networks.
INTERNET = None
Way = Union[Through, Stop, None]


@dataclass(frozen=True)
class Connection:
    """A connection into a network. `stream`: one of httpcore. `done`: its end is
    said once more here, and may be said twice; it never waits."""

    stream: Any
    done: Callable[[], None]


class Networks(Protocol):
    """The rules of one tenant, or what stands for them."""

    #: Whose rules these are, and which: equal only for the same tenant, rules
    #: and certificate authorities.
    identity: Tuple[Any, ...]

    def way(self, url: str, by: NamedBy) -> Way: ...

    def covers(self, host: str) -> bool:
        """Whether a rule covers a host (a name or an IP address) on any port;
        also while nobody knows."""

    def changes(self) -> int:
        """Goes up when a part of the way ends that a kept connection would hold."""

    def authorities(self, network: str) -> Optional[str]:
        """Certificate authorities (PEM) that are believed for this network's
        servers, and for no other."""

    def explain(self, code: str, host: Optional[str] = None, port: Optional[int] = None, network: Optional[str] = None) -> Reason:
        """The sentence of a code. `host` None: nobody of the tenant typed it."""

    def connect(self, network: str, host: str, port: int, purpose: str, timeout: float) -> Connection:
        """Connects to an address in the network. Raises `NotConnected`."""

    async def aconnect(self, network: str, host: str, port: int, purpose: str, timeout: float) -> Connection:
        """The same without waiting."""


class NotConnected(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def asked_for() -> bool:
    """Whether an extension answers at all."""
    from app.composition.hooks import HOOKS, TENANT_NETWORKS

    return HOOKS.one(TENANT_NETWORKS) is not None


def of_this_work() -> Optional[Networks]:
    """What holds for this request or job; None: nothing."""
    from app.composition.hooks import HOOKS, TENANT_NETWORKS
    from app.services import outbound_policy

    hook = HOOKS.one(TENANT_NETWORKS)
    if hook is None:
        return None
    found: Optional[Networks] = hook(tenant_id=outbound_policy.whose())
    return found


def is_bound(url: str) -> bool:
    """Whether the host of `url` belongs to a private network, or nobody knows."""
    networks = of_this_work()
    at = _at(url)
    return networks is not None and at is not None and networks.covers(at[0])


def _network_of(networks: Networks, url: Optional[str]) -> Optional[str]:
    way = networks.way(url, ADMINISTRATOR) if url else INTERNET
    return way.network if isinstance(way, Through) else None


def _at(url: str) -> Optional[Tuple[str, int]]:
    try:
        return read_url(url)
    except Unreadable:
        return None


def _is_ours(url: str) -> bool:
    from app.services import outbound_policy

    at = _at(url)
    return at is not None and outbound_policy.is_ours(*at)


def named_by(networks: Networks, url: str, asked: Asked, redirected_by: Optional[str] = None) -> NamedBy:
    if asked.by_a_stranger:
        return OTHER
    if redirected_by is not None:
        return NamedBy("redirect", _network_of(networks, redirected_by))
    if asked.answer_of is not None:
        return NamedBy("answer", _network_of(networks, asked.answer_of))
    if asked.beside is not None and (_at(url) is None or _at(url) != _at(asked.beside)):
        return OTHER
    return ADMINISTRATOR


def way_of(networks: Networks, url: str, asked: Asked, redirected_by: Optional[str] = None) -> Tuple[Way, NamedBy]:
    """Where a call goes, and who named its address."""
    by = named_by(networks, url, asked, redirected_by)
    if by == ADMINISTRATOR and _is_ours(url):
        return INTERNET, by
    way = networks.way(url, by)
    if isinstance(way, Through) and asked.purpose is None:
        way = Stop(NOT_FOR_THIS_CALL)
    return way, by


__all__ = ["ADMINISTRATOR", "Asked", "Connection", "INTERNET", "NamedBy", "Networks", "NotConnected", "OTHER", "PURPOSES", "Reason",
           "Stop", "Through", "Way", "asked_for", "is_bound", "named_by", "of_this_work", "way_of"]
