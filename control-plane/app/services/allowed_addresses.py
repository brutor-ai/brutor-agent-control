# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The installation's list of allowed addresses: private destinations the
administrator of a self-hosted installation allows while it runs, besides what
BRUTOR_OUTBOUND_ALLOW_HOSTS allows from the start.

The list is the table `outbound_allowed_addresses`. Four services judge
destinations by it, each in every copy: this one, the Core Gateway, KB Connector
Sync and the MCP Registry. Each reads it every two seconds or so and uses what
it read for five at most, so a change holds everywhere within about five
seconds, with nothing to restart and no message to miss. What cannot be read
allows nothing beyond the setting.

What an entry never opens: the ranges that are always refused, and the
installation's own services (`own_services`). An entry outside
BRUTOR_OUTBOUND_LIST_LIMITS holds nowhere, also when the limit was set after it.

Where every tenant has a list of its own (`outbound_policy`), this one does not
exist: nothing reads it, and it has no routes.
"""

from __future__ import annotations

import threading
import time
import ipaddress
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterable, List, Optional, Tuple, Union

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.database.models.allowed_address import AllowedAddress
from app.env_vars import BRUTOR_OUTBOUND_ALLOW_HOSTS, BRUTOR_OUTBOUND_LIST_LIMITS, BRUTOR_OUTBOUND_LIST_LOCK_ENABLED
from app.services import outbound_policy as policy
from app.services import own_services, url_reading
from app.services.outbound_policy import EntryRefused, Net

logger = BrutorLogger("allowed-addresses")

#: How often the list is read, and how long what was read may be used while it
#: cannot be read again. The same numbers as in the other three services.
READ_EVERY_SECS = 2.0
HOLDS_SECS = 5.0
#: The most entries.
MOST = 200


@dataclass(frozen=True)
class Listed:
    """What the entries in force allow."""

    hosts: Tuple[str, ...] = ()
    networks: Tuple[Net, ...] = ()


NOTHING = Listed()


# --- the limits -----------------------------------------------------------------------------


def within_limits(entry: Union[str, Net], limits: Optional[Iterable[str]] = None) -> bool:
    """Whether the operator's outer limits have room for `entry`: a network
    inside one of their networks, a name inside one of their names."""
    limits = BRUTOR_OUTBOUND_LIST_LIMITS.items() if limits is None else list(limits)
    if not limits:
        return True
    for limit in (policy._parse_entry(one) for one in limits):
        if isinstance(entry, str):
            if isinstance(limit, str) and (
                entry == limit
                or (limit.startswith("*.") and policy.name_matches(entry[2:] if entry.startswith("*.") else entry, [limit]))
            ):
                return True
        elif not isinstance(limit, str) and limit is not None and limit.version == entry.version:
            if entry.subnet_of(limit):  # type: ignore[arg-type]  # of one version
                return True
    return False


# --- for whoever connects ------------------------------------------------------------------------


def _not_over():
    return or_(AllowedAddress.expires_at.is_(None), AllowedAddress.expires_at > func.now())


def _read() -> Listed:
    from app.database import SessionLocal

    with SessionLocal() as db:
        entries = list(db.scalars(select(AllowedAddress.address).where(_not_over()).order_by(AllowedAddress.address)))
        if entries and db.get_bind().dialect.name == "postgresql":
            own_services.KNOWN.database = db.scalar(select(func.host(func.inet_server_addr())))
    hosts: List[str] = []
    networks: List[Net] = []
    for entry in entries:
        parsed = policy._parse_entry(entry)
        if parsed is None or not within_limits(parsed):
            continue
        if isinstance(parsed, str):
            hosts.append(parsed)
        else:
            networks.append(parsed)
    return Listed(tuple(hosts), tuple(networks))


class _Kept:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._listed = NOTHING
        #: When what is held was read, and when it was last tried.
        self._read_at: Optional[float] = None
        self._tried_at: Optional[float] = None
        self._failed = False

    def now(self) -> Listed:
        with self._lock:
            now = time.monotonic()
            if self._tried_at is None or now - self._tried_at >= READ_EVERY_SECS:
                try:
                    self._listed, self._read_at, self._failed = _read(), now, False
                except Exception:
                    # What cannot be read allows nothing, when what was read last is too old.
                    if not self._failed:
                        logger.exception("The list of allowed addresses could not be read")
                    self._failed = True
                    if self._read_at is None or now - self._read_at >= HOLDS_SECS:
                        self._listed, self._read_at = NOTHING, None
                self._tried_at = time.monotonic()
            return self._listed

    def forget(self) -> None:
        with self._lock:
            self._listed, self._read_at, self._tried_at, self._failed = NOTHING, None, None, False


KEPT = _Kept()


def in_force() -> Listed:
    """What the list allows now."""
    return KEPT.now()


# --- for whoever writes it ------------------------------------------------------------------------


def _refused(entry: str, why: str) -> Refusal:
    return Refusal(422, "address_refused", str(EntryRefused(entry, why)), address=entry)


def checked(entry: str) -> str:
    """`entry` as the list holds it, or the refusal that says why it has no
    place there."""
    try:
        name = policy.checked_entry(entry)
    except EntryRefused as refused:
        why = refused.why
        if "without a dot" in why:
            why += (" Use a name with a dot or the address. In Docker Compose a container also answers to "
                    "<container name>.<network name>.")
        raise _refused(entry, why) from None
    parsed = policy._parse_entry(name)
    assert parsed is not None
    if not within_limits(parsed):
        raise _refused(entry, "it is outside what the operator of this installation allows here "
                              f"({BRUTOR_OUTBOUND_LIST_LIMITS.name}).")
    if isinstance(parsed, str):
        ours = own_services.named_by(parsed)
        if ours is None and not parsed.startswith("*."):
            for address in policy.resolve(parsed):
                reason = policy._always_denied(address)
                if reason:
                    raise _refused(entry, f"it leads to a {reason}.")
                ours = ours or own_services.whose(address)
    else:
        if not any(parsed.overlaps(private) for private in _PRIVATE if private.version == parsed.version):
            raise _refused(entry, "it is a public address, and those need no entry.")
        ours = own_services.overlaps(parsed)
    if ours is not None:
        raise _refused(entry, f"it would open one of the installation's own services ({ours}).")
    return name


#: What is refused by default (`outbound_policy._default_denied`).
_PRIVATE = tuple(policy.ipaddress.ip_network(one) for one in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fec0::/10"))


def refuse_when_locked() -> None:
    if BRUTOR_OUTBOUND_LIST_LOCK_ENABLED.flag():
        raise Refusal(409, "list_locked", f"The list is locked by the operator of this installation "
                                          f"({BRUTOR_OUTBOUND_LIST_LOCK_ENABLED.name}). It can be read and not changed.")


def _later(moment: Optional[datetime]) -> Optional[datetime]:
    if moment is None:
        return None
    moment = moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
    if moment <= datetime.now(timezone.utc):
        raise Refusal(422, "expiry_is_over", "The entry would end before it begins. Choose a later moment.")
    return moment


def everything(db: Session) -> List[AllowedAddress]:
    return list(db.scalars(select(AllowedAddress).order_by(AllowedAddress.added_at, AllowedAddress.address)))


def one(db: Session, entry_id: str) -> AllowedAddress:
    found = db.scalar(select(AllowedAddress).where(AllowedAddress.id == entry_id).with_for_update())
    if found is None:
        raise Refusal(404, "address_not_found", "This entry is not in the list. Somebody may have removed it.")
    return found


def add(db: Session, address: str, reason: str, expires_at: Optional[datetime], by: str) -> AllowedAddress:
    """The new entry. Commits nothing."""
    name = checked(address)
    if db.scalar(select(AllowedAddress.id).where(AllowedAddress.address == name)) is not None:
        raise Refusal(409, "address_is_listed", f'"{name}" is in the list already. Change that entry.', address=name)
    if (db.scalar(select(func.count()).select_from(AllowedAddress)) or 0) >= MOST:
        raise Refusal(409, "list_is_full", f"The list holds {MOST} entries at most. Remove one that is not used.")
    entry = AllowedAddress(id=str(uuid.uuid4()), address=name, reason=reason, expires_at=_later(expires_at),
                           added_by=by, added_at=datetime.now(timezone.utc))
    db.add(entry)
    return entry


def is_over(entry: AllowedAddress) -> bool:
    ends = entry.expires_at
    if ends is None:
        return False
    return (ends if ends.tzinfo else ends.replace(tzinfo=timezone.utc)) <= datetime.now(timezone.utc)


def lasts_longer(entry: AllowedAddress, expires_at: Optional[datetime]) -> bool:
    """Whether `expires_at` lets `entry` hold longer than it does now."""
    if entry.expires_at is None:
        return False
    if expires_at is None:
        return True
    ends = entry.expires_at if entry.expires_at.tzinfo else entry.expires_at.replace(tzinfo=timezone.utc)
    return (expires_at if expires_at.tzinfo else expires_at.replace(tzinfo=timezone.utc)) > ends


def change(entry: AllowedAddress, reason: str, expires_at: Optional[datetime]) -> None:
    """Another reason, or another end. What it opens never changes."""
    ends = entry.expires_at
    if lasts_longer(entry, expires_at):
        checked(entry.address)
    if expires_at is not None and (ends is None or expires_at != ends):
        expires_at = _later(expires_at)
    entry.reason, entry.expires_at = reason, expires_at


def problem_of(entry: AllowedAddress) -> Optional[str]:
    """Why an entry that is stored holds nowhere, though it has not ended."""
    parsed = policy._parse_entry(entry.address)
    if parsed is None:
        return "It cannot be read."
    if not within_limits(parsed):
        return f"It is outside the operator's limits ({BRUTOR_OUTBOUND_LIST_LIMITS.name})."
    return None


# --- "test this address" --------------------------------------------------------------------------

PUBLIC, CONFIGURATION, LIST = "public", "configuration", "list"


@dataclass(frozen=True)
class Answer:
    """What the policy says of a destination. Nothing is connected to."""

    host: str
    allowed: bool
    because: str
    by: Optional[str] = None
    #: What to add to the list to allow it; None: nothing would.
    add: Optional[str] = None


def _by_setting(host: Optional[str], address: policy.IP) -> bool:
    hosts, networks = policy._allow_list(BRUTOR_OUTBOUND_ALLOW_HOSTS.items())
    return (host is not None and policy.name_matches(host, hosts)) or any(
        policy._canonical(address) in n for n in networks)


def asked(text: str) -> Answer:
    """The policy's answer about an address, a host name or a URL."""
    text = text.strip()
    try:
        shown = url_reading.read(text if "://" in text else f"http://{text}").host
    except url_reading.Unreadable:
        raise Refusal(422, "not_a_destination", "This is not a host name, an IP address or an http(s) URL.") from None
    name: Optional[str] = None
    try:
        addresses = [ipaddress.ip_address(shown)]
    except ValueError:
        name = shown
        addresses = policy.resolve(name)
    if not addresses:
        return Answer(shown, False, "The name does not resolve from the Control Plane, so nothing can be reached there.")
    refusals: List[str] = []
    by: Optional[str] = None
    for address in addresses:
        reason = policy.check_resolved(name, address) if name is not None else policy.check_ip(address)
        if reason is not None:
            refusals.append(reason)
        elif by is None:
            by = PUBLIC if policy._default_denied(address) is None else (
                CONFIGURATION if _by_setting(name, address) else LIST)
    if by is not None:
        because = {PUBLIC: "It is a public address. Those are always allowed.",
                   CONFIGURATION: f"The configuration allows it ({BRUTOR_OUTBOUND_ALLOW_HOSTS.name}).",
                   LIST: "An entry of this list allows it."}[by]
        if refusals:
            because += f" Other addresses of the name are refused: {refusals[0]}."
        return Answer(shown, True, because, by)
    reason = refusals[0]
    because = f"It leads to a {reason}." if name is not None else f"It is a {reason}."
    if reason in policy.ALWAYS_DENIED_REASONS:
        return Answer(shown, False, f"{because} This range is never allowed.")
    try:
        return Answer(shown, False, because, add=checked(shown))
    except Refusal as refused:
        return Answer(shown, False, f"{because} {refused.detail['message']}")


__all__ = [
    "Answer", "HOLDS_SECS", "KEPT", "Listed", "MOST", "READ_EVERY_SECS", "add", "asked", "change", "checked", "everything",
    "in_force", "is_over", "lasts_longer", "one", "problem_of", "refuse_when_locked", "within_limits",
]
