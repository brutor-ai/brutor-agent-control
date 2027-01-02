# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Outbound destination policy: the Control Plane's half of the SSRF guard.

A URL an administrator enters (an MCP server, a model endpoint, an agent, an
IdP, a webhook, a registry, a connector) is fetched with the deployment's own
network position. Left open, it reaches the deployment's database, Redis,
object store and the cloud metadata service. The rules are the Core
Gateway's (`brutor-gateway-core/src/services/outbound_policy.rs`) and KB
Connector Sync's, under the same setting:

* always refused, whatever the allow-list says: link-local (169.254/16,
  fe80::/10), where every cloud metadata service lives (169.254.169.254), the
  platform endpoints outside it (the Azure WireServer ``168.63.129.16``, the
  Alibaba Cloud metadata service ``100.100.100.200``, the AWS IPv6 platform
  range ``fd00:ec2::/32``), "this network" (0/8), the unspecified and
  broadcast addresses and multicast;
* refused by default: loopback, RFC 1918, carrier-grade NAT (100.64/10),
  IPv6 unique-local (fc00::/7) and site-local (fec0::/10), the local-use
  NAT64 prefix (``64:ff9b:1::/48``), Teredo (``2001::/32``; always when the
  server or client IPv4 address it carries is always refused), and a host
  name that resolves only to such addresses;
* ``BRUTOR_OUTBOUND_ALLOW_HOSTS`` lists what is allowed besides: a host name
  (every address it resolves to but the always-refused ones), ``*.domain``
  (the domain and its subdomains), an IP address or a CIDR range. An entry
  it cannot read refuses the start;
* the installation's list, "Allowed addresses" of the Admin Console, is added
  to that while it runs (`app/services/allowed_addresses.py`). An entry of it
  opens less than one of the setting: never an address of the installation's
  own services (`app/services/own_services.py`), whatever name led to it.

IPv4 carried in IPv6 (mapped, compatible, IPv4-translated ``::ffff:0:0/96``,
NAT64 ``64:ff9b::/96`` and the local-use ``64:ff9b:1::/96`` form, 6to4
``2002::/16``) is judged as the IPv4 address it carries.

A URL's host is read in one way everywhere (`url_reading`): as the WHATWG URL
parser that the Core Gateway uses reads it, and then stricter. The HTTP clients
are given each URL in a spelling that they read so too.

**Private networks of a tenant** (the hook point `TENANT_NETWORKS`,
`tenant_networks`): where a tenant may say that an address is reached through a
network of its own, its rules are asked before all of this. An address that one
covers goes through the network or fails: our DNS is not asked for it, and no
list and no proxy counts.

**Where every tenant has a list of its own** (the hook point
`TENANT_OUTBOUND`): the installation's tenants are strangers to each other, the
setting above is empty, and what is allowed besides public addresses is the
list of the tenant whose request or job this is (`as_tenant`, else the request's
own); the installation's list does not exist there. Work of no tenant is allowed
nothing private. The networks the hook names
as the installation's own are refused whatever a list says.

When a URL is saved, an IP-literal host is judged here; a host name is
judged where it is fetched, on every address it resolves to
(`app/services/outbound_http.py` here, the resolver in the Core Gateway and
KB Connector Sync), as the Core Gateway's `check_url` does.
"""


import ipaddress
import re
import socket
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, ContextManager, Iterable, Iterator, List, Optional, Tuple, Union
from urllib.parse import unquote_to_bytes, urlsplit

from fastapi import HTTPException
from app.services import tenant_networks, url_reading
from app.env_vars import BRUTOR_OUTBOUND_ALLOW_HOSTS, BRUTOR_OUTBOUND_LIST_LOCK_ENABLED

IP = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
Net = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]

#: The setting a refusal names.
ALLOW_SETTING = BRUTOR_OUTBOUND_ALLOW_HOSTS.name

REASON_RESERVED = "reserved address"
REASON_LINK_LOCAL = "link-local address (cloud metadata range)"
REASON_METADATA = "cloud metadata address"
REASON_LOOPBACK = "loopback address"
REASON_RFC1918 = "private (RFC 1918) address"
REASON_CGNAT = "carrier-grade NAT address"
REASON_ULA = "unique-local (private) address"
REASON_SITE_LOCAL = "site-local (private) address"
REASON_LOCAL_NAT64 = "local-use NAT64 (private) address"
REASON_TEREDO = "Teredo (IPv4 tunnel) address"
REASON_OWN_NETWORK = "address of the installation's own services"
#: Of an address that an entry of the installation's list would open. The
#: operator's setting may still allow it, so it is no reason of the ones below.
REASON_OWN_SERVICE = "address of a service the installation itself runs on"

#: Reasons no allow-list entry lifts.
ALWAYS_DENIED_REASONS = frozenset({REASON_RESERVED, REASON_LINK_LOCAL, REASON_METADATA, REASON_OWN_NETWORK})

#: Platform endpoints outside link-local, refused like it.
_METADATA_V4 = frozenset({
    ipaddress.IPv4Address("168.63.129.16"),  # Azure WireServer
    ipaddress.IPv4Address("100.100.100.200"),  # Alibaba Cloud metadata
})
_AWS_PLATFORM_V6 = ipaddress.ip_network("fd00:ec2::/32")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_ULA = ipaddress.ip_network("fc00::/7")
_SITE_LOCAL = ipaddress.ip_network("fec0::/10")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_LOCAL_NAT64 = ipaddress.ip_network("64:ff9b:1::/48")
_LOCAL_NAT64_96 = ipaddress.ip_network("64:ff9b:1::/96")
_SIX_TO_FOUR = ipaddress.ip_network("2002::/16")
_TEREDO = ipaddress.ip_network("2001::/32")
_IPV4_TRANSLATED = ipaddress.ip_network("::ffff:0:0:0/96")


def _teredo(ip: IP) -> tuple:
    """The server and client IPv4 addresses a Teredo address carries (the Teredo
    standard; the client's is stored inverted), or ``()``."""
    if not isinstance(ip, ipaddress.IPv6Address) or ip not in _TEREDO:
        return ()
    packed = ip.packed
    return (ipaddress.IPv4Address(packed[4:8]), ipaddress.IPv4Address(bytes(b ^ 0xFF for b in packed[12:])))


def _canonical(ip: IP) -> IP:
    """The IPv4 address an IPv6 address carries, or the address itself."""
    if isinstance(ip, ipaddress.IPv4Address):
        return ip
    if ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    packed = ip.packed
    if packed[:12] == bytes(12) and int(ip) > 1:  # IPv4-compatible, not :: or ::1
        return ipaddress.IPv4Address(packed[12:])
    if ip in _IPV4_TRANSLATED or ip in _NAT64 or ip in _LOCAL_NAT64_96:
        return ipaddress.IPv4Address(packed[12:])
    if ip in _SIX_TO_FOUR:
        return ipaddress.IPv4Address(packed[2:6])
    return ip


#: Why an entry that carries IPv4 in IPv6 has no place in a list that is written by hand.
WRITE_IPV4 = "it is an IPv4 address or range written as IPv6. Write the IPv4 one."


def _network(raw: str) -> Optional[Net]:
    """The address or CIDR range `raw`. An IPv4 address written as IPv6 is
    that address, in every form that carries one; an IPv4-mapped range
    (``::ffff:10.0.0.0/104``) is the range it maps. ``None``: neither, or a range
    of another form or one that begins before the IPv4 address does, of which
    it is not certain what it covers. The Core Gateway, KB Connector Sync and
    the MCP Registry read an entry the same way."""
    try:
        written = ipaddress.ip_interface(raw)
    except ValueError:
        return None
    network, address = written.network, written.ip
    carried = _canonical(address)
    if carried.version == address.version:
        return network
    if network.prefixlen == 128 or (address in _SIX_TO_FOUR and network.prefixlen >= 48):
        return ipaddress.ip_network(carried)
    if address.ipv4_mapped is not None and network.prefixlen >= 96:  # type: ignore[union-attr]
        return ipaddress.ip_network(f"{carried}/{network.prefixlen - 96}", strict=False)
    # The local-use NAT64 network itself: its other layouts carry nothing that is read as IPv4.
    if address == _LOCAL_NAT64.network_address and network.prefixlen < 96:
        return network
    return None


def carries_ipv4(entry: str) -> bool:
    """Whether `entry` is an address or range of IPv4 written as IPv6."""
    try:
        address = ipaddress.ip_interface(entry.strip().strip("[]")).ip
    except ValueError:
        return False
    return _canonical(address).version != address.version


def _parse_entry(entry: str) -> Union[str, Net, None]:
    """A network (address or CIDR), a host name or `*.domain` entry (str),
    or None when the entry is neither."""
    raw = entry.strip().rstrip(".").lower()
    network = _network(raw.strip("[]"))
    if network is not None:
        return network
    bare = raw[2:] if raw.startswith("*.") else raw
    if bare and not bare.startswith(".") and all(c.isalnum() or c in "-_." for c in bare) and bare.isascii():
        return raw
    return None


class EntryRefused(ValueError):
    """An entry that no list may have, and why."""

    def __init__(self, entry: str, why: str) -> None:
        super().__init__(f'"{entry}" cannot be allowed: {why}')
        self.entry, self.why = entry, why


#: The widest network one entry of a list may name: more is a mistake.
WIDEST = {4: 16, 6: 48}
#: Where an IPv6 address carries an IPv4 one (`_canonical`, `_teredo`).
_CARRIES_IPV4 = (ipaddress.ip_network("::/96"), ipaddress.ip_network("::ffff:0:0/96"), _IPV4_TRANSLATED, _NAT64,
                 _LOCAL_NAT64, _SIX_TO_FOUR, _TEREDO)
_LOOPBACK_V6 = ipaddress.ip_network("::1/128")


def checked_entry(entry: str, own_networks: Iterable[Net] = ()) -> str:
    """`entry` as a list holds it, or `EntryRefused`. The one check of every
    list that is written while the installation runs: the installation's
    (`allowed_addresses`) and, where tenants have one each, a tenant's."""
    if carries_ipv4(entry):
        raise EntryRefused(entry, WRITE_IPV4)
    parsed = _parse_entry(entry) if entry.strip() else None
    if parsed is None:
        raise EntryRefused(entry, "it is not a host name, *.domain, IP address or CIDR range.")
    if isinstance(parsed, str):
        bare = parsed[2:] if parsed.startswith("*.") else parsed
        if "." not in bare:
            raise EntryRefused(entry, "a name without a dot is one of our own services'.")
        if bare.endswith((".cluster.local", ".internal", ".localhost", ".local")) and parsed.startswith("*."):
            raise EntryRefused(entry, "it would allow names of our own network. Name one host.")
        return parsed
    if parsed.version == 6 and parsed != _LOOPBACK_V6 and any(parsed.overlaps(network) for network in _CARRIES_IPV4):
        raise EntryRefused(entry, WRITE_IPV4)
    if parsed.prefixlen < WIDEST[parsed.version]:
        raise EntryRefused(entry, f"a network is allowed from /{WIDEST[parsed.version]} on. Name a smaller one.")
    for own in own_networks:
        if own.version == parsed.version and own.overlaps(parsed):
            raise EntryRefused(entry, "our own services are in this network.")
    reason = _always_denied(parsed.network_address)
    if reason:
        raise EntryRefused(entry, f"it is a {reason}.")
    return str(parsed) if parsed.num_addresses > 1 else str(parsed.network_address)


def check_allow_list(raw: str) -> Optional[str]:
    """The registry's check of BRUTOR_OUTBOUND_ALLOW_HOSTS: what is wrong, or
    None. Never repeats the value."""
    for entry in raw.split(","):
        if entry.strip() and _parse_entry(entry) is None:
            if carries_ipv4(entry):
                return "an entry is an IPv4 range written as IPv6: write the IPv4 range"
            return "an entry is not a host name, *.domain, IP address or CIDR range"
    return None


@dataclass(frozen=True)
class TenantOutbound:
    """What one tenant's settings may lead to besides public addresses, and
    the installation's own networks, which they never may."""

    allowed: Tuple[str, ...] = ()
    own_networks: Tuple[Net, ...] = ()


_tenant: ContextVar[Optional[str]] = ContextVar("outbound_tenant", default=None)


@contextmanager
def as_tenant(tenant_id: str) -> Iterator[None]:
    """Judge by the list of `tenant_id` in this block: every job that calls
    out for a tenant. A request is judged by its own tenant's without it."""
    before = _tenant.set(tenant_id)
    try:
        yield
    finally:
        _tenant.reset(before)


def as_tenant_of(row: Any) -> ContextManager[None]:
    """`as_tenant` for the tenant that a stored thing belongs to: a system
    administrator's request, or a stranger's, is no tenant's own."""
    tenant_id = getattr(row, "tenant_id", None)
    return as_tenant(tenant_id) if isinstance(tenant_id, str) and tenant_id else nullcontext()


_ours: ContextVar[Tuple[Tuple[str, int], ...]] = ContextVar("outbound_ours", default=())


@contextmanager
def as_ourselves(*urls: str) -> Iterator[None]:
    """Judge a call of the installation's own, to `urls` that its operator's
    settings name and no tenant can choose (the cloud that sends its mail),
    whosever request it is made in: such a service may have a private address in
    our own network, and a tenant that binds its host to a private network does
    not stop it. Only the hosts of `urls` at their ports; never give it an address
    from a tenant's row. Nothing changes where BRUTOR_OUTBOUND_ALLOW_HOSTS holds."""
    before = _ours.set(tuple(url_reading.read_url(url) for url in urls))
    try:
        yield
    finally:
        _ours.reset(before)


_public_only: ContextVar[bool] = ContextVar("outbound_public_only", default=False)


@contextmanager
def public_only() -> Iterator[None]:
    """Judge an address that a server in a private network named: whatever is
    allowed besides public addresses is not for it to lead to."""
    token = _public_only.set(True)
    try:
        yield
    finally:
        _public_only.reset(token)


def whose() -> Optional[str]:
    """The tenant of this request or job."""
    from app.services.tenant.tenant_service import TenantContext

    return _tenant.get() or TenantContext.get_tenant_id()


def is_ours(host: str, port: Optional[int]) -> bool:
    """Whether this work calls `host` and `port` for the installation itself
    (`as_ourselves`)."""
    return (host.strip("[]").rstrip(".").lower(), port) in _ours.get()


def _of_tenant() -> Optional[TenantOutbound]:
    """What holds for this work; None where the setting is everybody's."""
    from app.composition.hooks import HOOKS, TENANT_OUTBOUND

    hook = HOOKS.one(TENANT_OUTBOUND)
    if hook is None:
        return None
    ours = _ours.get()
    if ours:
        return TenantOutbound(allowed=tuple(host for host, _ in ours)) if hook(tenant_id=None) is not None else None
    found: Optional[TenantOutbound] = hook(tenant_id=whose())
    return found


def tenants_have_their_own() -> bool:
    """Whether every tenant has a list of its own here."""
    return _of_tenant() is not None


def allow_hint() -> str:
    """Who can allow an internal MCP server, for a list of suggestions."""
    if tenants_have_their_own():
        return "The operator of the service can allow an internal MCP server for your account: ask support, and name the host"
    return how_to_allow().rstrip(".")


def _allow_list(entries: Optional[Iterable[str]] = None) -> tuple[List[str], List[Net]]:
    hosts: List[str] = []
    networks: List[Net] = []
    if entries is None and _public_only.get():
        entries = ()
    elif entries is None:
        own = _of_tenant()
        entries = own.allowed if own is not None else BRUTOR_OUTBOUND_ALLOW_HOSTS.items()
    for entry in entries:
        parsed = _parse_entry(entry) if entry and entry.strip() else None
        if isinstance(parsed, str):
            hosts.append(parsed)
        elif parsed is not None:
            networks.append(parsed)
    return hosts, networks


def state() -> object:
    """What is allowed now besides public addresses, to compare with what it
    was: a connection that was made under another state is not used again."""
    own = _of_tenant()
    if own is not None:
        return own
    from app.services import allowed_addresses

    return allowed_addresses.in_force()


def host_allowed(host: str, allow_hosts: Optional[Iterable[str]] = None) -> bool:
    """Whether `host` (a host name) is on the allow-list by name: the
    setting's, or the tenant's. Not the installation's list: `check_resolved`."""
    return name_matches(host, _allow_list(allow_hosts)[0])


def name_matches(host: str, entries: Iterable[str]) -> bool:
    """Whether one of the host name and `*.domain` `entries` names `host`."""
    h = host.rstrip(".").lower()
    for entry in entries:
        if entry.startswith("*."):
            suffix = entry[2:]
            if h == suffix or h.endswith("." + suffix):
                return True
        elif h == entry:
            return True
    return False


def _always_denied(ip: IP) -> Optional[str]:
    for carried in _teredo(ip):  # Teredo: refused always when an address it carries is
        reason = _always_denied(carried)
        if reason:
            return reason
    ip = _canonical(ip)
    if isinstance(ip, ipaddress.IPv4Address):
        if ip.packed[0] == 0 or ip == ipaddress.IPv4Address("255.255.255.255") or ip.is_multicast:
            return REASON_RESERVED
        if ip.is_link_local:
            return REASON_LINK_LOCAL
        if ip in _METADATA_V4:
            return REASON_METADATA
        return None
    if ip.is_unspecified or ip.is_multicast:
        return REASON_RESERVED
    if ip in ipaddress.ip_network("fe80::/10"):
        return REASON_LINK_LOCAL
    if ip in _AWS_PLATFORM_V6:
        return REASON_METADATA
    return None


def _default_denied(ip: IP) -> Optional[str]:
    if ip in _LOCAL_NAT64 and ip not in _LOCAL_NAT64_96:
        return REASON_LOCAL_NAT64
    ip = _canonical(ip)
    if ip.is_loopback:
        return REASON_LOOPBACK
    if isinstance(ip, ipaddress.IPv4Address):
        if any(ip in n for n in (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
                                 ipaddress.ip_network("192.168.0.0/16"))):
            return REASON_RFC1918
        if ip in _CGNAT:
            return REASON_CGNAT
        return None
    if ip in _ULA:
        return REASON_ULA
    if ip in _SITE_LOCAL:
        return REASON_SITE_LOCAL
    if ip in _TEREDO:  # only an entry for the Teredo address itself lifts it
        return REASON_TEREDO
    return None


def check_named_ip(ip: IP) -> Optional[str]:
    """A refusal reason for an address that a host name on the allow-list
    resolved to: only what is refused whatever a list says."""
    reason = _always_denied(ip)
    if reason:
        return reason
    own = _of_tenant()
    if own is not None:
        for carried in (ip, _canonical(ip), *_teredo(ip)):
            if any(carried in network for network in own.own_networks if carried.version == network.version):
                return REASON_OWN_NETWORK
    return None


def _by_the_list(ip: IP, host: Optional[str], reason: str) -> Optional[str]:
    """`reason`, for which an address is refused, after the installation's
    list was asked: None when an entry names the address, or `host`, that
    resolved to it."""
    if _public_only.get() or _of_tenant() is not None:
        return reason
    from app.services import allowed_addresses, own_services

    listed = allowed_addresses.in_force()
    named = host is not None and name_matches(host, listed.hosts)
    if not named and not any(_canonical(ip) in n for n in listed.networks):
        return reason
    ours = own_services.holds(ip) or (host is not None and own_services.named_by(host) is not None)
    return REASON_OWN_SERVICE if ours else None


def _check(ip: IP, allow_hosts: Optional[Iterable[str]], host: Optional[str]) -> Optional[str]:
    reason = check_named_ip(ip)
    if reason:
        return reason
    reason = _default_denied(ip)
    if reason is None or any(_canonical(ip) in n for n in _allow_list(allow_hosts)[1]):
        return None
    return reason if allow_hosts is not None else _by_the_list(ip, host, reason)


def check_ip(ip: IP, allow_hosts: Optional[Iterable[str]] = None) -> Optional[str]:
    """Return a refusal reason, or ``None`` when the address is permitted."""
    return _check(ip, allow_hosts, None)


def check_resolved(host: str, ip: IP) -> Optional[str]:
    """`check_ip` for an address that the host name `host` resolved to."""
    return check_named_ip(ip) if host_allowed(host) else _check(ip, None, host)


def resolve(host: str) -> List[IP]:
    """The addresses `host` resolves to now; [] when it does not resolve."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return []
    out: List[IP] = []
    for info in infos:
        try:
            out.append(ipaddress.ip_address(info[4][0].split("%", 1)[0]))
        except ValueError:
            continue
    return out


#: Why a URL has no normal form (the codes of `url_reading`).
_UNREADABLE = {
    "url_invalid": "not a valid URL",
    "url_scheme": "only http and https destinations are allowed",
    "host_number": "not a valid URL",
    "port_invalid": "not a valid URL: a port is a number from 1 to 65535",
}
_NO_HOST = re.compile(r"\s*https?:[/\\]*(?:[?#].*)?\s*", re.I | re.S)


def why_unreadable(url: str, error: url_reading.Unreadable) -> str:
    if error.code == "url_invalid" and _NO_HOST.fullmatch(url):
        return "URL has no host"
    return _UNREADABLE.get(error.code, "not a valid URL: no host has such a name")


def check_url(url: str, *, allow_hosts: Optional[Iterable[str]] = None) -> Optional[str]:
    """Return a refusal reason for ``url``, or ``None`` when it may be used."""
    if not url or not url.strip():
        return "URL is empty"
    try:
        found = url_reading.read(url)
    except url_reading.Unreadable as unreadable:
        return why_unreadable(url, unreadable)
    if allow_hosts is None:
        networks = tenant_networks.of_this_work()
        way = networks.way(url, tenant_networks.ADMINISTRATOR) if networks is not None else tenant_networks.INTERNET
        if networks is not None and isinstance(way, tenant_networks.Stop):
            return networks.explain(way.code, found.host, found.effective_port)
        if isinstance(way, tenant_networks.Through):
            return HTTPS_NEEDS_A_NAME if found.scheme == "https" and ":" in found.host else None
    try:
        address = ipaddress.ip_address(found.host)
    except ValueError:
        address = None
    if address is not None and (reason := check_ip(address, allow_hosts)):
        return reason
    # Something else than our clients may read the authority as `urlsplit` does
    # (`\\` is no delimiter there): an IP literal it finds is judged as well, so a
    # URL is refused when either reading reaches a refused address.
    try:
        other = urlsplit(url.strip()).hostname
        literal = ipaddress.ip_address(other) if other else None
    except ValueError:
        literal = None
    # A host name: judged where it is fetched, on every address it resolves to.
    return check_ip(literal, allow_hosts) if literal is not None else None


#: The gateway's HTTP client takes no such name in a private network.
HTTPS_NEEDS_A_NAME = tenant_networks.Reason(
    "https_needs_a_name",
    "In a private network an https URL needs a host name, not an IPv6 address. Write the server's name, or use its IPv4 address.")


#: Characters a plain path segment holds as they are (RFC 3986 pchar, less
#: ``@``), besides ``%XX`` escapes and the ``/`` between segments.
_PATH_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~!$&'()*+,;=:/")
#: Bytes an escape in an endpoint path must not stand for.
_PATH_ESCAPE_REFUSED = frozenset(b"/\\?#[]@%") | frozenset(range(0x20)) | {0x7F}
_MAX_DECODINGS = 8
MCP_ENDPOINT_PATH_REFUSED = (
    "mcp_endpoint_path must be a plain path such as /mcp: letters, digits, -._~!$&'()*+,;=: and %XX "
    "escapes in segments separated by single /, with no @, ?, #, \\, empty segment, dot-segment "
    "or control character"
)


def _fully_decoded(path: str) -> Optional[bytes]:
    """`path` percent-decoded until nothing changes (None past a handful of
    rounds), as the Core Gateway's `dot_segments` decodes it."""
    current = path.encode("utf-8")
    for _ in range(_MAX_DECODINGS):
        nxt = unquote_to_bytes(current)
        if nxt == current:
            return current
        current = nxt
    return None


def check_mcp_endpoint_path(path: Optional[str]) -> Optional[str]:
    """Why ``path`` (an MCP server's ``mcp_endpoint_path``) is refused, or
    None for a plain path. The Core Gateway joins it onto the base URL and
    refuses the same values (`services/mcp_upstream_url.rs`): concatenated,
    ``@169.254.169.254/latest`` would make the IP literal the host."""
    if path is None or path in ("", "/"):
        return None
    i = 0
    while i < len(path):
        c = path[i]
        if c == "%":
            pair = path[i + 1:i + 3]
            if len(pair) != 2 or any(h not in "0123456789abcdefABCDEF" for h in pair):
                return MCP_ENDPOINT_PATH_REFUSED
            if int(pair, 16) in _PATH_ESCAPE_REFUSED:
                return MCP_ENDPOINT_PATH_REFUSED
            i += 3
            continue
        if c not in _PATH_CHARS:
            return MCP_ENDPOINT_PATH_REFUSED
        i += 1
    inner = path[1:] if path.startswith("/") else path
    inner = inner[:-1] if inner.endswith("/") else inner
    if not inner or any(segment == "" for segment in inner.split("/")):
        return MCP_ENDPOINT_PATH_REFUSED
    decoded = _fully_decoded(inner)
    if decoded is None or any(b < 0x20 or b == 0x7F for b in decoded):
        return MCP_ENDPOINT_PATH_REFUSED
    decoded = bytes(b for b in decoded if b not in b"\t\n\r")
    if any(segment.startswith(b".") for segment in re.split(rb"[/\\\\]", decoded)):
        return MCP_ENDPOINT_PATH_REFUSED
    return None


def mcp_endpoint_path_or_raise(path: Optional[str]) -> Optional[str]:
    """``path`` when it is a plain path; ValueError (a 422 in a request
    model) otherwise."""
    reason = check_mcp_endpoint_path(path)
    if reason:
        raise ValueError(reason)
    return path


def refusal_message(url: str, what: str, reason: str) -> str:
    """What an administrator reads when a URL is refused: the URL (without
    any credential in it), why, and the setting that decides."""
    try:
        parts = urlsplit(url.strip())
        shown = parts._replace(netloc=parts.netloc.rsplit("@", 1)[-1]).geturl()
    except ValueError:
        shown = url
    if isinstance(reason, tenant_networks.Reason):
        # An address that a server named is not shown: it may be one inside a network.
        return f"{what}{f" '{shown}'" if reason.typed else ''} cannot be called ({reason.code}). {reason}"
    message = f"{what} '{shown}' is refused by the outbound destination policy: {reason}."
    return message + way_out(reason)


def way_out(reason: str) -> str:
    """What can be done about a refusal for `reason`, a sentence with a space
    in front, or nothing."""
    if isinstance(reason, tenant_networks.Reason):
        return ""
    if _of_tenant() is not None:
        if any(always in reason for always in ALWAYS_DENIED_REASONS):
            return " This range is never allowed."
        if "address" in reason:
            return (
                " It is not a public address. The operator of the service can allow it for your account: "
                "ask support, and name the host."
            )
        return ""
    if any(always in reason for always in ALWAYS_DENIED_REASONS):
        return f" This range is never allowed, whatever {ALLOW_SETTING} says."
    if REASON_OWN_SERVICE in reason:
        return f" {PAGE} never opens it. Only the operator can, in {ALLOW_SETTING}."
    if "address" in reason:
        return f" Private addresses are refused by default (SSRF). {how_to_allow()}"
    return ""


#: The page of the installation's list, as the Admin Console calls it.
PAGE = "Settings > Private addresses"


def how_to_allow() -> str:
    """Who allows an internal destination here, and where: a sentence."""
    grammar = "(a host name, *.domain, IP address or CIDR range)"
    if BRUTOR_OUTBOUND_LIST_LOCK_ENABLED.flag():
        return (f"The list of allowed addresses is locked here: ask whoever operates this installation to add the "
                f"internal destination to {ALLOW_SETTING} {grammar}.")
    return (f"To allow an internal destination, the administrator of the installation adds it in the Admin Console, "
            f"{PAGE}, or an operator adds it to {ALLOW_SETTING} {grammar}.")


def assert_allowed_url(url: str, what: str = "URL") -> None:
    """Raise HTTP 400 when ``url`` is refused by the outbound policy."""
    reason = check_url(url)
    if reason:
        raise HTTPException(status_code=400, detail=refusal_message(url, what, reason))


def assert_allowed_answer(url: str, answer_of: str, what: str = "URL") -> None:
    """HTTP 400 for a URL that the server at `answer_of` named and that is about
    to be saved, where it leads into a private network that this server is not
    in. Once it is saved, nobody can tell it from one that somebody typed."""
    networks = tenant_networks.of_this_work()
    if networks is None:
        return
    way, _ = tenant_networks.way_of(networks, url, tenant_networks.Asked("identity", answer_of=answer_of))
    if isinstance(way, tenant_networks.Stop):
        raise HTTPException(status_code=400, detail=refusal_message(url, what, networks.explain(way.code)))


def assert_allowed_urls_in(config: object, what: str = "connector config") -> None:
    """Walk a JSON-like config and check every http(s) URL string in it."""
    if isinstance(config, dict):
        for v in config.values():
            assert_allowed_urls_in(v, what)
    elif isinstance(config, (list, tuple)):
        for v in config:
            assert_allowed_urls_in(v, what)
    elif isinstance(config, str) and config.strip().lower().startswith(("http://", "https://")):
        assert_allowed_url(config, what)
