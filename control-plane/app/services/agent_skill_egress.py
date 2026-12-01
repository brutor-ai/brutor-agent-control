# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A skill version's egress allow-list: where its scripts may connect.

The default is an empty list, which allows no network at all. Each rule
allows connections to one destination on the ports it lists:

* `{"host": "api.example.com", "ports": [443]}`: a DNS name, lowercase ASCII
  (an internationalised name in its `xn--` form). `*.example.com` allows
  every name below `example.com` (not `example.com` itself), and needs at
  least two labels below the `*`. IP literals (use a network), single-label
  names, a name private by definition (`localhost`, `*.internal`, `*.local`,
  `*.home.arpa`, the cloud metadata names, reverse-DNS names, ...) and a name
  that spells out an address that is not public (`10.0.0.1.nip.io`,
  `app-10-0-0-1.sslip.io`) are refused, unless the operator declared the
  name (below).
* `{"cidr": "8.8.4.0/24", "ports": [443]}`: an IPv4 or IPv6 network with
  no host bits set, every address of which is public. A network that covers
  even one address that is not public (private, shared/CGNAT, loopback,
  link-local and the cloud metadata services (also the Azure WireServer
  ``168.63.129.16``, which is in public space), unique-local, documentation,
  benchmarking, reserved, multicast, and an IPv4 address of those embedded in
  IPv6 by NAT64, 6to4 or Teredo) is refused unless the operator declared it
  (below); `/0` and an IPv4 network written as IPv6 (`::ffff:a.b.c.d/n`) are
  refused always.

Private destinations are operator-only: the operator declares the private
networks and names skills may reach in one install setting,
`BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS`, which the skill runner and
this Control Plane both read (through their registries, with the same parse:
the cases both test are `skill-runner/tests/vectors/egress_private_destinations.json`).
A rule that reaches an address that is not public is saved only inside it:

* a network rule when each of its addresses that is not public lies inside
  the declared networks (together: two adjacent declared /25 hold a /24);
  one that covers a cloud metadata address only when it is exactly that
  address and the operator declared exactly that address (a /32 or /128);
  one that covers loopback, unspecified, multicast or broadcast (also in an
  IPv6 form that carries one) never;
* a host rule whose name is private (`*.svc.cluster.local`, `git.corp.internal`,
  `10-20-0-5.sslip.io`) only when the operator declared that name (`*.x`
  covers every name strictly below `x`, and a `*.` rule at or below it), and
  a name that spells out an address only when that address is reached too.

The runner enforces the same list at connect time: an address that is not
public is reached only inside a declared network and, by a name, only when
the name is declared too (a name alone opens nothing). Empty or unset: no
private destination at all. The address classes are the skill runner's
(`skill-runner/src/egress.rs`, `is_public`, `is_metadata`, `NEVER_V4`,
`NEVER_V6`), defined once here and pinned against that source by
`tests/test_skill_egress_operator_only.py`.

`ports` defaults to `[443]`; 1 to 32 distinct ports, each 1-65535. At most
`MAX_RULES` rules; two rules for the same destination are refused.

The list is stored canonical (sorted, lowercase, ports ascending), so the
version's content manifest lists it identically every time. The skill runner
enforces it through its egress proxy: a host rule allows the name; the
addresses it resolves to must be public, unless the operator opened a
network that covers them.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable, Optional

MAX_RULES = 64
MAX_PORTS = 32
DEFAULT_PORTS = (443,)
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_RULE_KEYS = frozenset({"host", "cidr", "ports"})

#: The install setting that declares the private destinations skills may
#: reach, read by the skill runner and here. The operator's alone: nothing a
#: skill, version or tenant setting says reaches it.
OPERATOR_SETTING = "BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS"

_net = ipaddress.ip_network

#: IPv4 networks that are not public: the runner's `is_public`, in its order.
NOT_GLOBAL_V4 = (
    _net("0.0.0.0/8"), _net("10.0.0.0/8"), _net("100.64.0.0/10"), _net("127.0.0.0/8"),
    _net("169.254.0.0/16"), _net("172.16.0.0/12"), _net("192.0.0.0/24"), _net("192.0.2.0/24"),
    _net("192.88.99.0/24"), _net("192.168.0.0/16"), _net("198.18.0.0/15"), _net("198.51.100.0/24"),
    _net("203.0.113.0/24"), _net("224.0.0.0/4"), _net("240.0.0.0/4"),
)
#: Only global unicast can be a public IPv6 address...
GLOBAL_UNICAST_V6 = _net("2000::/3")
#: ...less these special ranges inside it.
NOT_GLOBAL_V6 = (
    _net("2001::/23"), _net("2001:db8::/32"), _net("2002::/16"), _net("3fff::/20"), _net("2001:20::/28"),
)
#: NAT64 (well-known prefix): as public as the IPv4 address it carries.
NAT64 = _net("64:ff9b::/96")
#: The cloud metadata services: the runner's `is_metadata`, the Core Gateway's
#: set (the instance metadata address, the Azure WireServer, Alibaba Cloud's,
#: the AWS IPv6 platform range). Never public, wherever they lie: a public
#: network that covers one is refused, naming it.
METADATA_NETWORKS = (
    _net("169.254.169.254/32"), _net("168.63.129.16/32"), _net("100.100.100.200/32"), _net("fd00:ec2::/32"),
)

_CLASS_NAMES = {
    "0.0.0.0/8": "'this network' (0.0.0.0/8)", "10.0.0.0/8": "private (10.0.0.0/8)",
    "100.64.0.0/10": "shared, carrier-grade NAT (100.64.0.0/10)", "127.0.0.0/8": "loopback (127.0.0.0/8)",
    "169.254.0.0/16": "link-local, the cloud metadata services (169.254.0.0/16)",
    "172.16.0.0/12": "private (172.16.0.0/12)", "192.0.0.0/24": "IETF protocol assignments (192.0.0.0/24)",
    "192.0.2.0/24": "documentation (192.0.2.0/24)", "192.88.99.0/24": "6to4 relay anycast (192.88.99.0/24)",
    "192.168.0.0/16": "private (192.168.0.0/16)", "198.18.0.0/15": "benchmarking (198.18.0.0/15)",
    "198.51.100.0/24": "documentation (198.51.100.0/24)", "203.0.113.0/24": "documentation (203.0.113.0/24)",
    "224.0.0.0/4": "multicast (224.0.0.0/4)", "240.0.0.0/4": "reserved and broadcast (240.0.0.0/4)",
    "2001::/23": "IETF protocol assignments, Teredo among them (2001::/23)",
    "2001:db8::/32": "documentation (2001:db8::/32)", "2002::/16": "6to4, an embedded IPv4 address (2002::/16)",
    "3fff::/20": "documentation (3fff::/20)", "2001:20::/28": "ORCHIDv2 (2001:20::/28)",
}
# Outside global unicast, the kind a refusal names (first match).
_V6_OUTSIDE = (
    (_net("::1/128"), "loopback (::1)"), (_net("::/128"), "unspecified (::)"),
    (_net("::/96"), "IPv4-compatible (::/96)"), (_net("fc00::/7"), "unique-local (fc00::/7)"),
    (_net("fe80::/10"), "link-local (fe80::/10)"), (_net("fec0::/10"), "site-local (fec0::/10)"),
    (_net("ff00::/8"), "multicast (ff00::/8)"),
)
# Networks no setting opens, not even the operator's (the runner's
# `is_never_allowed`): said so, so nobody asks the operator for them.
_NEVER = (
    _net("0.0.0.0/8"), _net("127.0.0.0/8"), _net("224.0.0.0/4"), _net("255.255.255.255/32"),
    _net("::/128"), _net("::1/128"), _net("ff00::/8"),
)

#: Names inside a private network by definition: special-use names (the IANA
#: special-use, multicast DNS and home-network registries, ICANN's `.internal`), the reverse-DNS zones, the
#: private-use names in common use, and the cloud metadata names.
PRIVATE_NAME_SUFFIXES = (
    "localhost", "local", "internal", "home.arpa", "localdomain", "lan", "intranet", "corp", "home",
    "private", "in-addr.arpa", "ip6.arpa", "metadata.goog",
)


def _first_non_public(network) -> Optional[str]:
    """The kind of the first address of `network` that is not public, as the
    skill runner decides it, or None when every address is public."""
    for n in METADATA_NETWORKS:
        if n.version == network.version and network.overlaps(n):
            return f"a cloud metadata address ({n})"
    if network.version == 4:
        for n in NOT_GLOBAL_V4:
            if network.overlaps(n):
                return _CLASS_NAMES[str(n)]
        return None
    if network.subnet_of(NAT64):
        v4 = ipaddress.IPv4Network(
            (int(network.network_address) & 0xFFFFFFFF, network.prefixlen - 96)
        )
        inner = _first_non_public(v4)
        return None if inner is None else f"NAT64 of {inner}"
    if network.overlaps(NAT64):
        return "addresses around NAT64 (64:ff9b::/96) that are outside global unicast (2000::/3)"
    if not network.subnet_of(GLOBAL_UNICAST_V6):
        for n, name in _V6_OUTSIDE:
            if network.overlaps(n):
                return name
        return "outside global unicast (2000::/3)"
    for n in NOT_GLOBAL_V6:
        if network.overlaps(n):
            return _CLASS_NAMES[str(n)]
    return None


def network_is_public(network) -> bool:
    """Is every address of `network` public to the skill runner?"""
    return _first_non_public(network) is None


def _operator_only(rule: str, kind: str) -> "EgressRefused":
    return EgressRefused(
        f"the egress rule {rule!r} reaches {kind}, which is not public and not inside the private "
        f"destinations the operator declared. Private networks and names are operator-only: a skill's "
        f"allow-list reaches one only inside {OPERATOR_SETTING}, which the operator sets for the "
        f"installation"
    )


def _metadata_refused(rule: str, kind: str) -> "EgressRefused":
    return EgressRefused(
        f"the egress rule {rule!r} reaches {kind}. A cloud metadata address is reached only by a rule "
        f"that is exactly that address, when the operator declared exactly that address in "
        f"{OPERATOR_SETTING}"
    )


def _never_refused(rule: str, kind: str) -> "EgressRefused":
    return EgressRefused(
        f"the egress rule {rule!r} reaches {kind}, which a skill may never reach: no setting opens it, "
        f"not even the operator's {OPERATOR_SETTING}"
    )


_DOTTED_V4 = re.compile(r"(?:^|\.)((?:\d{1,3}\.){3}\d{1,3})(?:\.|$)")
_DASHED_V4 = re.compile(r"(?:^|[.-])(\d{1,3}-\d{1,3}-\d{1,3}-\d{1,3})(?:\.|$)")


def _spelled_out_addresses(host: str) -> Iterable[ipaddress.IPv4Address]:
    """The IPv4 addresses a wildcard-DNS name spells out (`10.0.0.1.nip.io`,
    `app-10-0-0-1.sslip.io`), which such services resolve to."""
    labels = host.split(".")
    for i in range(len(labels) - 3):
        quad = labels[i:i + 4]
        if all(q.isdigit() for q in quad):
            try:
                yield ipaddress.IPv4Address(".".join(quad))
            except ValueError:
                pass
    for match in _DASHED_V4.finditer(host):
        try:
            yield ipaddress.IPv4Address(match.group(1).replace("-", "."))
        except ValueError:
            pass


def _private_name(host: str) -> Optional[str]:
    named = host[2:] if host.startswith("*.") else host
    for suffix in PRIVATE_NAME_SUFFIXES:
        if named == suffix or named.endswith("." + suffix):
            return f"a name inside a private network (.{suffix})"
    for ip in _spelled_out_addresses(named):
        kind = _first_non_public(ipaddress.ip_network(ip))
        if kind is not None:
            return f"a name that spells out {ip}, {kind}"
    return None


class EgressRefused(ValueError):
    """A rule, or a list, that cannot be an egress allow-list."""


class EgressSettingRefused(ValueError):
    """A value of the operator's setting that is not a list of private
    destinations."""


# The IPv6 forms that carry an IPv4 address, as the runner reads them
# (`carried_ipv4`): (prefix, the bit at which the IPv4 address starts).
# Teredo's client, stored inverted in the last 32 bits, is `_teredo_client`.
_V4_CARRIERS = (
    (_net("::/96"), 96), (_net("::ffff:0:0:0/96"), 96), (_net("64:ff9b::/96"), 96),
    (_net("64:ff9b:1::/96"), 96), (_net("2002::/16"), 16), (_net("2001::/32"), 32),
)
_TEREDO = _net("2001::/32")


def _carries(network, v4) -> bool:
    """Does the IPv6 `network` hold an address that carries one of IPv4 `v4`?"""
    for prefix, at in _V4_CARRIERS:
        shift = 128 - at - 32
        carried = ipaddress.IPv6Network(
            (int(prefix.network_address) | (int(v4.network_address) << shift), at + v4.prefixlen)
        )
        if network.overlaps(carried):
            return True
    return _teredo_client(network, v4)


def _teredo_client(network, v4) -> bool:
    if not network.overlaps(_TEREDO):
        return False
    if network.prefixlen <= 96:
        return True
    inverted = (~int(v4.network_address) & 0xFFFFFFFF) & int(v4.netmask)
    low = int(network.network_address) & 0xFFFFFFFF
    common = min(network.prefixlen - 96, v4.prefixlen)
    mask = (0xFFFFFFFF << (32 - common)) & 0xFFFFFFFF if common else 0
    return (low & mask) == (inverted & mask)


def _never_kind(network) -> Optional[str]:
    """What of `network` no setting opens (the runner's `is_never_allowed`),
    or None."""
    for n in _NEVER:
        if n.version == network.version and network.overlaps(n):
            return f"{n}, which no setting opens"
    if network.version == 6:
        for n in _NEVER:
            if n.version == 4 and _carries(network, n):
                return f"an IPv6 form of {n}"
    return None


def _metadata_kind(network) -> Optional[str]:
    """The cloud metadata address `network` covers, itself or carried in an
    IPv6 form (the runner's `is_metadata`), or None."""
    for n in METADATA_NETWORKS:
        if n.version == network.version and network.overlaps(n):
            return f"a cloud metadata address ({n})"
    if network.version == 6:
        for n in METADATA_NETWORKS:
            if n.version == 4 and _carries(network, n):
                return f"a cloud metadata address ({n.network_address}, in an IPv6 form)"
    return None


def _name_matches(declared: str, name: str) -> bool:
    """The runner's `matches_name`: equal, or strictly below a `*.` entry."""
    if declared.startswith("*."):
        return name.endswith("." + declared[2:])
    return declared == name


_DECIMAL = re.compile(r"^(0|[1-9][0-9]*)$")


class OperatorDestinations:
    """The operator's private destinations (`OPERATOR_SETTING`): the
    runner's `OperatorNetworks`, with the same parse."""

    def __init__(self, networks=(), names=(), entries=()):
        self.networks = tuple(networks)
        self.names = tuple(names)
        self.entries = tuple(entries)

    def to_strings(self) -> list[str]:
        return list(self.entries)

    def holds_network(self, rule) -> Optional[str]:
        """None when every address of `rule` that is not public lies inside
        the declared networks, else the kind of the first one outside."""
        pieces = [rule]
        for declared in self.networks:
            if declared.version != rule.version:
                continue
            rest = []
            for piece in pieces:
                if piece.subnet_of(declared):
                    continue
                if declared.subnet_of(piece):
                    rest.extend(piece.address_exclude(declared))
                else:
                    rest.append(piece)
            pieces = rest
        for piece in sorted(pieces):
            kind = _first_non_public(piece)
            if kind is not None:
                return kind
        return None

    def declares_exactly(self, network) -> bool:
        return network in self.networks

    def holds_name(self, host: str) -> bool:
        """A name rule inside the declared names: an exact name matched by
        one, a `*.x` rule at or below a declared `*.` entry."""
        if host.startswith("*."):
            base = host[2:]
            return any(
                d.startswith("*.") and (base == d[2:] or base.endswith("." + d[2:])) for d in self.names
            )
        return any(_name_matches(d, host) for d in self.names)

    def reaches_address(self, ip) -> bool:
        """Would the runner reach `ip`, a non-public address, inside the
        declared networks?"""
        single = ipaddress.ip_network(ip)
        if _never_kind(single) is not None:
            return False
        if _metadata_kind(single) is not None:
            return self.declares_exactly(single)
        return self.holds_network(single) is None


def _parse_setting_network(entry: str):
    addr, prefix = entry.split("/", 1)
    if "%" in addr:
        raise EgressSettingRefused(f"{entry!r}: a network has no zone (%...)")
    try:
        address = ipaddress.ip_address(addr)
    except ValueError:
        raise EgressSettingRefused(f"{entry!r}: {addr!r} is not an IP address") from None
    if not _DECIMAL.match(prefix):
        raise EgressSettingRefused(f"{entry!r}: {prefix!r} is not a prefix length")
    length = int(prefix)
    if length == 0 or length > address.max_prefixlen:
        raise EgressSettingRefused(f"{entry!r}: /{length} is not allowed")
    if address.version == 6 and address.ipv4_mapped is not None:
        raise EgressSettingRefused(f"{entry!r}: write an IPv4 network as IPv4")
    try:
        network = ipaddress.ip_network(f"{address}/{length}", strict=True)
    except ValueError:
        raise EgressSettingRefused(f"{entry!r} has host bits set") from None
    for n in _NEVER:
        if n.version == network.version and network.overlaps(n):
            raise EgressSettingRefused(
                f"{entry!r} covers loopback, unspecified, multicast or broadcast addresses, which no setting opens"
            )
    return network


def _parse_setting_name(entry: str) -> str:
    if not entry.isascii():
        raise EgressSettingRefused(f"{entry!r} is not ASCII: give an internationalised name in its xn-- form")
    name = entry.lower()
    if len(name) > 253:
        raise EgressSettingRefused(f"{entry!r} is longer than 253 characters")
    try:
        ipaddress.ip_address(name.strip("[]"))
    except ValueError:
        pass
    else:
        raise EgressSettingRefused(f"{entry!r} is an IP address: declare it as a network ({name}/32 or /128)")
    labels = name[2:].split(".") if name.startswith("*.") else name.split(".")
    if not all(_LABEL.match(label) for label in labels):
        raise EgressSettingRefused(
            f"{entry!r} is not a name (letters, digits and '-' between dots; a '*' only as the whole first label)"
        )
    if len(labels) < 2:
        raise EgressSettingRefused(f"{entry!r} needs at least two labels")
    if labels[-1] == "localhost":
        raise EgressSettingRefused(f"{entry!r} is a localhost name, which no setting opens")
    return name


def parse_operator_setting(raw: Optional[str]) -> OperatorDestinations:
    """The setting's value as the runner parses it (`OperatorNetworks::parse`):
    comma-separated, each item trimmed, empty ones dropped; an item with a
    `/` is a network, any other a name."""
    networks, names, entries = [], [], []
    for entry in [i.strip() for i in (raw or "").split(",") if i.strip()]:
        if "/" in entry:
            network = _parse_setting_network(entry)
            networks.append(network)
            canonical_entry = f"{network.network_address}/{network.prefixlen}"
        else:
            canonical_entry = _parse_setting_name(entry)
            names.append(canonical_entry)
        if canonical_entry in entries:
            raise EgressSettingRefused(f"{entry!r} is listed twice")
        entries.append(canonical_entry)
    return OperatorDestinations(networks, names, entries)


def setting_problem(raw: str) -> Optional[str]:
    """What is wrong with a value of the setting, for the registry."""
    try:
        parse_operator_setting(raw)
    except EgressSettingRefused as e:
        return str(e)
    return None


def operator_destinations() -> OperatorDestinations:
    """The setting of this installation, read through the registry."""
    from app.env_vars import BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS

    return parse_operator_setting(BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS.string())


def _host(raw: Any, operator: OperatorDestinations) -> str:
    if not isinstance(raw, str) or not raw:
        raise EgressRefused("a host rule needs a host name")
    host = raw.strip().lower()
    if not host.isascii():
        raise EgressRefused(
            f"the host {raw!r} is not ASCII: give an internationalised name in its xn-- form"
        )
    if host.endswith("."):
        raise EgressRefused(f"the host {raw!r} ends with a dot; give it without")
    if len(host) > 253:
        raise EgressRefused(f"the host {raw!r} is longer than 253 characters")
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        raise EgressRefused(f"{raw!r} is an IP address: allow it as a network (cidr), for example {host}/32")
    labels = host.split(".")
    wildcard = labels[0] == "*"
    named = labels[1:] if wildcard else labels
    if any(not _LABEL.match(label) for label in named):
        raise EgressRefused(
            f"the host {raw!r} is not a DNS name (letters, digits and '-' between dots; "
            "a '*' only as the whole first label)"
        )
    if len(named) < 2:
        raise EgressRefused(
            f"the host {raw!r} needs at least two labels"
            + (" below the '*'" if wildcard else " (a single-label name resolves inside your network)")
        )
    private = _private_name(host)
    if private is None:
        return host
    if not operator.holds_name(host):
        raise EgressRefused(
            f"the egress rule {host!r} reaches {private}, and the operator declared no such name. Private "
            f"networks and names are operator-only: a skill's allow-list reaches one only inside "
            f"{OPERATOR_SETTING}, which the operator sets for the installation"
        )
    for ip in _spelled_out_addresses(host[2:] if host.startswith("*.") else host):
        if _first_non_public(ipaddress.ip_network(ip)) is not None and not operator.reaches_address(ip):
            raise _operator_only(host, f"a name that spells out {ip}, outside the declared networks")
    return host


def _network(raw: Any, operator: OperatorDestinations) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise EgressRefused("a network rule needs a cidr")
    text = raw.strip()
    if "%" in text:
        raise EgressRefused(f"{raw!r} has a zone (%...); a network rule names a network only")
    try:
        network = ipaddress.ip_network(text, strict=True)
    except ValueError as e:
        raise EgressRefused(f"{raw!r} is not a network with its host bits clear ({e})") from None
    if network.prefixlen == 0:
        raise EgressRefused(f"{raw!r} is every address; name the networks the skill needs")
    if network.version == 6 and network.subnet_of(_net("::ffff:0:0/96")):
        v4 = ipaddress.IPv4Network((int(network.network_address) & 0xFFFFFFFF, network.prefixlen - 96))
        raise EgressRefused(
            f"the egress rule {raw!r} is an IPv4 network written as IPv6: write it as IPv4 ({v4}); "
            "the skill runner matches IPv4 addresses against IPv4 rules (and only public networks, "
            "the operator opening any other)"
        )
    if _first_non_public(network) is None:
        return network.compressed
    rule = raw.strip()
    never = _never_kind(network)
    if never is not None:
        raise _never_refused(rule, never)
    metadata = _metadata_kind(network)
    if metadata is not None:
        if network.prefixlen == network.max_prefixlen and operator.declares_exactly(network):
            return network.compressed
        raise _metadata_refused(rule, metadata)
    outside = operator.holds_network(network)
    if outside is not None:
        raise _operator_only(rule, outside)
    return network.compressed


def _ports(raw: Any) -> list[int]:
    if raw is None:
        return list(DEFAULT_PORTS)
    if not isinstance(raw, list) or not raw:
        raise EgressRefused("ports is a non-empty list of port numbers")
    ports = set()
    for port in raw:
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise EgressRefused(f"{port!r} is not a port number (1-65535)")
        ports.add(port)
    if len(ports) > MAX_PORTS:
        raise EgressRefused(f"a rule lists at most {MAX_PORTS} ports")
    return sorted(ports)


def _rule(raw: Any, operator: OperatorDestinations) -> dict:
    if not isinstance(raw, dict):
        raise EgressRefused("a rule is an object with a host or a cidr, and ports")
    unknown = set(raw) - _RULE_KEYS
    if unknown:
        raise EgressRefused(f"a rule has no field {sorted(unknown)[0]!r} (it takes host or cidr, and ports)")
    if ("host" in raw) == ("cidr" in raw):
        raise EgressRefused("a rule names exactly one of host and cidr")
    ports = _ports(raw.get("ports"))
    if "host" in raw:
        return {"host": _host(raw["host"], operator), "ports": ports}
    return {"cidr": _network(raw["cidr"], operator), "ports": ports}


def canonical(rules: Optional[Iterable[Any]], operator: Optional[OperatorDestinations] = None) -> list[dict]:
    """The allow-list in its stored form, or `EgressRefused` with the reason.
    Judged against `operator`, by default the installation's setting."""
    if rules is None:
        return []
    if isinstance(rules, (str, bytes, dict)):
        raise EgressRefused("the egress allow-list is a list of rules")
    if operator is None:
        operator = operator_destinations()
    out = [_rule(r, operator) for r in rules]
    if len(out) > MAX_RULES:
        raise EgressRefused(f"an egress allow-list holds at most {MAX_RULES} rules")
    keys = [("host", r["host"]) if "host" in r else ("cidr", r["cidr"]) for r in out]
    seen = set()
    for key in keys:
        if key in seen:
            raise EgressRefused(f"{key[1]!r} is listed twice; give it once with all its ports")
        seen.add(key)
    return sorted(out, key=lambda r: (0, r["host"]) if "host" in r else (1, r["cidr"]))
