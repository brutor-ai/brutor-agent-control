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
  it cannot read refuses the start.

IPv4 carried in IPv6 (mapped, compatible, IPv4-translated ``::ffff:0:0/96``,
NAT64 ``64:ff9b::/96`` and the local-use ``64:ff9b:1::/96`` form, 6to4
``2002::/16``) is judged as the IPv4 address it carries.

A URL's host is read as the WHATWG URL parser the Core Gateway uses reads it
(`_url_host`): ``\\`` ends the authority of an http(s) URL, tab and newline are
dropped, and an IPv4 address written in decimal, hex, octal or with fewer
than four parts (``2852039166``, ``0xa9fe.a9fe``, ``127.1``) is that address.

When a URL is saved, an IP-literal host is judged here; a host name is
judged where it is fetched, on every address it resolves to
(`app/services/outbound_http.py` here, the resolver in the Core Gateway and
KB Connector Sync), as the Core Gateway's `check_url` does.
"""


import ipaddress
import re
import socket
from typing import Iterable, List, Optional, Tuple, Union
from urllib.parse import unquote_to_bytes, urlsplit

from fastapi import HTTPException
from app.env_vars import BRUTOR_OUTBOUND_ALLOW_HOSTS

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

#: Reasons no allow-list entry lifts.
ALWAYS_DENIED_REASONS = frozenset({REASON_RESERVED, REASON_LINK_LOCAL, REASON_METADATA})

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


def _parse_entry(entry: str) -> Union[str, Net, None]:
    """A network (address or CIDR), a host name or `*.domain` entry (str),
    or None when the entry is neither."""
    raw = entry.strip().rstrip(".").lower()
    try:
        return ipaddress.ip_network(raw.strip("[]"), strict=False)
    except ValueError:
        pass
    bare = raw[2:] if raw.startswith("*.") else raw
    if bare and not bare.startswith(".") and all(c.isalnum() or c in "-_." for c in bare) and bare.isascii():
        return raw
    return None


def check_allow_list(raw: str) -> Optional[str]:
    """The registry's check of BRUTOR_OUTBOUND_ALLOW_HOSTS: what is wrong, or
    None. Never repeats the value."""
    for entry in raw.split(","):
        if entry.strip() and _parse_entry(entry) is None:
            return "an entry is not a host name, *.domain, IP address or CIDR range"
    return None


def _allow_list(entries: Optional[Iterable[str]] = None) -> tuple[List[str], List[Net]]:
    hosts: List[str] = []
    networks: List[Net] = []
    for entry in (entries if entries is not None else BRUTOR_OUTBOUND_ALLOW_HOSTS.items()):
        parsed = _parse_entry(entry) if entry and entry.strip() else None
        if isinstance(parsed, str):
            hosts.append(parsed)
        elif parsed is not None:
            networks.append(parsed)
    return hosts, networks


def host_allowed(host: str, allow_hosts: Optional[Iterable[str]] = None) -> bool:
    """Whether `host` (a host name) is on the allow-list by name."""
    h = host.rstrip(".").lower()
    for entry in _allow_list(allow_hosts)[0]:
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


def check_ip(ip: IP, allow_hosts: Optional[Iterable[str]] = None) -> Optional[str]:
    """Return a refusal reason, or ``None`` when the address is permitted."""
    reason = _always_denied(ip)
    if reason:
        return reason
    reason = _default_denied(ip)
    if reason and not any(_canonical(ip) in n or ip in n for n in _allow_list(allow_hosts)[1]):
        return reason
    return None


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


class _NotAUrl(ValueError):
    """The WHATWG URL parser would refuse the URL."""


_SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:")
_C0_OR_SPACE = "".join(chr(c) for c in range(0x21))


def _ipv4_number(part: str) -> int:
    """One part of an IPv4 address as the WHATWG IPv4 number parser reads it."""
    if part[:2] in ("0x", "0X"):
        digits, base = part[2:], 16
    elif len(part) > 1 and part[0] == "0":
        digits, base = part[1:], 8
    else:
        digits, base = part, 10
    if digits == "":
        return 0
    allowed = {16: "0123456789abcdefABCDEF", 8: "01234567", 10: "0123456789"}[base]
    if any(c not in allowed for c in digits):
        raise _NotAUrl(part)
    return int(digits, base)


def _ends_in_a_number(host: str) -> bool:
    parts = host.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts.pop()
    last = parts[-1]
    if last and all(c in "0123456789" for c in last):
        return True
    return last[:2] in ("0x", "0X") and all(c in "0123456789abcdefABCDEF" for c in last[2:])


def _ipv4(host: str) -> ipaddress.IPv4Address:
    """The WHATWG IPv4 parser: 1 to 4 parts, each decimal, hex or octal; the
    last fills the bytes the others leave."""
    parts = host.split(".")
    if parts[-1] == "" and len(parts) > 1:
        parts.pop()
    if len(parts) > 4 or any(p == "" for p in parts):
        raise _NotAUrl(host)
    numbers = [_ipv4_number(p) for p in parts]
    if any(n > 255 for n in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        raise _NotAUrl(host)
    value = numbers[-1]
    for i, n in enumerate(numbers[:-1]):
        value += n * 256 ** (3 - i)
    return ipaddress.IPv4Address(value)


def _url_host(url: str) -> Tuple[str, Union[str, IP, None]]:
    """``(scheme, host)`` of ``url`` as the WHATWG URL parser (the Core
    Gateway's) reads an http(s) URL: an IP address, a host name (lower case),
    or None for no host. Raises ``_NotAUrl`` where that parser fails."""
    text = url.strip(_C0_OR_SPACE)
    text = text.replace("\t", "").replace("\n", "").replace("\r", "")
    m = _SCHEME.match(text)
    if not m:
        raise _NotAUrl(url)
    scheme = m.group(0)[:-1].lower()
    if scheme not in ("http", "https"):
        return scheme, None
    rest = text[m.end():].lstrip("/\\")
    authority = re.split(r"[/\\?#]", rest, maxsplit=1)[0]
    hostport = authority.rsplit("@", 1)[-1]
    if hostport.startswith("["):
        end = hostport.find("]")
        if end < 0:
            raise _NotAUrl(url)
        try:
            return scheme, ipaddress.IPv6Address(hostport[1:end])
        except ValueError as e:
            raise _NotAUrl(url) from e
    raw_host = hostport.split(":", 1)[0]
    try:
        host = unquote_to_bytes(raw_host).decode("utf-8").lower()
    except UnicodeDecodeError as e:
        raise _NotAUrl(url) from e
    if not host:
        return scheme, None
    if _ends_in_a_number(host):
        return scheme, _ipv4(host)
    return scheme, host


def check_url(url: str, *, allow_hosts: Optional[Iterable[str]] = None) -> Optional[str]:
    """Return a refusal reason for ``url``, or ``None`` when it may be used."""
    if not url or not url.strip():
        return "URL is empty"
    try:
        scheme, host = _url_host(url)
    except _NotAUrl:
        return "not a valid URL"
    if scheme not in ("http", "https"):
        return "only http and https destinations are allowed"
    if not host:
        return "URL has no host"
    if not isinstance(host, str):
        reason = check_ip(host, allow_hosts)
        if reason:
            return reason
    # A Python client reads the authority as `urlsplit` does (`\\` is no
    # delimiter there): an IP literal it finds is judged as well, so a URL is
    # refused when either reading reaches a refused address.
    try:
        other = urlsplit(url.strip()).hostname
    except ValueError:
        return "not a valid URL"
    if other:
        try:
            literal = ipaddress.ip_address(other)
        except ValueError:
            literal = None
        if literal is not None:
            return check_ip(literal, allow_hosts)
    # A host name: judged where it is fetched, on every address it resolves to.
    return None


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
    message = f"{what} '{shown}' is refused by the outbound destination policy: {reason}."
    if any(always in reason for always in ALWAYS_DENIED_REASONS):
        return message + f" This range is never allowed, whatever {ALLOW_SETTING} says."
    if "address" in reason:
        return message + (
            f" Private addresses are refused by default (SSRF). To allow an internal destination, "
            f"an operator adds it to {ALLOW_SETTING} (a host name, *.domain, IP address or CIDR range)."
        )
    return message


def assert_allowed_url(url: str, what: str = "URL") -> None:
    """Raise HTTP 400 when ``url`` is refused by the outbound policy."""
    reason = check_url(url)
    if reason:
        raise HTTPException(status_code=400, detail=refusal_message(url, what, reason))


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
