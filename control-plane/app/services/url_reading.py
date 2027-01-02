# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The one reading of a URL: which host and port it names.

An address is judged when it is saved, by the outbound policy, and called later
by an HTTP client. If the two read one URL differently, the call goes where
nobody judged: httpx takes `https://10.0.0.5\\@mcp.example/` for mcp.example, and
`http://2130706433/` for a name. So there is one reader, this one. It follows the
WHATWG URL standard, as the Core Gateway does, and is stricter: what has no
normal form is refused, with a code. `network-bridge/vectors/urls.json` has the
cases that all services are held to.

The clients of `outbound_http` and `outbound_aws` are given every URL, and every
redirect, in a spelling that they read in the same way (`one_reading`,
`as_followed`).
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable, List, NamedTuple, Optional, Tuple, Union
from urllib.parse import unquote_to_bytes

import httpx
import idna

IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]

_net = ipaddress.ip_network
#: IPv6 with an IPv4 address in its last 32 bits; `::` and `::1` are IPv6's own.
_CARRIES_LOW = [_net(n) for n in ("::ffff:0:0/96", "::/96", "::ffff:0:0:0/96", "64:ff9b::/96", "64:ff9b:1::/96")]
_SIX_TO_FOUR = _net("2002::/16")
_NUMBER = re.compile(r"[0-9]+|0x[0-9a-f]*")


class Unreadable(ValueError):
    """It has no normal form. `code` is one of the readers' in `codes.json`."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def is_in(address: IPAddress, networks: Iterable[Any]) -> bool:
    return any(address.version == n.version and address in n for n in networks)


def carried(address: IPAddress) -> IPAddress:
    """The IPv4 address an IPv6 address carries, else the address itself."""
    if isinstance(address, ipaddress.IPv6Address) and int(address) > 1:
        if is_in(address, _CARRIES_LOW):
            return ipaddress.IPv4Address(address.packed[12:])
        if address in _SIX_TO_FOUR:
            return ipaddress.IPv4Address(address.packed[2:6])
    return address


# --- hosts and URLs ----------------------------------------------------------------------------


def ends_in_a_number(host: str) -> bool:
    return _NUMBER.fullmatch(host.rsplit(".", 1)[-1]) is not None


def _ipv4_of_a_url(host: str) -> str:
    """One to four parts, decimal, octal or hexadecimal, the last filling what
    is left: as the WHATWG URL standard reads a host that ends in a number."""
    parts = host.split(".")
    if len(parts) > 4:
        raise Unreadable("host_number")
    numbers: List[int] = []
    for part in parts:
        try:
            if part.startswith("0x"):
                numbers.append(int(part[2:] or "0", 16))
            else:
                numbers.append(int(part, 8 if len(part) > 1 and part[0] == "0" else 10))
        except ValueError:
            raise Unreadable("host_number") from None
    if any(n > 255 for n in numbers[:-1]) or numbers[-1] >= 256 ** (5 - len(numbers)):
        raise Unreadable("host_number")
    return str(ipaddress.IPv4Address(sum(n << 8 * (3 - i) for i, n in enumerate(numbers[:-1])) + numbers[-1]))


def read_name(host: str) -> str:
    """A host in small letters and punycode without the dot at its end. It
    may still be a number."""
    host = re.sub("[\u3002\uff0e\uff61]", ".", host)
    if not host.isascii():
        try:
            host = idna.uts46_remap(host, std3_rules=False, transitional=False)
            host = ".".join(label if label.isascii() else idna.alabel(label).decode("ascii") for label in host.split("."))
        except (idna.IDNAError, UnicodeError):
            raise Unreadable("host_idn") from None
    host = host.lower().removesuffix(".")
    if re.search(r"[^a-z0-9_.-]", host):
        raise Unreadable("host_character")
    labels = host.split(".")
    if "" in labels:
        raise Unreadable("host_label_empty")
    if len(host) > 253 or any(len(label) > 63 for label in labels):
        raise Unreadable("host_too_long")
    for label in labels:
        if label.startswith("xn--"):
            try:
                idna.ulabel(label)
            except (idna.IDNAError, UnicodeError):
                raise Unreadable("host_idn") from None
    return host


class Read(NamedTuple):
    """A URL in its parts. `host` in normal form, an IPv6 address without
    brackets; `port` None: the scheme's own. `credentials` ends with its `@`."""

    scheme: str
    credentials: str
    host: str
    port: Optional[int]
    rest: str

    @property
    def effective_port(self) -> int:
        return self.port if self.port is not None else 443 if self.scheme == "https" else 80

    def url(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        port = "" if self.port is None else f":{self.port}"
        return f"{self.scheme}://{self.credentials}{host}{port}{self.rest}"


def read(url: str) -> Read:
    """An http or https URL as the WHATWG URL standard reads it, and then
    stricter: what has no normal form is refused."""
    text = re.sub(r"[\t\n\r]", "", url.strip("".join(map(chr, range(33)))))
    scheme_of = re.match(r"([a-z][a-z0-9+.-]*):", text, re.I)
    if scheme_of is None:
        raise Unreadable("url_invalid")
    scheme = scheme_of.group(1).lower()
    if scheme not in ("http", "https"):
        raise Unreadable("url_scheme")
    after = text[scheme_of.end():].lstrip("/\\")
    whole = re.split(r"[/\\?#]", after, maxsplit=1)[0]
    rest = after[len(whole):]
    path = re.split(r"[?#]", rest, maxsplit=1)[0]
    rest = path.replace("\\", "/") + rest[len(path):]
    credentials, at, authority = whole.rpartition("@")
    if not authority:
        raise Unreadable("url_invalid")
    if authority[0] == "[":
        inside, closed, tail = authority[1:].partition("]")
        if not closed:
            raise Unreadable("url_invalid")
        if "%" in inside:
            raise Unreadable("host_character")
        try:
            host = str(ipaddress.IPv6Address(inside))
        except ValueError:
            raise Unreadable("url_invalid") from None
    else:
        raw, colon, port_text = authority.partition(":")
        tail = colon + port_text
        try:
            host = read_name(unquote_to_bytes(raw).decode("utf-8"))
        except UnicodeDecodeError:
            raise Unreadable("host_character") from None
        if ends_in_a_number(host):
            host = _ipv4_of_a_url(host)
    port = None
    if tail not in ("", ":"):
        digits = tail[1:]
        if tail[0] != ":" or not re.fullmatch(r"[0-9]+", digits) or len(digits) > 10 or not 1 <= int(digits) <= 65535:
            raise Unreadable("port_invalid")
        port = int(digits)
    return Read(scheme, credentials + at, host, port, rest)


def read_url(url: str) -> Tuple[str, int]:
    """The host in normal form and the port of an http or https URL. An IPv6
    address that carries an IPv4 one is that one."""
    found = read(url)
    host = str(carried(ipaddress.IPv6Address(found.host))) if ":" in found.host else found.host
    return host, found.effective_port


# --- for a client that reads a URL otherwise -----------------------------------------------------


def one_reading(url: str) -> str:
    """`url` in a spelling that httpx reads as `read` does: itself where the
    two agree already. Raises `Unreadable`."""
    ours = read(url)
    try:
        theirs = httpx.URL(url)
        host = theirs.raw_host.decode("ascii").strip("[]")
        same = (theirs.scheme, host, theirs.port or Read(theirs.scheme, "", "", None, "").effective_port)
    except (httpx.InvalidURL, UnicodeError, ValueError):
        return ours.url()
    return url if same == (ours.scheme, ours.host, ours.effective_port) else ours.url()


def as_followed(base: str, location: str) -> str:
    """The `Location` of an answer to `base` in a spelling that httpx follows
    to where the standard says that it leads. Raises `Unreadable`."""
    text = re.sub(r"[\t\n\r]", "", location.strip("".join(map(chr, range(33)))))
    scheme = base.split(":", 1)[0].lower()
    named = re.match(r"([a-z][a-z0-9+.-]*):", text, re.I)
    if named is not None:
        after = text[named.end():]
        if named.group(1).lower() == scheme and not after.startswith(("/", "\\")):
            return after  # the standard: the scheme of the page again, and a relative address
        return one_reading(text)
    if re.match(r"[/\\]{2}", text):
        return one_reading(f"{scheme}:{text}")
    return location
