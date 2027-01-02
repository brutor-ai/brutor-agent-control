# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The egress (forward) proxy of administrator destinations.

Three settings decide it, read here and nowhere else:

* ``BRUTOR_OUTBOUND_PROXY``: the proxy, ``http://host[:port]`` or
  ``https://host[:port]`` (port 80 / 443 by default). ``https://`` means TLS
  to the proxy too, verified with the installation's trust
  (`extra_ca.trust_context()`) against the proxy's host name. Unset: every
  destination is connected directly.
* ``BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE``: a file whose first line is
  ``username:password``, sent only as ``Proxy-Authorization: Basic ...`` on
  the CONNECT to the proxy. `read_credentials` is its one reader; what it
  holds is never logged, printed, put in an error or a repr.
* ``BRUTOR_OUTBOUND_NO_PROXY``: destinations connected directly although a
  proxy is set, in the grammar of BRUTOR_OUTBOUND_ALLOW_HOSTS (a host name,
  ``*.domain``, an IP address, a CIDR range), matched against the URL's host
  as written (names are not resolved for this match).

Which requests use it (`EgressProxy.applies_to`): only the clients of
administrator destinations (`outbound_http`, `outbound_aws`), only for an
``https://`` destination whose host is not in BRUTOR_OUTBOUND_NO_PROXY. An
``http://`` destination is always connected directly, under the outbound
policy: the proxy never sees plaintext. The installation's own services
(`first_party_http`) never use it.

The environment's ``HTTP_PROXY``, ``HTTPS_PROXY``, ``ALL_PROXY`` and
``NO_PROXY`` (either case) route nothing: every client is built with the
environment's proxy settings off. Because a service that silently ignored
them would surprise the operator who set them (a container runtime's proxy
setting injects them into every container), the start is refused when one of
them is set and disagrees with the settings above (`ambient_conflicts`).

`check_configuration` is what the start runs (`composition/startup.py`),
right after BRUTOR_EXTRA_CA_FILE: every rule, every problem at once, each
naming the variable and never a value.
"""

from __future__ import annotations

import base64
import ipaddress
from dataclasses import dataclass, field
from typing import List, Optional, Tuple, Union
from urllib.parse import SplitResult, urlsplit

from app.env_vars import (
    ALL_PROXY,
    BRUTOR_OUTBOUND_NO_PROXY,
    BRUTOR_OUTBOUND_PROXY,
    BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE,
    HTTP_PROXY,
    HTTPS_PROXY,
    NO_PROXY,
    all_proxy,
    http_proxy,
    https_proxy,
    no_proxy,
)

_DEFAULT_PORTS = {"http": 80, "https": 443}
Net = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]


class EgressProxyError(RuntimeError):
    """The egress proxy's configuration is refused. Holds variable names and
    what to do, never a value (no proxy URL, user name or password)."""

    def __init__(self, problems: List[str]) -> None:
        self.problems = tuple(problems)
        super().__init__("the egress proxy configuration is refused:" + "".join(f"\n  {p}" for p in problems))


# --- the variables' own checks (the registry's `check=`) ------------------------------


def _split_proxy_url(raw: str) -> Tuple[Optional[SplitResult], Optional[str]]:
    """(the URL's parts, None), or (None, what the value must be)."""
    value = raw.strip()
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return None, "an http:// or https:// URL of the proxy with a port from 1 to 65535"
    if parts.scheme.lower() not in _DEFAULT_PORTS:
        return None, "an http:// or https:// URL of the proxy (no other scheme)"
    if "@" in parts.netloc:
        return None, (
            "a URL without credentials: credentials go in "
            f"{BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE.name}"
        )
    if not parts.hostname:
        return None, "an http:// or https:// URL with the proxy's host"
    if port is not None and port == 0:
        return None, "an http:// or https:// URL of the proxy with a port from 1 to 65535"
    if parts.path not in ("", "/"):
        return None, "the proxy's scheme, host and port only (no path)"
    if parts.query or parts.fragment or "?" in value or "#" in value:
        return None, "the proxy's scheme, host and port only (no query or fragment)"
    return parts, None


def check_proxy_url(raw: str) -> Optional[str]:
    """The registry's check of BRUTOR_OUTBOUND_PROXY: what the value must be,
    or None. Never repeats the value."""
    return _split_proxy_url(raw)[1]


def _parse_no_proxy_entry(entry: str) -> Union[str, Net, None]:
    from app.services.outbound_policy import _parse_entry

    return _parse_entry(entry)


def check_no_proxy(raw: str) -> Optional[str]:
    """The registry's check of BRUTOR_OUTBOUND_NO_PROXY: the grammar of
    BRUTOR_OUTBOUND_ALLOW_HOSTS; a port, a scheme or a bare `*` is refused."""
    for entry in raw.split(","):
        if entry.strip() and _parse_no_proxy_entry(entry) is None:
            from app.services.outbound_policy import carries_ipv4

            if carries_ipv4(entry):
                return "comma-separated entries, an IPv4 range written as IPv4 and not as IPv6"
            return (
                "comma-separated host names, *.domain, IP addresses and CIDR ranges "
                "(no port, scheme, path or bare *)"
            )
    return None


# --- the configuration --------------------------------------------------------------------


@dataclass(frozen=True)
class ProxyCredentials:
    """The proxy's user name and password. Its repr and str say nothing of
    either."""

    username: str = field(repr=False)
    password: str = field(repr=False)

    def __repr__(self) -> str:
        return "ProxyCredentials(<redacted>)"

    __str__ = __repr__

    def authorization(self) -> str:
        """The value of `Proxy-Authorization`: `Basic base64(username:password)`."""
        userpass = f"{self.username}:{self.password}".encode("utf-8")
        return "Basic " + base64.b64encode(userpass).decode("ascii")


def read_credentials(path: str) -> ProxyCredentials:
    """The credentials file's first line, `username:password` (a trailing
    CR/LF stripped, split at the first `:`, the user name non-empty, the
    password possibly empty). The one reader of the file. Its error names
    the variable, never the content."""
    name = BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE.name
    try:
        with open(path, "rb") as file:
            first = file.readline()
    except OSError:
        raise EgressProxyError([f"{name} is not a readable file"]) from None
    try:
        line = first.decode("utf-8").rstrip("\r\n")
    except UnicodeDecodeError:
        raise EgressProxyError([f"{name} is not UTF-8 text"]) from None
    username, separator, password = line.partition(":")
    if not separator or not username or any(c in line for c in "\r\n\0"):
        raise EgressProxyError([f"{name} must hold username:password on its first line (the user name non-empty)"])
    return ProxyCredentials(username=username, password=password)


def _normalized_name(host: str) -> str:
    return host.strip().rstrip(".").lower()


@dataclass(frozen=True)
class EgressProxy:
    """The configured proxy. Its repr shows the proxy's address only."""

    scheme: str
    host: str
    port: int
    credentials: Optional[ProxyCredentials] = field(default=None, repr=False)
    no_proxy: Tuple[str, ...] = ()

    def __repr__(self) -> str:
        return f"EgressProxy({self.url}, credentials={'set' if self.credentials else 'none'})"

    @property
    def url(self) -> str:
        """The proxy's URL, without credentials: `scheme://host:port`."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}:{self.port}"

    @property
    def address(self) -> str:
        """`host:port`, what an error names."""
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{host}:{self.port}"

    def bypasses(self, host: str) -> bool:
        """Whether `host` (a URL's host as written) is in BRUTOR_OUTBOUND_NO_PROXY:
        a name against the name entries (exact or `*.domain`), an IP literal
        against the address and CIDR entries. Names are not resolved."""
        bare = host.strip().strip("[]")
        try:
            literal = ipaddress.ip_address(bare.split("%", 1)[0])
        except ValueError:
            literal = None
        name = _normalized_name(bare)
        for entry in self.no_proxy:
            parsed = _parse_no_proxy_entry(entry)
            if isinstance(parsed, str):
                if literal is not None:
                    continue
                if parsed.startswith("*."):
                    suffix = parsed[2:]
                    if name == suffix or name.endswith("." + suffix):
                        return True
                elif name == parsed:
                    return True
            elif parsed is not None and literal is not None:
                if literal.version == parsed.version and literal in parsed:
                    return True
        return False

    def applies_to(self, scheme: str, host: str) -> bool:
        """Whether a request to `scheme://host` goes through the proxy: an
        https destination not in BRUTOR_OUTBOUND_NO_PROXY."""
        return scheme.lower() == "https" and not self.bypasses(host)


def configured() -> Optional[EgressProxy]:
    """The egress proxy, or None when BRUTOR_OUTBOUND_PROXY is unset. Raises
    `EgressProxyError` for a configuration the start refuses (the start
    checks it first: `check_configuration`)."""
    problems = _variable_problems()
    if problems:
        raise EgressProxyError(problems)
    if not BRUTOR_OUTBOUND_PROXY.is_set():
        return None
    parts, expected = _split_proxy_url(BRUTOR_OUTBOUND_PROXY.require())
    if parts is None or not parts.hostname:  # the registry's check refused it already
        raise EgressProxyError([f"{BRUTOR_OUTBOUND_PROXY.name} is not valid: it must be {expected}"])
    scheme = parts.scheme.lower()
    credentials = None
    if BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE.is_set():
        credentials = read_credentials(BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE.require())
    return EgressProxy(
        scheme=scheme,
        host=parts.hostname.lower(),
        port=parts.port or _DEFAULT_PORTS[scheme],
        credentials=credentials,
        no_proxy=tuple(BRUTOR_OUTBOUND_NO_PROXY.items()),
    )


def _variable_problems() -> List[str]:
    """The rules between the three variables (each one's own form is the
    registry's check, refused where it is read)."""
    problems: List[str] = []
    proxy_set = BRUTOR_OUTBOUND_PROXY.is_set()
    for dependent in (BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE, BRUTOR_OUTBOUND_NO_PROXY):
        if dependent.is_set() and not proxy_set:
            problems.append(f"{dependent.name} is set without {BRUTOR_OUTBOUND_PROXY.name}: it would mean nothing")
    return problems


# --- the environment's own proxy variables ----------------------------------------------------

#: The ambient proxy variables, in the order a refusal names them.
AMBIENT_PROXY_VARIABLES = (HTTPS_PROXY, https_proxy, HTTP_PROXY, http_proxy, ALL_PROXY, all_proxy)
AMBIENT_NO_PROXY_VARIABLES = (NO_PROXY, no_proxy)


def _same_proxy(raw: str, proxy: Optional[EgressProxy]) -> bool:
    """Whether the ambient proxy value `raw` names `proxy`: same scheme, host
    (ignoring case) and port (default by scheme). No scheme means http://;
    credentials in it are ignored; a value that is not a URL never does."""
    if proxy is None:
        return False
    value = raw.strip()
    if "://" not in value:
        value = "http://" + value
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        return False
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS or not parts.hostname:
        return False
    return (scheme, parts.hostname.lower(), port or _DEFAULT_PORTS[scheme]) == (proxy.scheme, proxy.host, proxy.port)


def _entry_set(raw: str) -> set:
    entries = set()
    for entry in raw.split(","):
        item = entry.strip().lower()
        if not item:
            continue
        if item.startswith("."):
            item = "*" + item
        entries.add(item)
    return entries


def ambient_conflicts(proxy: Optional[EgressProxy]) -> List[str]:
    """What the environment's HTTP(S)_PROXY, ALL_PROXY and NO_PROXY (either
    case) say that the Brutor settings do not. Names only."""
    problems: List[str] = []
    read_only = f"the Brutor services read only {BRUTOR_OUTBOUND_PROXY.name} and {BRUTOR_OUTBOUND_NO_PROXY.name}"
    for variable in AMBIENT_PROXY_VARIABLES:
        if not variable.is_set():
            continue
        if not _same_proxy(variable.exact() or "", proxy):
            problems.append(
                f"{variable.name} is set and does not name the proxy {BRUTOR_OUTBOUND_PROXY.name} names: "
                f"set {BRUTOR_OUTBOUND_PROXY.name} to the same proxy, or unset {variable.name}: {read_only}"
            )
    brutor_entries = _entry_set(",".join(BRUTOR_OUTBOUND_NO_PROXY.items())) if proxy is not None else set()
    for variable in AMBIENT_NO_PROXY_VARIABLES:
        if not variable.is_set():
            continue
        if _entry_set(variable.exact() or "") != brutor_entries:
            problems.append(
                f"{variable.name} is set and does not list what {BRUTOR_OUTBOUND_NO_PROXY.name} lists: "
                f"set {BRUTOR_OUTBOUND_NO_PROXY.name} to the same entries, or unset {variable.name}: {read_only}"
            )
    return problems


def check_configuration() -> Optional[EgressProxy]:
    """The start's check: the three variables' rules, the credentials file,
    and the environment's proxy variables. Every problem at once
    (`EgressProxyError`), names only. Returns the proxy, or None."""
    from app.env_registry import EnvError

    problems: List[str] = []
    for variable in (BRUTOR_OUTBOUND_PROXY, BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE, BRUTOR_OUTBOUND_NO_PROXY):
        try:
            variable.exact()
        except EnvError as refused:
            problems += [str(problem) for problem in refused.problems]
    problems += _variable_problems()
    proxy = None
    if not problems:
        try:
            proxy = configured()
        except EgressProxyError as refused:
            problems += list(refused.problems)
    problems += ambient_conflicts(proxy) if not problems else []
    if problems:
        raise EgressProxyError(problems)
    return proxy
