# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The installation's own services: what no entry of the installation's list of
allowed addresses (`app/services/allowed_addresses.py`) opens.

An entry of that list is an administrator's, and an administrator of the
product is not always the operator of the machines. Were `10.0.0.0/16` or a
name of theirs enough, an "MCP server" at the database's address would be
reached from inside. What is known as ours:

* the hosts in this service's own settings (`EnvVar.own_service`: the database,
  Redis, the gateway, the key backend, Qdrant, ...), and the hosts and networks
  in BRUTOR_OUTBOUND_OWN_SERVICES, which the packages and the chart fill in with
  the services that only another component connects to;
* the address the database itself says it has, where a proxy or a cluster
  address stands in front of it;
* this machine: loopback, and the addresses it uses towards the services above.

A name is resolved, again every few seconds, and an address is judged when a
connection is made: a service that moves is still ours, and a name that is
pointed at one of ours after it was allowed opens nothing. A name that does not
resolve now keeps the addresses it had.

Not recognised, unless BRUTOR_OUTBOUND_OWN_SERVICES says so: a replica or a pod
behind an address of ours, and a port of ours that the host publishes on
another address (`host.docker.internal`).

The Core Gateway, KB Connector Sync and the MCP Registry do the same with their
own settings.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor, wait
from typing import Dict, List, Optional, Tuple
from urllib.parse import parse_qsl

from app.env_registry import REGISTRY
from app.env_vars import BRUTOR_OUTBOUND_OWN_SERVICES
from app.services import outbound_policy as policy
from app.services.outbound_policy import IP, Net

#: How long the addresses of the names are used before they are looked up again.
KEPT_SECS = 2.0
#: How long a request waits for the look-up, and when a name that has never had
#: an address is asked for again: a service that is not part of this
#: installation, asked of a slow name server, must not hold everybody up.
ANSWER_WITHIN_SECS = 1.0
ASK_AGAIN_SECS = 10.0

_LOOPBACK = (ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128"))
_AUTHORITY = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://([^/?#]*)[^?#]*(?:\?([^#]*))?")
_WHAT = {"DATABASE_URL": "the database", "REDIS_URL": "Redis or Valkey"}


def hosts_in(url: str) -> List[str]:
    """The hosts a connection URL names: one, or several with commas between
    (a database with replicas), also those a database URL has in `host=` and
    `hostaddr=`. Lower case, without port or brackets."""
    found = _AUTHORITY.match(url.strip())
    if found is None:
        return []
    listed = found.group(1).rsplit("@", 1)[-1].split(",")
    for name, value in parse_qsl(found.group(2) or ""):
        if name in ("host", "hostaddr"):
            listed += value.split(",")
    hosts = []
    for one in listed:
        host = one[1:].split("]", 1)[0] if one.startswith("[") else (one if one.count(":") > 1 else one.split(":", 1)[0])
        host = host.strip().rstrip(".").lower()
        if host and not host.startswith(("/", "%2f")):  # a Unix socket has no address
            hosts.append(host)
    return hosts


def named() -> List[Tuple[str, str]]:
    """What the settings say is ours: each entry (a host, `*.domain`, an
    address, a network) and what it is."""
    found = []
    for var in REGISTRY.own_services():
        raw = var.string()
        if raw:
            what = _WHAT.get(var.name, f"the service in {var.name}")
            found += [(host, what) for host in hosts_in(raw)]
    found += [(entry, f"named in {BRUTOR_OUTBOUND_OWN_SERVICES.name}") for entry in BRUTOR_OUTBOUND_OWN_SERVICES.items()]
    return found


def _towards(address: IP) -> Optional[Net]:
    """The address this machine uses towards `address`. Nothing is sent."""
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as asked:
            asked.connect((str(address), 9))
            return ipaddress.ip_network(asked.getsockname()[0].split("%", 1)[0])
    except (OSError, ValueError):
        return None


class _Known:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._read_at: Optional[float] = None
        self._networks: List[Tuple[Net, str]] = []
        #: The addresses of each name when it last had some, and when it was asked.
        self._last: Dict[str, List[IP]] = {}
        self._asked: Dict[str, float] = {}
        #: Where the database says it is (`allowed_addresses` asks it).
        self.database: Optional[str] = None

    def networks(self) -> List[Tuple[Net, str]]:
        with self._lock:
            now = time.monotonic()
            if self._read_at is None or now - self._read_at >= KEPT_SECS:
                self._networks = self._look()
                self._read_at = time.monotonic()
            return self._networks

    def _look_up(self, names: List[str]) -> None:
        now = time.monotonic()
        due = [name for name in dict.fromkeys(names)
               if self._last.get(name) or now - self._asked.get(name, -ASK_AGAIN_SECS) >= ASK_AGAIN_SECS]
        if not due:
            return

        def ask(name: str) -> None:
            found = policy.resolve(name)
            if found:
                self._last[name] = found

        asking = ThreadPoolExecutor(max_workers=min(len(due), 16), thread_name_prefix="own-services")
        self._asked.update(dict.fromkeys(due, now))
        wait([asking.submit(ask, name) for name in due], timeout=ANSWER_WITHIN_SECS)
        asking.shutdown(wait=False, cancel_futures=True)

    def _look(self) -> List[Tuple[Net, str]]:
        found: List[Tuple[Net, str]] = [(network, "this machine itself") for network in _LOOPBACK]
        ours = [(policy._parse_entry(entry), what) for entry, what in named()]
        self._look_up([one for one, _ in ours if isinstance(one, str) and not one.startswith("*.")])
        for parsed, what in ours:
            if parsed is None or (isinstance(parsed, str) and parsed.startswith("*.")):
                continue
            if not isinstance(parsed, str):
                found.append((parsed, what))
                if parsed.num_addresses > 1:
                    continue
                addresses = [parsed.network_address]
            else:
                addresses = self._last.get(parsed, [])
                found += [(ipaddress.ip_network(policy._canonical(address)), what) for address in addresses]
            for address in addresses:
                mine = _towards(address)
                if mine is not None:
                    found.append((mine, "this machine itself"))
        if self.database:
            found.append((ipaddress.ip_network(self.database), _WHAT["DATABASE_URL"]))
        return found

    def forget(self) -> None:
        with self._lock:
            self._read_at, self._last, self._asked, self.database = None, {}, {}, None


KNOWN = _Known()


def holds(ip: IP) -> bool:
    """Whether `ip`, or an IPv4 address it carries, is one of ours."""
    return whose(ip) is not None


def whose(ip: IP) -> Optional[str]:
    """What of ours has the address `ip`; None: nothing that is known."""
    carried = {ip, policy._canonical(ip), *policy._teredo(ip)}
    for network, what in KNOWN.networks():
        if any(one in network for one in carried if one.version == network.version):
            return what
    return None


def overlaps(entry: Net) -> Optional[str]:
    """What of ours is in the network `entry`."""
    for network, what in KNOWN.networks():
        if network.version == entry.version and network.overlaps(entry):
            return what
    return None


def named_by(entry: str) -> Optional[str]:
    """What of ours the host name or `*.domain` `entry` names."""
    for ours, what in named():
        parsed = policy._parse_entry(ours)
        if not isinstance(parsed, str):
            continue
        bare = parsed[2:] if parsed.startswith("*.") else parsed
        if policy.name_matches(bare, [entry]) or policy.name_matches(entry[2:] if entry.startswith("*.") else entry, [parsed]):
            return what
    return None
