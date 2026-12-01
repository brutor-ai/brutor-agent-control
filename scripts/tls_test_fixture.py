#!/usr/bin/env python3
# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""A TLS Valkey for one test run, with certificates made for that run.

The live tests of the installation's extra trust root (`BRUTOR_EXTRA_CA_FILE`: the
Core Gateway, the Control Plane and the KB Uploader trusting a CA made per
installation, for `rediss://` and HTTPS) need a server whose certificate such a
CA signed. This makes one:

    python3 scripts/tls_test_fixture.py up --dir DIR --port PORT [--name NAME] [--env-file FILE]
    python3 scripts/tls_test_fixture.py down [--name NAME]

`up` makes, under DIR (which must not exist yet):

* the installation's CA and a server certificate for `localhost`,
  `127.0.0.1` and `egress-destination.localhost` (a loopback name, as every
  name under `.localhost` is, that is not `localhost` itself: the egress-proxy
  tests' destination, which the gateway sends through the proxy, as it never
  does `localhost` or a loopback address), by the product's own `install_ca` (the Control Plane's
  `app/services/install_ca.py`, the job every package runs at its start), so
  the test server's certificate is the one an installation's Valkey has;
* a second, unrelated CA (a CA nobody configured).

It then starts a Valkey container that speaks TLS only (no plain port) on
127.0.0.1:PORT with that certificate, waits until a TLS `PING` verified by the
installation's CA is answered, checks that a plain `PING` is not, and writes the
variables the tests read (one `NAME=value` per line) to FILE, or to stdout:

    BRUTOR_TEST_TLS_REDIS_URL    rediss://localhost:PORT/0
    BRUTOR_TEST_TLS_CA           the installation's CA (the file BRUTOR_EXTRA_CA_FILE names)
    BRUTOR_TEST_TLS_OTHER_CA     the unrelated CA
    BRUTOR_TEST_TLS_SERVER_CERT  the server's certificate, for an HTTPS server a test serves itself
    BRUTOR_TEST_TLS_SERVER_KEY   its key

In CI, FILE is `$GITHUB_ENV`. The run says the TLS tests must run with
`BRUTOR_TEST_TLS=required`, set apart from this script: a run that promises TLS
and has no fixture fails instead of skipping.

`down` removes the container. The keys are throwaway: they live in DIR only, for
the run, and are never printed.

Needs Python 3.10+, `cryptography` (the Control Plane's pinned version) and docker.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import socket
import ssl
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, Optional

ROOT = Path(__file__).resolve().parents[1]
INSTALL_CA = ROOT / "control-plane" / "app" / "services" / "install_ca.py"

# The Valkey the packages run (valkey 9.1, Alpine), by digest: the multi-platform
# index, so the same pin starts on the amd64 runners and on arm64 machines.
IMAGE = "valkey/valkey:9.1.3-alpine@sha256:bf09d58e96d6b4524a15396b65b242bbe18beebbcc15a04d8ee75ddac62fae0b"
DEFAULT_NAME = "brutor-test-tls-valkey"
HOSTS = ["localhost", "127.0.0.1", "egress-destination.localhost"]
READY_WITHIN = 60.0


def _install_ca():
    spec = importlib.util.spec_from_file_location("brutor_install_ca", INSTALL_CA)
    assert spec is not None and spec.loader is not None, INSTALL_CA
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def make_material(directory: Path) -> Dict[str, Path]:
    """The installation's CA with the server's certificate, and an unrelated CA."""
    install_ca = _install_ca()
    install_ca.ensure(directory / "installation", {"valkey": HOSTS})
    install_ca.ensure(directory / "other", {}, name="A CA no installation trusts")
    server = directory / "installation" / "servers" / "valkey"
    return {
        "ca": directory / "installation" / "trust" / "ca.crt",
        "other_ca": directory / "other" / "trust" / "ca.crt",
        "cert": server / "server.crt",
        "key": server / "server.key",
    }


def _resp_ping(stream) -> bytes:
    stream.sendall(b"*1\r\n$4\r\nPING\r\n")
    return stream.recv(64)


def tls_ping(port: int, ca: Path) -> bool:
    """A `PING` over TLS to localhost:port, verified (chain and host name) by `ca` alone."""
    context = ssl.create_default_context(cafile=str(ca))
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
            with context.wrap_socket(raw, server_hostname="localhost") as stream:
                return _resp_ping(stream).startswith(b"+PONG")
    except (OSError, ssl.SSLError):
        return False


def plain_ping(port: int) -> bool:
    """A plain RESP `PING` to the same port: a TLS-only server never answers PONG."""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2) as stream:
            return _resp_ping(stream).startswith(b"+PONG")
    except OSError:
        return False


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], check=check, capture_output=True, text=True)


def start_valkey(name: str, port: int, material: Dict[str, Path]) -> None:
    server = material["cert"].parent
    trust = material["ca"].parent
    _docker("rm", "-f", name, check=False)
    # The keys are 0400 and owned by whoever ran this: the server runs as that uid. Without the
    # image's entrypoint, which, started as root (a run in a container), changes to its own
    # valkey user, and that user cannot read a key root owns.
    started = _docker(
        "run", "-d", "--name", name, "--user", f"{os.getuid()}:{os.getgid()}",
        "-p", f"127.0.0.1:{port}:6379",
        "-v", f"{server}:/tls/server:ro", "-v", f"{trust}:/tls/trust:ro",
        "--entrypoint", "valkey-server", IMAGE,
        "--port", "0", "--tls-port", "6379",
        "--tls-cert-file", "/tls/server/server.crt", "--tls-key-file", "/tls/server/server.key",
        "--tls-ca-cert-file", "/tls/trust/ca.crt", "--tls-auth-clients", "no",
        "--save", "", "--appendonly", "no",
        check=False,
    )
    if started.returncode != 0:
        raise SystemExit(f"tls-test-fixture: the Valkey container did not start: {started.stderr.strip()}")


def wait_until_ready(name: str, port: int, ca: Path) -> None:
    deadline = time.monotonic() + READY_WITHIN
    while time.monotonic() < deadline:
        if tls_ping(port, ca):
            return
        time.sleep(0.5)
    logs = _docker("logs", "--tail", "40", name, check=False)
    raise SystemExit(f"tls-test-fixture: no TLS PONG from {name} on 127.0.0.1:{port} within "
                     f"{READY_WITHIN:.0f}s\n{logs.stdout}{logs.stderr}")


def variables(port: int, material: Dict[str, Path]) -> Dict[str, str]:
    return {
        "BRUTOR_TEST_TLS_REDIS_URL": f"rediss://localhost:{port}/0",
        "BRUTOR_TEST_TLS_CA": str(material["ca"]),
        "BRUTOR_TEST_TLS_OTHER_CA": str(material["other_ca"]),
        "BRUTOR_TEST_TLS_SERVER_CERT": str(material["cert"]),
        "BRUTOR_TEST_TLS_SERVER_KEY": str(material["key"]),
    }


def up(directory: Path, port: int, name: str, env_file: Optional[Path]) -> None:
    directory = directory.resolve()
    if directory.exists():
        raise SystemExit(f"tls-test-fixture: {directory} exists: give a directory of its own for this run")
    material = make_material(directory)
    start_valkey(name, port, material)
    wait_until_ready(name, port, material["ca"])
    if plain_ping(port):
        raise SystemExit(f"tls-test-fixture: {name} answers plain RESP on {port}: it must speak TLS only")
    if tls_ping(port, material["other_ca"]):
        raise SystemExit(f"tls-test-fixture: the unrelated CA verifies {name}: the two CAs are not distinct")
    lines = "".join(f"{key}={value}\n" for key, value in variables(port, material).items())
    if env_file is None:
        sys.stdout.write(lines)
    else:
        with open(env_file, "a", encoding="utf-8") as out:
            out.write(lines)
    print(f"tls-test-fixture: {name} speaks TLS only on 127.0.0.1:{port}, verified by {material['ca']}",
          file=sys.stderr)


def down(name: str) -> None:
    _docker("rm", "-f", name, check=False)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="A TLS-only Valkey and its CA for one test run")
    commands = parser.add_subparsers(dest="command", required=True)
    start = commands.add_parser("up", help="make the certificates and start the server")
    start.add_argument("--dir", type=Path, required=True, help="a new directory for the certificates")
    start.add_argument("--port", type=int, required=True, help="the loopback port the server listens on")
    start.add_argument("--name", default=DEFAULT_NAME, help="the container's name")
    start.add_argument("--env-file", type=Path, default=None,
                       help="append the variables here (CI: $GITHUB_ENV) instead of printing them")
    stop = commands.add_parser("down", help="remove the server")
    stop.add_argument("--name", default=DEFAULT_NAME)
    args = parser.parse_args(argv)
    if args.command == "up":
        up(args.dir, args.port, args.name, args.env_file)
    else:
        down(args.name)


if __name__ == "__main__":
    main()
