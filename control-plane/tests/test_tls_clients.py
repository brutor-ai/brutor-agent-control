# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Every TLS client of the Control Plane verifies against the one trust
builder, `app.services.extra_ca.trust_context()`: the system's roots and
BRUTOR_EXTRA_CA_FILE's.

**What was true.** Only the outbound clients of administrator-entered
destinations (`outbound_http`) took the extra CA. The clients of the
services the operator configured (the Core Gateway's internal URL, the
witness, Qdrant, the MCP Registry, the licence server, email, model
providers) were bare `httpx` clients that verified against certifi's bundle
alone, so a service the packages or the chart serve under the
installation's CA, or under an operator's own CA, was refused.

**What holds** (a scan of `app/` and `enterprise/brutor_enterprise/`):

* an `httpx.Client`, `httpx.AsyncClient` or transport is made only by
  `outbound_http` or `first_party_http`; httpx's module functions
  (`httpx.get`, `httpx.post`, ...) build a default client and are not used;
* no call passes `verify=` to a builder, and none passes `verify=False`;
* an SSL context is made only by `extra_ca`;
* a first-party client names one service of the installation as a literal
  (`register_service`): an administrator's URL cannot be handed to a client
  that skips the outbound policy (`tests/test_first_party_destinations.py`
  proves the client refuses every other origin at run time);
* a Qdrant client takes `verify=trust_context()` and
  `check_compatibility=False` (the library's version check is a bare
  `httpx.get`); an AWS SDK client is made by `outbound_aws.aws_client`
  (`egress_offences`), which gives it `verify=trust_bundle()`, the same roots
  as one file;
* every client of an administrator destination is made by a builder that
  knows the egress proxy and the outbound policy (`egress_offences`): no
  aiohttp, no AWS client but `aws_client`'s, no `proxy=` / `proxies=` /
  `trust_env=` other than False outside the builders, no `mounts=` (nor an
  outbound builder's `transport=`);
* no other HTTP library (`requests`, `urllib3`, `urllib.request`) is
  imported, and no `http.client.HTTPSConnection` made (the deployer's
  `http.client` speaks to the Docker socket, a Unix socket).

The Redis clients are held to `redis_client` by `tests/test_extra_ca.py`.
Proven against a planted tree of each shape.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import List

import pytest

REPO = Path(__file__).resolve().parents[1]
SCANNED = ("app", "enterprise/brutor_enterprise")

# The modules that build what the rules forbid elsewhere.
CLIENT_BUILDERS = {"app/services/outbound_http.py", "app/services/first_party_http.py"}
CONTEXT_BUILDER = "app/services/extra_ca.py"
# The one builder of AWS SDK clients (the outbound policy, the egress proxy, the trust bundle).
AWS_BUILDER = "app/services/outbound_aws.py"
# Where routing (a proxy, the environment's proxy settings) is decided.
ROUTING_BUILDERS = CLIENT_BUILDERS | {AWS_BUILDER}

HTTPX_CLIENTS = {"Client", "AsyncClient", "HTTPTransport", "AsyncHTTPTransport"}
HTTPX_FUNCTIONS = {"get", "post", "put", "patch", "delete", "head", "options", "request", "stream"}
SSL_CONTEXTS = {"create_default_context", "SSLContext", "_create_unverified_context"}
OTHER_HTTP = {"requests", "urllib3", "urllib.request"}
# The builders; a `verify=` given to one would be the caller's trust, not the installation's.
BUILDER_CALLS = {"first_party_client", "first_party_async_client", "outbound_client", "outbound_async_client",
                 "aws_client", "tenant_aws_client"}
OUTBOUND_CALLS = {"outbound_client", "outbound_async_client", "aws_client", "tenant_aws_client"}
QDRANT_CLIENTS = {"QdrantClient", "AsyncQdrantClient"}


def _name(node: ast.AST) -> str:
    """`a.b.c` of a call's function, or the bare name."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _is_trust_context(node: ast.AST) -> bool:
    return isinstance(node, ast.Call) and _name(node.func).split(".")[-1] == "trust_context"


def _is_call_to(node: ast.AST, function: str) -> bool:
    return isinstance(node, ast.Call) and _name(node.func).split(".")[-1] == function


def _is_aws_client(call: ast.Call, name: str) -> bool:
    """`boto3.client(...)`, `boto3.resource(...)`, or `.client`/`.resource` of
    a boto3 session (a receiver whose name ends in `session`, or
    `boto3.session.Session()` itself)."""
    head, _, last = name.rpartition(".")
    if last not in ("client", "resource"):
        return False
    if head == "boto3":
        return True
    receiver = call.func.value if isinstance(call.func, ast.Attribute) else None
    if isinstance(receiver, ast.Call):
        return _name(receiver.func).endswith("Session")
    return head.lower().endswith("session")


def _keyword(call: ast.Call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def offences(path: Path, relative: str) -> List[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    # What `from httpx import Client` and the like bind here.
    httpx_names, ssl_names = {}, {}
    found: List[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                bound = alias.asname or alias.name
                if node.module == "httpx":
                    httpx_names[bound] = alias.name
                elif node.module == "ssl":
                    ssl_names[bound] = alias.name
            if node.module in OTHER_HTTP or node.module.split(".")[0] in ("requests", "urllib3"):
                found.append(f"{relative}:{node.lineno}: imports {node.module}")
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name in OTHER_HTTP or alias.name.split(".")[0] in ("requests", "urllib3"):
                    found.append(f"{relative}:{node.lineno}: imports {alias.name}")
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _name(node.func)
        head, _, last = name.rpartition(".")
        line = f"{relative}:{node.lineno}"
        httpx_attr = last if head == "httpx" else httpx_names.get(name) if not head else None
        if httpx_attr in HTTPX_CLIENTS and relative not in CLIENT_BUILDERS:
            found.append(f"{line}: httpx.{httpx_attr} outside the client builders")
        if httpx_attr in HTTPX_FUNCTIONS:
            found.append(f"{line}: httpx.{httpx_attr}() builds a default client")
        ssl_attr = last if head == "ssl" else ssl_names.get(name) if not head else None
        # A server asks for its peers' certificates by its own authority; it calls nobody.
        serves = ssl_attr == "SSLContext" and [ast.unparse(a) for a in node.args] == ["ssl.PROTOCOL_TLS_SERVER"]
        if ssl_attr in SSL_CONTEXTS and relative != CONTEXT_BUILDER and not serves:
            found.append(f"{line}: ssl.{ssl_attr} outside extra_ca")
        verify = _keyword(node, "verify")
        if verify is not None and relative not in CLIENT_BUILDERS and (
            last in BUILDER_CALLS or (isinstance(verify, ast.Constant) and verify.value is False)
        ):
            found.append(f"{line}: verify= passed to {name}")
        if last == "HTTPSConnection":
            found.append(f"{line}: http.client.HTTPSConnection verifies against the default store")
        if last in QDRANT_CLIENTS and not _is_trust_context(_keyword(node, "verify")):
            found.append(f"{line}: {last} without verify=trust_context()")
        if (relative == AWS_BUILDER and _is_aws_client(node, name)
                and not _is_call_to(_keyword(node, "verify"), "trust_bundle")):
            found.append(f"{line}: an AWS SDK client without verify=trust_bundle()")
        compatibility = _keyword(node, "check_compatibility")
        if last in QDRANT_CLIENTS and not (isinstance(compatibility, ast.Constant) and compatibility.value is False):
            found.append(f"{line}: {last} without check_compatibility=False (its check is a bare httpx.get)")
    return found


def egress_offences(tree, relative: str) -> List[str]:
    """Every client of an administrator destination is made by a builder that
    knows the egress proxy (BRUTOR_OUTBOUND_PROXY) and the outbound policy:

    * aiohttp is not used (an aiohttp session would be a second HTTP stack
      beside `outbound_http`'s);
    * an AWS SDK client is made by `outbound_aws.aws_client` only;
    * no call outside the builders passes `proxy=` or `proxies=` (botocore's
      `Config` included), nor `trust_env=` other than False (the
      environment's proxy variables are never used), and no builder call
      passes `mounts=` (nor `transport=` to an outbound builder): routing is
      the builders'."""
    found: List[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            modules = [node.module or ""]
        else:
            modules = []
        if any(module.split(".")[0] == "aiohttp" for module in modules):
            found.append(f"{relative}:{node.lineno}: imports aiohttp (administrator destinations go through "
                         "outbound_http's builders)")
        if not isinstance(node, ast.Call):
            continue
        name = _name(node.func)
        last = name.rpartition(".")[2]
        line = f"{relative}:{node.lineno}"
        if _is_aws_client(node, name) and relative != AWS_BUILDER:
            found.append(f"{line}: an AWS SDK client outside outbound_aws.aws_client")
        if relative in ROUTING_BUILDERS:
            continue
        for keyword in node.keywords:
            if keyword.arg in ("proxy", "proxies"):
                found.append(f"{line}: {keyword.arg}= passed to {name} (BRUTOR_OUTBOUND_PROXY routes "
                             "administrator destinations)")
            elif keyword.arg == "trust_env" and not (
                isinstance(keyword.value, ast.Constant) and keyword.value.value is False
            ):
                found.append(f"{line}: trust_env= passed to {name} (the environment's proxy variables are never used)")
            elif keyword.arg == "mounts" and last in BUILDER_CALLS:
                found.append(f"{line}: mounts= passed to {name}")
            elif keyword.arg == "transport" and last in OUTBOUND_CALLS:
                found.append(f"{line}: transport= passed to {name}")
    return found


def egress_scan(root: Path, directories=SCANNED) -> List[str]:
    found: List[str] = []
    for directory in directories:
        base = root / directory
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            relative = path.relative_to(root).as_posix()
            if "/tests/" in relative:
                continue
            found += egress_offences(ast.parse(path.read_text(encoding="utf-8"), filename=str(path)), relative)
    return found


def test_every_administrator_destination_client_is_made_by_a_proxy_aware_builder():
    found = egress_scan(REPO)
    assert found == [], (
        "a client of an administrator destination is built outside the proxy-aware builders "
        "(outbound_http.outbound_client / outbound_async_client, outbound_aws.aws_client):\n" + "\n".join(found)
    )


EGRESS_PLANTS = {
    "app/p1.py": "import aiohttp\n",
    "app/p2.py": "from aiohttp import ClientSession\nfrom aiohttp.abc import AbstractResolver\n",
    "app/p3.py": (
        "import boto3\nfrom app.services.extra_ca import trust_bundle\nboto3.client('s3', verify=trust_bundle())\n"
        "boto3.session.Session().client('ecs', verify=trust_bundle())\n"
    ),
    "app/p4.py": (
        "from botocore.config import Config\nConfig(proxies={'https': 'http://p:3128'})\n"
        "from app.services.outbound_http import outbound_client\noutbound_client(proxy='http://p:3128')\n"
    ),
    "app/p5.py": (
        "from app.services.first_party_http import first_party_client\n"
        "first_party_client('core-gateway', trust_env=True)\nf(trust_env=flag)\n"
    ),
    "app/p6.py": (
        "from app.services.outbound_http import outbound_async_client\n"
        "outbound_async_client(mounts={})\noutbound_async_client(transport=t)\n"
        "from app.services.outbound_aws import aws_client\naws_client('s3', transport=t)\n"
    ),
    "app/fine_egress.py": (
        "from app.services.outbound_aws import aws_client\naws_client('s3', region_name='us-east-1')\n"
        "from app.services.outbound_http import outbound_client\noutbound_client(timeout=3, trust_env=False)\n"
        "docker.containers.run('x', mounts=[m])\n"
    ),
    "app/services/outbound_aws.py": (
        "import boto3\nboto3.session.Session().client('s3', config=Config(proxies={}))\n"
    ),
    "app/services/outbound_http.py": "import httpx\nhttpx.AsyncClient(trust_env=False, mounts={})\n",
}


def test_the_egress_scan_notices_each_planted_shape(tmp_path):
    for relative, text in EGRESS_PLANTS.items():
        (tmp_path / relative).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / relative).write_text(text)
    assert sorted(egress_scan(tmp_path, ("app",))) == sorted([
        "app/p1.py:1: imports aiohttp (administrator destinations go through outbound_http's builders)",
        "app/p2.py:1: imports aiohttp (administrator destinations go through outbound_http's builders)",
        "app/p2.py:2: imports aiohttp (administrator destinations go through outbound_http's builders)",
        "app/p3.py:3: an AWS SDK client outside outbound_aws.aws_client",
        "app/p3.py:4: an AWS SDK client outside outbound_aws.aws_client",
        "app/p4.py:2: proxies= passed to Config (BRUTOR_OUTBOUND_PROXY routes administrator destinations)",
        "app/p4.py:4: proxy= passed to outbound_client (BRUTOR_OUTBOUND_PROXY routes administrator destinations)",
        "app/p5.py:2: trust_env= passed to first_party_client (the environment's proxy variables are never used)",
        "app/p5.py:3: trust_env= passed to f (the environment's proxy variables are never used)",
        "app/p6.py:2: mounts= passed to outbound_async_client",
        "app/p6.py:3: transport= passed to outbound_async_client",
        "app/p6.py:5: transport= passed to aws_client",
    ])


FIRST_PARTY_CALLS = {"first_party_client", "first_party_async_client", "first_party_request"}


def registered_services(trees) -> set:
    """The first-party services the code registers: `register_service("name", ...)`."""
    names = set()
    for tree in trees:
        for node in ast.walk(tree):
            if (isinstance(node, ast.Call) and _name(node.func).split(".")[-1] == "register_service"
                    and node.args and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)):
                names.add(node.args[0].value)
    return names


def first_party_offences(tree, relative: str, services: set) -> List[str]:
    """A first-party client names one service of the installation, as a
    literal: never a URL, a variable, or a service nobody registered."""
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or _name(node.func).split(".")[-1] not in FIRST_PARTY_CALLS:
            continue
        if relative == "app/services/first_party_http.py":
            continue
        first = node.args[0] if node.args else _keyword(node, "service")
        if not (isinstance(first, ast.Constant) and isinstance(first.value, str) and first.value in services):
            found.append(f"{relative}:{node.lineno}: {_name(node.func)} without a named service of the "
                         f"installation (one of {', '.join(sorted(services))})")
    return found


def scan(root: Path, directories=SCANNED) -> List[str]:
    found: List[str] = []
    parsed = []
    for directory in directories:
        base = root / directory
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*.py")):
            relative = path.relative_to(root).as_posix()
            if "/tests/" in relative:
                continue
            found += offences(path, relative)
            parsed.append((relative, ast.parse(path.read_text(encoding="utf-8"), filename=str(path))))
    services = registered_services(tree for _, tree in parsed)
    for relative, tree in parsed:
        found += first_party_offences(tree, relative, services)
    return found


def test_every_tls_client_verifies_against_the_one_trust_builder():
    found = scan(REPO)
    assert found == [], (
        "a TLS client is built outside the trust builders (use first_party_http, outbound_http, "
        "extra_ca.trust_context()):\n" + "\n".join(found)
    )


def test_the_enterprise_package_is_scanned_where_it_is_there():
    if not (REPO / "enterprise/brutor_enterprise").is_dir():
        pytest.skip("the Enterprise package is not in this tree")
    assert any(p for p in (REPO / "enterprise/brutor_enterprise").rglob("*.py"))


PLANTS = {
    "app/a.py": "import httpx\nc = httpx.AsyncClient(timeout=3)\n",
    "app/b.py": "from httpx import Client as C\nc = C()\n",
    "app/c.py": "import httpx\nhttpx.post('https://x')\n",
    "app/d.py": "import ssl\nctx = ssl.create_default_context()\n",
    "app/e.py": "from app.services.first_party_http import first_party_client\nfirst_party_client('core-gateway', verify=False)\n",
    "app/g.py": "from qdrant_client import QdrantClient\nQdrantClient(url='https://q')\n",
    "app/h.py": "import requests\nimport urllib.request\n",
    "app/i.py": "import http.client\nhttp.client.HTTPSConnection('x')\nf(verify=False)\n",
    "app/fine.py": (
        "from app.services.extra_ca import trust_context\n"
        "from qdrant_client import QdrantClient\n"
        "q = QdrantClient(url='https://q', verify=trust_context(), check_compatibility=False)\n"
        "from urllib.parse import urlparse\n"
        "from app.services.outbound_aws import aws_client\naws_client('s3', region_name='us-east-1')\n"
    ),
    "app/j.py": "from app.services.outbound_aws import aws_client\naws_client('s3', verify=False)\n",
    "app/services/outbound_aws.py": (
        "import boto3\nboto3.client('s3')\nsession = boto3.session.Session()\nsession.client('ecs')\n"
        "boto3.session.Session().resource('s3')\nself.client('s3')\n"
        "from app.services.extra_ca import trust_bundle\nboto3.client('s3', verify=trust_bundle())\n"
    ),
    "app/k.py": (
        "from app.services.first_party_http import first_party_client, first_party_request, register_service\n"
        "register_service('core-gateway', lambda: None)\n"
        "first_party_client(url)\n"
        "first_party_request('a2a-registry', 'GET', 'https://a2aregistry.org')\n"
        "first_party_client('core-gateway', timeout=3)\n"
    ),
    "app/services/first_party_http.py": "import httpx\nhttpx.Client(verify=1)\n",
    "app/services/extra_ca.py": "import ssl\nssl.create_default_context()\n",
}


def test_the_scan_notices_each_planted_shape(tmp_path):
    for relative, text in PLANTS.items():
        (tmp_path / relative).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / relative).write_text(text)
    assert scan(tmp_path, ("app",)) == [
        "app/a.py:2: httpx.AsyncClient outside the client builders",
        "app/b.py:2: httpx.Client outside the client builders",
        "app/c.py:2: httpx.post() builds a default client",
        "app/d.py:2: ssl.create_default_context outside extra_ca",
        "app/e.py:2: verify= passed to first_party_client",
        "app/g.py:2: QdrantClient without verify=trust_context()",
        "app/g.py:2: QdrantClient without check_compatibility=False (its check is a bare httpx.get)",
        "app/h.py:1: imports requests",
        "app/h.py:2: imports urllib.request",
        "app/i.py:2: http.client.HTTPSConnection verifies against the default store",
        "app/i.py:3: verify= passed to f",
        "app/j.py:2: verify= passed to aws_client",
        "app/services/outbound_aws.py:2: an AWS SDK client without verify=trust_bundle()",
        "app/services/outbound_aws.py:4: an AWS SDK client without verify=trust_bundle()",
        "app/services/outbound_aws.py:5: an AWS SDK client without verify=trust_bundle()",
        "app/k.py:3: first_party_client without a named service of the installation (one of core-gateway)",
        "app/k.py:4: first_party_request without a named service of the installation (one of core-gateway)",
    ]
