# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A skill's egress allow-list reaches public destinations, and private ones
only inside what the operator declared: private networks and names are
operator-only.

The operator declares them in one install setting
(`BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS`), read by the skill runner and
the Control Plane alike; nothing a tenant writes does. Unset (the cases below
until the last section), the Control Plane refuses, with a 422 that names the
rule and the setting,
a network rule that covers even one address that is not public, and a host
rule whose name is private by definition (`*.internal`, `*.local`, ...) or
spells out a non-public address (`10.0.0.1.nip.io`). The address classes are
the runner's (`skill-runner/src/egress.rs`, `is_public`/`is_metadata`): one
definition here, pinned against that source. Every write path is covered:
create, update and a new version copied from one whose stored list predates
this rule (no data migration: the copy is refused, and the runner refuses
such a row at connect time anyway).
"""

from __future__ import annotations

import ipaddress
import json
import re

import pytest
from sqlalchemy import text

from app.api.v1.endpoints.admin.agent_skills import create_agent_skills_admin_router
from app.core.logging_system import BrutorLogger
from app.services import agent_skill_egress as egress
from tests.admin_endpoint_harness import build_admin_harness, throwaway_pg_database
from tests.app_factory import COMMUNITY, edition_under_test
from tests.siblings import sibling_file

BASE = "/v1/admin/agent-skills"
SETTING = "BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS"


def _refusal(rule: dict) -> str:
    with pytest.raises(egress.EgressRefused) as e:
        egress.canonical([rule])
    return str(e.value)


# ---------------------------------------------------------------------------
# Networks
# ---------------------------------------------------------------------------

NON_PUBLIC_NETWORKS = [
    # RFC 1918, shared (CGNAT), benchmarking, documentation, protocol, relay, reserved
    "10.0.0.0/8", "10.20.0.0/16", "10.0.0.5/32", "172.16.0.0/12", "172.31.255.0/24", "192.168.0.0/16",
    "192.168.1.0/24", "100.64.0.0/10", "100.127.255.255/32", "198.18.0.0/15", "198.19.0.0/16",
    "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.51.100.0/24", "203.0.113.0/24",
    "240.0.0.0/4", "255.255.255.255/32",
    # link-local and the cloud metadata services
    "169.254.0.0/16", "169.254.169.254/32", "100.100.100.200/32",
    # a public-looking network that overlaps a non-public one
    "0.0.0.0/1", "8.0.0.0/5", "128.0.0.0/1", "172.0.0.0/8", "172.0.0.0/11", "192.168.0.0/15",
    "100.0.0.0/8", "64.0.0.0/2", "198.0.0.0/8", "192.0.0.0/16", "203.0.0.0/16", "224.0.0.0/3",
    # IPv6: unique-local, link-local, the AWS metadata address, outside global unicast
    "fc00::/7", "fd00::/8", "fd12:3456::/32", "fd00:ec2::254/128", "fe80::/10", "fec0::/10",
    "4000::/2", "::/8", "100::/64", "::/1", "8000::/1",
    # IPv6 special ranges inside 2000::/3, and networks covering them
    "2001::/32", "2001::/23", "2001:db8::/32", "2001:db8:1::/48", "2002::/16", "3fff::/20",
    "2001:20::/28", "2000::/3", "2000::/4", "2001::/16",
    # IPv4 embedded in IPv6: NAT64 and 6to4 of a private network, and IPv4-mapped
    "64:ff9b::a00:0/104", "64:ff9b::c0a8:0/112", "64:ff9b::a9fe:a9fe/128", "64:ff9b::/96",
    "64:ff9b::/64", "64:ff9b::/32", "2002:a00::/24", "2002:c0a8::/32",
    "::ffff:10.0.0.0/104", "::ffff:0:0/96", "::a00:0/104",
    # written another way: still the network it is
    "10.0.0.0/255.0.0.0", " 10.0.0.0/8 ", "2001:0DB8:0000::/32", "FD00::/8", "64:FF9B::0A00:0/104",
]


@pytest.mark.parametrize("cidr", NON_PUBLIC_NETWORKS)
def test_a_network_that_is_not_public_is_refused(cidr):
    message = _refusal({"cidr": cidr, "ports": [443]})
    assert "operator" in message, message
    # Named: the rule as written (or the one refusal that names no setting:
    # an IPv4 network written as IPv6, which is refused for its form).
    assert cidr.strip() in message or repr(cidr) in message, message


@pytest.mark.parametrize("cidr", [c for c in NON_PUBLIC_NETWORKS if not c.strip().lower().startswith("::ffff:")])
def test_the_refusal_names_the_operator_setting(cidr):
    assert SETTING in _refusal({"cidr": cidr}), cidr


@pytest.mark.parametrize("cidr", ["::ffff:8.8.8.0/120", "::ffff:8.8.8.8/128"])
def test_an_ipv4_network_written_as_ipv6_is_refused(cidr):
    # The runner matches an IPv4 address against an IPv4 rule only, so a
    # mapped network would never match: write it as IPv4.
    assert "IPv4" in _refusal({"cidr": cidr})


@pytest.mark.parametrize("cidr", [
    "fe80::%eth0/64", "2600::%1/16", "0xa.0.0.0/8", "167772160/8", "010.0.0.0/8", "10.0.0.1/8",
    "10.0.0.0/33", "10.0.0.0/-1", "10.0.0.0", "10.0.0.0/8/8", "",
])
def test_text_that_is_not_one_network_is_refused(cidr):
    _refusal({"cidr": cidr})


@pytest.mark.parametrize("cidr,stored", [
    ("8.8.8.0/24", "8.8.8.0/24"), ("1.1.1.1/32", "1.1.1.1/32"), ("11.0.0.0/8", "11.0.0.0/8"),
    ("8.0.0.0/7", "8.0.0.0/7"), ("100.128.0.0/9", "100.128.0.0/9"), ("172.32.0.0/11", "172.32.0.0/11"),
    ("198.20.0.0/14", "198.20.0.0/14"), ("8.8.8.0/255.255.255.0", "8.8.8.0/24"),
    ("2606:4700::/32", "2606:4700::/32"), ("2600::/12", "2600::/12"), ("2A00:1450::/32", "2a00:1450::/32"),
    ("64:ff9b::808:800/120", "64:ff9b::808:800/120"), ("2001:4860::/32", "2001:4860::/32"),
])
def test_a_public_network_is_allowed(cidr, stored):
    assert egress.canonical([{"cidr": cidr}]) == [{"cidr": stored, "ports": [443]}]


def test_never_allowed_networks_say_no_setting_opens_them():
    for cidr in ("127.0.0.0/8", "::1/128", "224.0.0.0/4", "ff00::/8", "0.0.0.0/8"):
        assert "no setting opens" in _refusal({"cidr": cidr}), cidr


# ---------------------------------------------------------------------------
# Hosts
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("host", [
    "localhost", "api.localhost", "metadata.google.internal", "instance-data.ec2.internal",
    "metadata.goog", "x.metadata.goog", "Metadata.Google.Internal", "printer.local", "router.home.arpa",
    "nas.lan", "db.corp", "wiki.intranet", "box.localdomain", "srv.home", "app.private",
    "*.internal.example.internal", "*.svc.cluster.local", "1.0.0.10.in-addr.arpa",
    "b.a.9.8.7.6.5.0.4.0.0.0.3.0.0.0.2.0.0.0.1.0.0.0.0.0.0.0.1.2.3.4.ip6.arpa",
    "10.0.0.1.nip.io", "app.192.168.1.10.sslip.io", "127.0.0.1.nip.io", "169.254.169.254.nip.io",
    "127-0-0-1.sslip.io", "app-10-0-0-1.nip.io", "x.100-64-0-1.example.com", "*.10.0.0.1.nip.io",
])
def test_a_host_that_names_a_non_public_destination_is_refused(host):
    message = _refusal({"host": host})
    assert repr(host) in message or host.lower() in message, message


@pytest.mark.parametrize("host", ["metadata.google.internal", "printer.local", "10.0.0.1.nip.io", "app-10-0-0-1.nip.io"])
def test_a_private_host_refusal_names_the_operator_setting(host):
    message = _refusal({"host": host})
    assert "operator" in message and SETTING in message, message


@pytest.mark.parametrize("host", [
    "api.example.com", "*.example.org", "8.8.8.8.nip.io", "v1-2-3-4.example.com", "internal.example.com",
    "local.example.com", "corp.example.com", "api.internal-tools.example.com", "2-1-1-1.example.com",
    "10.example.com", "1.2.3.example.com",
])
def test_a_public_host_is_allowed(host):
    assert egress.canonical([{"host": host}]) == [{"host": host, "ports": [443]}]


# ---------------------------------------------------------------------------
# One definition, the runner's
# ---------------------------------------------------------------------------

def _runner_egress() -> str:
    return sibling_file("skill-runner", "src/egress.rs").read_text(encoding="utf-8")


def _rust_fn(source: str, name: str) -> str:
    start = source.index(f"pub fn {name}(")
    end = source.index("\n}\n", start)
    return source[start:end]


def test_the_ipv4_classes_are_the_runners():
    body = _rust_fn(_runner_egress(), "is_public")
    v4 = {
        ipaddress.ip_network(f"{'.'.join(octets.replace(' ', '').split(','))}/{prefix}")
        for octets, prefix in re.findall(r"\(\[([\d,\s]+)\],\s*(\d+)\)", body)
    }
    assert len(v4) == 15
    assert v4 == set(egress.NOT_GLOBAL_V4)


def test_the_ipv6_classes_are_the_runners():
    body = _rust_fn(_runner_egress(), "is_public")
    v6 = {ipaddress.ip_network(f"{net}/{prefix}") for net, prefix in re.findall(r'\("([0-9a-f:]+)",\s*(\d+)\)', body)}
    assert v6 == set(egress.NOT_GLOBAL_V6)
    assert 'in_v6(v6, "2000::", 3)' in body and egress.GLOBAL_UNICAST_V6 == ipaddress.ip_network("2000::/3")
    assert 'in_v6(v6, "64:ff9b::", 96)' in body and egress.NAT64 == ipaddress.ip_network("64:ff9b::/96")


def test_the_metadata_addresses_are_the_runners():
    body = _rust_fn(_runner_egress(), "is_metadata")
    v4 = {ipaddress.ip_network(".".join(m.replace(" ", "").split(",")))
          for m in re.findall(r"Ipv4Addr::new\(([\d,\s]+)\)", body)}
    v6 = {ipaddress.ip_network(f"{net}/{prefix}") for net, prefix in re.findall(r'in_v6\(v6, "([0-9a-f:]+)", (\d+)\)', body)}
    assert v4 | v6 == set(egress.METADATA_NETWORKS)
    # The Core Gateway's set (outbound_policy.rs): the instance metadata
    # address, the Azure WireServer, Alibaba Cloud's, the AWS IPv6 platform range.
    assert set(egress.METADATA_NETWORKS) == {
        ipaddress.ip_network(n) for n in ("169.254.169.254/32", "168.63.129.16/32", "100.100.100.200/32", "fd00:ec2::/32")
    }
    # None is inside a public network, so no tenant rule reaches it, in any form.
    for net in egress.METADATA_NETWORKS:
        assert not egress.network_is_public(net), net
        assert "a cloud metadata address" in _refusal({"cidr": str(net)}), net
    for nat64 in ("64:ff9b::a83f:8110/128", "64:ff9b::a83f:8100/120"):
        assert not egress.network_is_public(ipaddress.ip_network(nat64)), nat64
    assert "a cloud metadata address" in _refusal({"cidr": "168.63.129.0/24"})
    assert "a cloud metadata address" not in _refusal({"cidr": "fd00:ec3::/32"})
    assert egress.network_is_public(ipaddress.ip_network("168.63.129.17/32"))


def test_the_operator_setting_is_the_runners():
    env = sibling_file("skill-runner", "src/env_vars.rs").read_text(encoding="utf-8")
    assert f'name: "{egress.OPERATOR_SETTING}"' in env
    assert egress.OPERATOR_SETTING == SETTING


def test_network_is_public_agrees_with_the_runner_on_every_boundary():
    """Address by address at each range's edges, the runner's `is_public`
    written out in Python from its lists, against the network check."""
    def runner_is_public(ip) -> bool:
        if ip.version == 6 and ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        if any(ip in n for n in egress.METADATA_NETWORKS if n.version == ip.version):
            return False
        if ip.version == 4:
            return not any(ip in n for n in egress.NOT_GLOBAL_V4)
        if ip in egress.NAT64:
            return runner_is_public(ipaddress.IPv4Address(ip.packed[12:]))
        return ip in egress.GLOBAL_UNICAST_V6 and not any(ip in n for n in egress.NOT_GLOBAL_V6)

    edges = []
    for n in (*egress.NOT_GLOBAL_V4, *egress.NOT_GLOBAL_V6, egress.GLOBAL_UNICAST_V6, egress.NAT64,
              *egress.METADATA_NETWORKS):
        top = 2 ** n.max_prefixlen - 1
        for v in (int(n.network_address) - 1, int(n.network_address), int(n.broadcast_address),
                  int(n.broadcast_address) + 1):
            if 0 <= v <= top:
                edges.append(ipaddress.ip_address(v) if n.version == 4 else ipaddress.IPv6Address(v))
    for ip in edges:
        if ip.version == 6 and ip.ipv4_mapped is not None:
            continue  # refused for its form, not its class
        single = ipaddress.ip_network(f"{ip}/{ip.max_prefixlen}")
        assert egress.network_is_public(single) == runner_is_public(ip), ip


# ---------------------------------------------------------------------------
# Every write path
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def h():
    for url in throwaway_pg_database("skill_egress_op"):
        harness = build_admin_harness(
            [create_agent_skills_admin_router(logger=BrutorLogger("test-skill-egress"))], database_url=url
        )
        yield harness
        harness.close()


_n = {"i": 0}


def _create(h, headers=None, params=None, **over):
    _n["i"] += 1
    return h.client.post(
        BASE, json={"name": f"egress-op-{_n['i']}", "description": "d", "skill_md_content": "# x", **over},
        headers=headers or h.headers("t1"), params=params,
    )


def _detail(r) -> str:
    return str(r.json())


@pytest.mark.parametrize("rule", [{"cidr": "10.0.0.0/8", "ports": [5432]}, {"cidr": "fd00::/8"},
                                  {"host": "metadata.google.internal"}, {"cidr": "64:ff9b::a00:0/104"}])
def test_create_refuses_a_private_rule_with_a_clear_422(h, rule):
    r = _create(h, egress_allowlist=[{"host": "api.example.com"}, rule])
    assert r.status_code == 422, r.text
    detail = _detail(r)
    assert next(iter(rule.values())) in detail and SETTING in detail and "operator" in detail, detail


def test_update_refuses_a_private_rule_with_a_clear_422(h):
    r = _create(h, egress_allowlist=[{"cidr": "8.8.8.0/24"}])
    assert r.status_code == 201, r.text
    skill = r.json()["skill"]
    bad = h.client.patch(f"{BASE}/{skill['id']}", json={"egress_allowlist": [{"cidr": "192.168.0.0/16"}]},
                         headers=h.headers("t1"))
    assert bad.status_code == 422, bad.text
    assert "192.168.0.0/16" in _detail(bad) and SETTING in _detail(bad)
    again = h.client.get(f"{BASE}/{skill['id']}", headers=h.headers("t1"))
    assert again.json()["skill"]["egress_allowlist"] == [{"cidr": "8.8.8.0/24", "ports": [443]}]


@pytest.mark.skipif(edition_under_test() == COMMUNITY, reason="Community has no system administrator")
def test_a_system_admin_cannot_save_a_private_rule_either(h):
    r = _create(h, headers=h.sys_headers(), params={"tenant_id": "t1"}, egress_allowlist=[{"cidr": "10.0.0.0/8"}])
    assert r.status_code == 422, r.text
    assert SETTING in _detail(r)


def test_a_new_version_of_a_row_with_a_private_rule_is_refused(h):
    """A row saved before this rule (no data migration) is not carried into
    a new draft: the copy is a write like any other."""
    r = _create(h, egress_allowlist=[{"cidr": "8.8.8.0/24"}])
    assert r.status_code == 201, r.text
    skill = r.json()["skill"]
    with h.Factory() as s:
        s.execute(text("UPDATE agent_skills SET egress_allowlist = :v WHERE id = :id"),
                  {"v": '[{"cidr": "10.20.0.0/16", "ports": [5432]}]', "id": skill["id"]})
        s.commit()
    copy = h.client.post(f"{BASE}/{skill['id']}/versions", json={"version": "1.1.0"}, headers=h.headers("t1"))
    assert copy.status_code == 422, copy.text
    assert "10.20.0.0/16" in _detail(copy) and SETTING in _detail(copy)
    with h.Factory() as s:
        n = s.execute(text("SELECT count(*) FROM agent_skills WHERE name = :n"), {"n": skill["name"]}).scalar()
    assert n == 1


# ---------------------------------------------------------------------------
# Inside the operator's private destinations
# ---------------------------------------------------------------------------
#
# The operator declares the private networks and names skills may reach in
# the setting; the Control Plane reads it through its registry, parses it as
# the runner does, and saves a tenant's rule for a private destination only
# inside it. One set of cases with the runner
# (`skill-runner/tests/vectors/egress_private_destinations.json`).

def _vectors() -> dict:
    return json.loads(
        sibling_file("skill-runner", "tests/vectors/egress_private_destinations.json").read_text(encoding="utf-8")
    )


def test_the_setting_parses_as_the_runner_parses_it():
    cases = _vectors()["settings"]
    assert len(cases) > 50
    for case in cases:
        if case.get("refused"):
            with pytest.raises(egress.EgressSettingRefused):
                egress.parse_operator_setting(case["value"])
        else:
            assert egress.parse_operator_setting(case["value"]).to_strings() == case["destinations"], case


def test_a_rule_is_saved_exactly_inside_the_operator_setting():
    n = 0
    for group in _vectors()["rules"]:
        operator = egress.parse_operator_setting(group["setting"])
        for rule, saved in group["cases"]:
            if saved:
                assert egress.canonical([rule], operator=operator) == [{**rule, "ports": [443]}], (group["setting"], rule)
            else:
                with pytest.raises(egress.EgressRefused):
                    egress.canonical([rule], operator=operator)
            n += 1
    assert n > 70


def test_the_never_networks_are_the_runners():
    source = _runner_egress()
    v4 = {ipaddress.ip_network(f"{'.'.join(o.replace(' ', '').split(','))}/{p}")
          for o, p in re.findall(r"\(\[([\d,\s]+)\],\s*(\d+)\)", source[source.index("pub const NEVER_V4"):source.index("pub const NEVER_V6")])}
    line = source[source.index("pub const NEVER_V6"):]
    line = line[:line.index("];")]
    v6 = {ipaddress.ip_network(f"{n}/{p}") for n, p in re.findall(r'\("([0-9a-f:]+)",\s*(\d+)\)', line)}
    assert v4 | v6 == set(egress._NEVER)


def test_a_name_reaches_inside_only_what_the_operator_declared():
    op = egress.parse_operator_setting("10.20.0.0/16,*.svc.cluster.local,git.corp.internal")
    assert egress.canonical([{"host": "db.ns.svc.cluster.local", "ports": [5432]}], operator=op)
    message = _refusal_under(op, {"host": "*.cluster.local"})
    assert "*.cluster.local" in message and SETTING in message and "name" in message, message
    message = _refusal_under(op, {"cidr": "10.21.0.0/16"})
    assert "10.21.0.0/16" in message and SETTING in message, message


def _refusal_under(operator, rule: dict) -> str:
    with pytest.raises(egress.EgressRefused) as e:
        egress.canonical([rule], operator=operator)
    return str(e.value)


def test_an_empty_setting_allows_no_private_destination(monkeypatch):
    monkeypatch.delenv(SETTING, raising=False)
    assert egress.operator_destinations().to_strings() == []
    assert SETTING in _refusal({"cidr": "10.20.0.0/16"})
    monkeypatch.setenv(SETTING, "")
    assert egress.operator_destinations().to_strings() == []


def test_the_control_plane_reads_the_setting_through_its_registry(monkeypatch):
    from app.env_registry import REGISTRY
    from app.env_vars import BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS as var

    assert REGISTRY.find(SETTING) is var and var.name == egress.OPERATOR_SETTING
    assert var.mismatch("10.20.0.0/16, *.svc.cluster.local") is None
    for bad in ("127.0.0.0/8", "10.0.0.1/8", "*.localhost", "10.0.0.0/8,10.0.0.0/8"):
        assert var.mismatch(bad), bad
    monkeypatch.setenv(SETTING, "10.20.0.0/16,*.svc.cluster.local")
    assert egress.operator_destinations().to_strings() == ["10.20.0.0/16", "*.svc.cluster.local"]
    assert egress.canonical([{"cidr": "10.20.1.0/24"}, {"host": "db.svc.cluster.local"}]) == [
        {"host": "db.svc.cluster.local", "ports": [443]}, {"cidr": "10.20.1.0/24", "ports": [443]},
    ]


def test_the_runner_and_the_control_plane_document_the_same_setting():
    env = sibling_file("skill-runner", "src/env_vars.rs").read_text(encoding="utf-8")
    from app.env_vars import BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS as var

    block = env[env.index(f'name: "{SETTING}"'):]
    example = re.search(r'example: "([^"]*)"', block).group(1)
    assert var.example == example
    assert var.mismatch(example) is None


def test_create_and_update_save_a_rule_inside_the_setting(h, monkeypatch):
    monkeypatch.setenv(SETTING, "10.20.0.0/16,*.svc.cluster.local")
    inside = [{"cidr": "10.20.0.0/24", "ports": [5432]}, {"host": "db.svc.cluster.local", "ports": [5432]}]
    r = _create(h, egress_allowlist=inside)
    assert r.status_code == 201, r.text
    skill = r.json()["skill"]
    assert {(x.get("cidr") or x.get("host")) for x in skill["egress_allowlist"]} == {"10.20.0.0/24", "db.svc.cluster.local"}
    for outside in ({"cidr": "10.21.0.0/24"}, {"host": "*.cluster.local"}, {"cidr": "10.20.0.0/15"}):
        bad = h.client.patch(f"{BASE}/{skill['id']}", json={"egress_allowlist": [outside]}, headers=h.headers("t1"))
        assert bad.status_code == 422, bad.text
        assert next(iter(outside.values())) in _detail(bad) and SETTING in _detail(bad)


def test_a_new_version_is_judged_by_the_setting_of_today(h, monkeypatch):
    monkeypatch.setenv(SETTING, "10.20.0.0/16")
    r = _create(h, egress_allowlist=[{"cidr": "10.20.0.0/16", "ports": [5432]}])
    assert r.status_code == 201, r.text
    skill = r.json()["skill"]
    monkeypatch.setenv(SETTING, "10.30.0.0/16")
    copy = h.client.post(f"{BASE}/{skill['id']}/versions", json={"version": "1.1.0"}, headers=h.headers("t1"))
    assert copy.status_code == 422, copy.text
    assert "10.20.0.0/16" in _detail(copy) and SETTING in _detail(copy)
