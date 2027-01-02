# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The Control Plane's half of the SSRF guard: URLs an administrator saves are judged against the rules the Core
Gateway and KB Connector Sync apply (`outbound_policy.rs`), under the same
setting, `BRUTOR_OUTBOUND_ALLOW_HOSTS`. Private addresses are refused by
default; link-local and cloud metadata always.
"""

import ipaddress

import pytest
from fastapi import HTTPException

from app.services import outbound_policy as op


@pytest.fixture(autouse=True)
def _no_allow_list(monkeypatch):
    monkeypatch.delenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", raising=False)


@pytest.fixture()
def dns(monkeypatch):
    """Resolve names from a table instead of the network."""
    table: dict = {}
    monkeypatch.setattr(op, "resolve", lambda host: [ipaddress.ip_address(a) for a in table.get(host, [])])
    return table


def test_metadata_and_link_local_are_always_refused(monkeypatch):
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "169.254.0.0/16,fe80::/10,0.0.0.0/0")
    assert op.check_url("http://169.254.169.254/latest/meta-data/")
    assert op.check_url("http://[fe80::1]/")
    assert op.check_url("http://[fd00:ec2::254]/")
    assert op.check_url("http://[64:ff9b:1::a9fe:a9fe]/")
    assert op.check_url("http://0.0.0.0/")
    assert op.check_url("http://0.1.2.3/")
    assert op.check_url("ftp://example.com/")


@pytest.mark.parametrize(
    "url",
    [
        "http://10.0.0.5:11434/v1",
        "http://172.16.1.1/",
        "http://192.168.1.10/",
        "http://127.0.0.1:3000/mcp",
        "http://100.64.3.3/",
        "http://[::1]/",
        "http://[fd12::1]/",
        "http://[fec0::1]/",
        "http://[::ffff:10.0.0.5]/",
        "http://[64:ff9b::a00:5]/",
        "http://[2002:a00:5::1]/",
    ],
)
def test_private_addresses_are_refused_by_default(url):
    assert op.check_url(url)


def test_public_addresses_pass():
    assert op.check_url("http://8.8.8.8/") is None
    assert op.check_url("https://[2606:4700::1]/") is None


def test_a_host_name_is_judged_where_it_is_fetched(dns):
    """As in the Core Gateway: saving does not resolve (the fetch does, on
    every address: `tests/test_outbound_http.py`)."""
    dns["postgres"] = ["172.18.0.4"]
    assert op.check_url("http://postgres:5432/") is None


def test_the_allow_list_takes_hosts_domains_addresses_and_ranges(monkeypatch):
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "ollama, *.svc.cluster.local, 10.20.0.0/16, 192.168.1.10")
    assert op.host_allowed("ollama") and op.host_allowed("OLLAMA.")
    assert op.host_allowed("qdrant.svc.cluster.local") and op.host_allowed("svc.cluster.local")
    assert not op.host_allowed("evil-svc.cluster.local.attacker.com")
    assert op.check_url("http://10.20.3.4/") is None
    assert op.check_url("http://192.168.1.10/") is None
    assert op.check_url("http://192.168.1.11/")
    assert op.check_url("http://10.0.0.5/")


def test_an_unreadable_allow_list_entry_refuses_the_start():
    from app.env_vars import BRUTOR_OUTBOUND_ALLOW_HOSTS

    assert BRUTOR_OUTBOUND_ALLOW_HOSTS.mismatch("ok.example,10.0.0.0/8") is None
    for bad in ("http://x.example", "x.example:8080", "10.0.0.0/33", "a*b"):
        assert BRUTOR_OUTBOUND_ALLOW_HOSTS.mismatch(bad), bad


def test_the_refusal_names_the_url_and_the_setting():
    with pytest.raises(HTTPException) as exc:
        op.assert_allowed_url("http://user:secret@10.0.0.5/mcp", "MCP server base URL")
    assert exc.value.status_code == 400
    detail = exc.value.detail
    assert "'http://10.0.0.5/mcp'" in detail and "secret" not in detail
    assert "BRUTOR_OUTBOUND_ALLOW_HOSTS" in detail
    with pytest.raises(HTTPException) as exc:
        op.assert_allowed_url("http://169.254.169.254/", "MCP server base URL")
    assert "never allowed" in exc.value.detail


def test_assert_helpers_walk_a_config():
    with pytest.raises(HTTPException):
        op.assert_allowed_urls_in({"base_url": "https://8.8.8.8", "seeds": ["http://169.254.169.254/"]})
    op.assert_allowed_urls_in({"base_url": "https://8.8.8.8", "depth": 3, "seeds": ["https://1.1.1.1"]})


def test_llm_model_request_refuses_a_private_api_url():
    from pydantic import ValidationError
    from app.api.v1.models.admin.llm_model import LLModelCreate

    base = dict(
        model_name="gpt-test",
        display_name="gpt-test",
        provider="openai",
        api_url_auto_discovered=False,
        api_url="http://10.1.2.3/v1",
    )
    with pytest.raises(ValidationError) as exc:
        LLModelCreate(**base)
    assert "outbound destination policy" in str(exc.value)
    assert "BRUTOR_OUTBOUND_ALLOW_HOSTS" in str(exc.value)


def test_the_retired_switch_is_gone():
    from app import env_vars

    assert not hasattr(env_vars, "BRUTOR_OUTBOUND_DENY_PRIVATE_ENABLED")


# The platform endpoints every cloud VM reaches besides 169.254.169.254, and
# the local-use NAT64 prefix. The same table is in the Core
# Gateway's, KB Connector Sync's and the MCP Registry's tests.
@pytest.mark.parametrize(
    "ip",
    [
        "168.63.129.16",  # Azure WireServer
        "100.100.100.200",  # Alibaba Cloud metadata
        "fd00:ec2::254",
        "fd00:ec2::23",
        "fd00:ec2::123",
        "::ffff:168.63.129.16",
        "64:ff9b::6464:64c8",
        "64:ff9b:1::6464:64c8",
        "64:ff9b:1::a83f:8110",
    ],
)
def test_platform_metadata_addresses_are_never_allowed(monkeypatch, ip):
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "0.0.0.0/0,::/0,100.64.0.0/10,168.63.129.16")
    assert op.check_ip(ipaddress.ip_address(ip)) == op.REASON_METADATA


def test_local_use_nat64_is_judged_as_the_address_it_carries(monkeypatch):
    for ip in ("64:ff9b:1::a00:5", "64:ff9b:1::7f00:1", "64:ff9b:1:ab::1"):
        assert op.check_ip(ipaddress.ip_address(ip)), ip
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "10.0.0.0/8")
    assert op.check_ip(ipaddress.ip_address("64:ff9b:1::a00:5")) is None
    assert op.check_ip(ipaddress.ip_address("64:ff9b:1:ab::1")) == op.REASON_LOCAL_NAT64
    for ip in ("168.63.129.17", "100.100.100.201"):
        assert op.check_ip(ipaddress.ip_address(ip)) != op.REASON_METADATA, ip



# A URL parser reads a host as a WHATWG URL parser does (the Core Gateway's):
# an IPv4 address written in decimal, hex, octal or with fewer than four parts
# is that address, and `\` ends the authority of an http(s) URL.
@pytest.mark.parametrize(
    "url",
    [
        "http://2852039166/latest/meta-data/",  # 169.254.169.254
        "http://0xa9fe.0xa9fe/",
        "http://0xA9.0xFE.0xA9.0xFE/",
        "http://0251.0376.0251.0376/",
        "http://169.254.43518/",
        "http://169.16689662/",
        "http://2130706433/",  # 127.0.0.1
        "http://0x7f.1/",
        "http://127.1/",
        "http://0177.0.0.1/",
        "http://127.0.0.1./",
        "http://%31%32%37.0.0.1/",
        "HTTP://127.1:80/",
        "http://evil.example\\@127.0.0.1/",
        "http://127.0.0.1\\@evil.example/",
        "http://user@0x7f000001/",
        "http://\t127.0.0.1/",
        "http://12\n7.0.0.1/",
    ],
)
def test_every_spelling_of_an_ipv4_literal_is_judged(url):
    assert op.check_url(url), url


@pytest.mark.parametrize(
    "url",
    [
        "http://1.2.3.4.5/",  # five parts ending in a number: no URL at all
        "http://0x100000000/",  # out of range
        "http://256.0.0.1/",
    ],
)
def test_an_ipv4_literal_out_of_range_is_not_a_url(url):
    assert op.check_url(url) == "not a valid URL"


def test_names_that_end_in_letters_are_names():
    for url in ("http://example.com/", "http://0x7f.example/", "http://127.0.0.1.nip.io/"):
        assert op.check_url(url) is None, url


# The IPv6 transition forms that carry an IPv4 address (RFC 6890, the IANA
# special-purpose registry): Teredo (2001::/32) is refused by
# default, and always when the server or client address it carries is always
# refused; the IPv4-translated form (::ffff:0:a.b.c.d) is judged as
# the address it carries. The same table is in the Core Gateway's, KB
# Connector Sync's and the MCP Registry's tests.
@pytest.mark.parametrize(
    "ip",
    [
        "2001:0:4136:e378::5601:5601",  # Teredo, client 169.254.169.254
        "2001::1",  # server 0.0.0.0
        "2001:0:ffff:ffff::1",  # server 255.255.255.255
        "2001:0:a9fe:a9fe::1",  # server 169.254.169.254
        "2001:0:4136:e378::57c0:7eef",  # client 168.63.129.16
        "2001:0:4136:e378::9b9b:9b37",  # client 100.100.100.200
        "2001:0:4136:e378::ffff:fffe",  # client 0.0.0.1
        "::ffff:0:a9fe:a9fe",
        "::ffff:0:a83f:8110",
    ],
)
def test_teredo_and_ipv4_translated_metadata_are_never_allowed(monkeypatch, ip):
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "0.0.0.0/0,::/0")
    assert op.check_ip(ipaddress.ip_address(ip)) in op.ALWAYS_DENIED_REASONS


def test_teredo_is_refused_by_default_and_the_translated_form_is_its_ipv4(monkeypatch):
    teredo = ("2001:0:4136:e378:8000:63bf:3fff:fdd2", "2001:0:4136:e378::1", "2001:0:4136:e378:8000:63bf:f5ff:fffa")
    for ip in teredo:
        assert op.check_ip(ipaddress.ip_address(ip)) == op.REASON_TEREDO, ip
    assert op.check_ip(ipaddress.ip_address("::ffff:0:a00:5")) == op.REASON_RFC1918
    assert op.check_ip(ipaddress.ip_address("::ffff:0:7f00:1")) == op.REASON_LOOPBACK
    assert op.check_url("http://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/")
    for ip in ("2001:4860:4860::8888", "2001:200::1", "::ffff:0:808:808"):
        assert op.check_ip(ipaddress.ip_address(ip)) is None, ip
    # Only an entry for the Teredo address lifts it, not one for an address it carries.
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "192.0.2.0/24,65.54.227.120,10.0.0.0/8")
    assert op.check_ip(ipaddress.ip_address(teredo[0])) == op.REASON_TEREDO
    assert op.check_ip(ipaddress.ip_address("::ffff:0:a00:5")) is None
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "2001::/32")
    for ip in teredo:
        assert op.check_ip(ipaddress.ip_address(ip)) is None, ip


# --- an IPv4 address written as IPv6 --------------------------------------------------------------
# The same table is in the tests of the Core Gateway, KB Connector Sync and the MCP Registry.

SINGLE = [form + end for form in ("::ffff:10.50.0.5", "::10.50.0.5", "::ffff:0:10.50.0.5", "64:ff9b::10.50.0.5",
                                  "64:ff9b:1::10.50.0.5", "2002:a32:5::1") for end in ("", "/128")] + ["2002:a32:5::/48"]
UNCERTAIN = ["::ffff:10.50.0.0/95", "::ffff:10.50.0.0/24", "::10.50.0.0/112", "::ffff:0:10.50.0.0/112", "64:ff9b::/96",
             "64:ff9b::/32", "64:ff9b:1::10.50.0.0/112", "2002:a32::/32", "2002::/16", "2002:a32:5::/15"]


def _covers(monkeypatch, entry, *addresses):
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", entry)
    return [op.check_ip(ipaddress.ip_address(address)) is None for address in addresses]


@pytest.mark.parametrize("entry", SINGLE)
def test_an_ipv4_entry_written_as_ipv6_is_that_address_and_no_other(monkeypatch, entry):
    assert _covers(monkeypatch, entry, "10.50.0.5", "::ffff:10.50.0.5") == [True, True]
    assert not any(_covers(monkeypatch, entry, "10.50.0.6", "10.51.0.1", "192.168.1.1", "127.0.0.1"))


def test_a_mapped_range_is_the_range_it_maps(monkeypatch):
    assert _covers(monkeypatch, "::ffff:10.50.0.0/112", "10.50.7.7", "10.51.0.1", "192.168.1.1") == [True, False, False]


@pytest.mark.parametrize("entry", UNCERTAIN)
def test_a_range_of_which_it_is_not_certain_what_it_covers_is_refused(entry):
    from app.services.egress_proxy import check_no_proxy

    assert "IPv4" in op.check_allow_list(entry)
    assert "IPv4" in check_no_proxy(entry)


def test_networks_of_ipv6_itself_are_what_they_were(monkeypatch):
    assert _covers(monkeypatch, "64:ff9b:1::/48", "64:ff9b:1:a00:0:500::", "10.0.0.5", "64:ff9b:1::10.0.0.5") == [True, False, False]
    assert _covers(monkeypatch, "::/0", "fd12::1", "10.0.0.5", "::ffff:10.0.0.5") == [True, False, False]
