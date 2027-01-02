# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The installation's list of allowed addresses: what an entry opens and what it
never does, in the policy, in the clients and through the admin API.
"""

from __future__ import annotations

import asyncio
import http.server
import ipaddress
import socket
import threading
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.composition.principals import PRINCIPALS
from app.database.models.admin import TenantAdminAuditLog
from app.database.models.allowed_address import AllowedAddress
from app.services import allowed_addresses, outbound_http, outbound_policy, own_services
from app.services.outbound_http import OutboundRefused, permitted_addresses
from tests.admin_endpoint_harness import PASSWORD, build_admin_harness
from tests.app_factory import COMMUNITY, edition_under_test

PATH = "/v1/admin/allowed-addresses"
PRIVATE = "10.20.0.7"


@pytest.fixture(autouse=True)
def _own(monkeypatch):
    for name in ("BRUTOR_OUTBOUND_ALLOW_HOSTS", "BRUTOR_OUTBOUND_LIST_LOCK_ENABLED", "BRUTOR_OUTBOUND_LIST_LIMITS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("BRUTOR_OUTBOUND_OWN_SERVICES", "db.corp.example,10.99.0.0/16")
    monkeypatch.setenv("BRUTOR_GATEWAY_INTERNAL_URL", "http://core:8100")
    # What the operating system would say, without asking it.
    monkeypatch.setattr(own_services, "_towards", lambda address: ipaddress.ip_network("10.30.0.200"))
    allowed_addresses.KEPT.forget()
    own_services.KNOWN.forget()
    yield
    allowed_addresses.KEPT.forget()
    own_services.KNOWN.forget()


@pytest.fixture()
def dns(monkeypatch):
    """Names and their addresses; every other name does not resolve."""
    known = {"db.corp.example": ["10.30.0.5"], "core": ["10.30.0.6"], "mcp.corp.example": [PRIVATE], "127.0.0.1": ["127.0.0.1"]}

    def look(host, port, *args, **kwargs):
        if host not in known:
            raise socket.gaierror(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (one, port or 0)) for one in known[host]]

    monkeypatch.setattr(socket, "getaddrinfo", look)
    return known


@pytest.fixture()
def h(monkeypatch, dns):
    from app.api.v1.endpoints.admin.allowed_addresses import create_allowed_addresses_router

    harness = build_admin_harness([create_allowed_addresses_router()])
    monkeypatch.setattr("app.database.SessionLocal", harness.Factory)
    yield harness
    harness.close()


def operator(h):
    """The one who may: the administrator, or the system administrator where there is one."""
    return h.headers("t1") if edition_under_test() == COMMUNITY else h.sys_headers()


def put(h, *addresses, **fields):
    """Entries in the table, with no route and no check."""
    now = datetime.now(timezone.utc)

    def write(s):
        for address in addresses:
            s.add(AllowedAddress(**{"id": address[:36], "address": address, "reason": "a test", "added_by": "somebody",
                                    "added_at": now, **fields}))

    h.seed(write)
    allowed_addresses.KEPT.forget()


def take(h, address):
    h.seed(lambda s: s.query(AllowedAddress).filter(AllowedAddress.address == address).delete())
    allowed_addresses.KEPT.forget()


# --- the policy --------------------------------------------------------------------------------


@pytest.mark.parametrize("entry, reached", [
    (PRIVATE, PRIVATE), ("10.20.0.0/16", PRIVATE), ("mcp.corp.example", "mcp.corp.example"), ("*.corp.example", "mcp.corp.example"),
])
def test_an_entry_opens_its_address_and_taking_it_back_closes_it(h, entry, reached):
    with pytest.raises(OutboundRefused):
        permitted_addresses(reached)
    put(h, entry)
    assert permitted_addresses(reached) == [PRIVATE]
    outbound_http.judge_proxied_host(reached)
    take(h, entry)
    for judge in (permitted_addresses, outbound_http.judge_proxied_host):
        with pytest.raises(OutboundRefused):
            judge(reached)


def test_an_entry_that_has_ended_opens_nothing(h):
    put(h, PRIVATE, expires_at=datetime.now(timezone.utc) - timedelta(seconds=2))
    with pytest.raises(OutboundRefused):
        permitted_addresses(PRIVATE)
    take(h, PRIVATE)
    put(h, PRIVATE, expires_at=datetime.now(timezone.utc) + timedelta(hours=1))
    assert permitted_addresses(PRIVATE)


def test_a_change_holds_without_anybody_saying_so(h, monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(allowed_addresses.time, "monotonic", lambda: clock[0])
    allowed_addresses.KEPT.forget()
    assert outbound_policy.check_url(f"http://{PRIVATE}/")
    h.seed(lambda s: s.add(AllowedAddress(id="1", address=PRIVATE, reason="x", added_by="y", added_at=datetime.now(timezone.utc))))
    clock[0] += 5
    assert outbound_policy.check_url(f"http://{PRIVATE}/") is None
    h.seed(lambda s: s.query(AllowedAddress).delete())
    clock[0] += 5
    assert outbound_policy.check_url(f"http://{PRIVATE}/")


def test_a_list_that_cannot_be_read_allows_nothing_after_five_seconds(h, monkeypatch):
    clock = [100.0]
    monkeypatch.setattr(allowed_addresses.time, "monotonic", lambda: clock[0])
    put(h, PRIVATE)
    assert permitted_addresses(PRIVATE)

    def broken():
        raise RuntimeError("no database")

    monkeypatch.setattr("app.database.SessionLocal", broken)
    clock[0] += 3
    assert permitted_addresses(PRIVATE), "read three seconds ago"
    clock[0] += 3
    with pytest.raises(OutboundRefused):
        permitted_addresses(PRIVATE)
    # And from the start, with what the setting allows as before.
    allowed_addresses.KEPT.forget()
    with pytest.raises(OutboundRefused):
        permitted_addresses(PRIVATE)
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", PRIVATE)
    assert permitted_addresses(PRIVATE)


def test_a_name_that_moves_to_one_of_ours_opens_nothing(h, dns):
    put(h, "mcp.corp.example", "10.20.0.0/16", "10.30.0.0/16")
    assert permitted_addresses("mcp.corp.example") == [PRIVATE]
    for ours in ("10.30.0.5", "10.30.0.6", "10.99.4.4", "127.0.0.1", "169.254.169.254"):
        dns["mcp.corp.example"] = [ours]
        with pytest.raises(OutboundRefused):
            permitted_addresses("mcp.corp.example")
    # A name of ours, and ours written as IPv6, by the network that has them.
    for ours in ("db.corp.example", "core", "10.30.0.5", "::ffff:10.30.0.5", "64:ff9b::a1e:5", "2002:a1e:5::1"):
        with pytest.raises(OutboundRefused) as refused:
            permitted_addresses(ours)
        assert "the installation itself runs on" in str(refused.value)
    assert permitted_addresses("10.30.0.77")
    # A service of ours that moves is still ours.
    dns["core"] = ["10.30.0.77"]
    own_services.KNOWN._read_at = None
    with pytest.raises(OutboundRefused):
        permitted_addresses("10.30.0.77")
    # One that does not resolve for a moment keeps the address it had.
    del dns["core"]
    own_services.KNOWN._read_at = None
    with pytest.raises(OutboundRefused):
        permitted_addresses("10.30.0.77")


def test_what_the_setting_allows_is_as_it_was(h, monkeypatch):
    """The operator may open a service of ours; the page may not."""
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "db.corp.example,10.30.0.6")
    assert permitted_addresses("db.corp.example") == ["10.30.0.5"]
    assert permitted_addresses("10.30.0.6")


def test_an_entry_outside_the_limits_holds_nowhere(h, monkeypatch):
    put(h, PRIVATE, "mcp.corp.example")
    assert permitted_addresses(PRIVATE)
    monkeypatch.setenv("BRUTOR_OUTBOUND_LIST_LIMITS", "10.21.0.0/16,*.other.example")
    allowed_addresses.KEPT.forget()
    for one in (PRIVATE, "mcp.corp.example"):
        with pytest.raises(OutboundRefused):
            permitted_addresses(one)


@pytest.mark.parametrize("url, hosts", [
    ("postgresql+psycopg2://u:p%40x@db:5432/x", ["db"]),
    ("postgresql://u:p@one:5432,two:5432/x?sslmode=require", ["one", "two"]),
    ("postgresql://u@/x?host=/var/run/postgresql", []),
    ("postgresql:///x?host=three&hostaddr=10.0.0.9", ["three", "10.0.0.9"]),
    ("rediss://u:p@[fd12::1]:6379/0", ["fd12::1"]),
    ("tcp://deployer:2375", ["deployer"]),
    ("unix:///var/run/docker.sock", []),
    ("sqlite:///./x.db", []),
])
def test_the_hosts_of_a_connection_url(url, hosts):
    assert own_services.hosts_in(url) == hosts


#: Variables that are a URL and no service of ours, and why not.
NOT_OURS = {
    "BRUTOR_CONTROL_PLANE_PUBLIC_URL": "public", "BRUTOR_ADMIN_CONSOLE_PUBLIC_URL": "public",
    "BRUTOR_A2A_SAMPLE_PUBLIC_URL": "a sample agent an administrator may name",
    "BRUTOR_OLLAMA_BASE_URL": "a model server an administrator may name",
    "BRUTOR_OUTBOUND_PROXY": "where refused destinations never go",
}


def test_every_url_setting_says_whether_it_is_a_service_of_ours():
    from app import env_registry
    from app.env_vars import VARIABLES

    unsaid = [var.name for var in VARIABLES if var.kind == env_registry.URL and not var.own_service and var.name not in NOT_OURS]
    assert unsaid == []


# --- the clients --------------------------------------------------------------------------------------


@pytest.fixture()
def server():
    """Counts the connections made to it; `/hop` leads to another address."""
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def setup(self):
            super().setup()
            seen.append(self.client_address)

        def do_GET(self):  # noqa: N802
            hop = self.path == "/hop"
            self.send_response(302 if hop else 200)
            if hop:
                self.send_header("Location", "http://10.77.0.1/")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *_a):
            pass

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    httpd.seen = seen
    yield httpd
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture()
def elsewhere(monkeypatch, server):
    """The private address is this server's: what is connected to it goes to
    loopback, after the policy judged the private address."""
    import httpcore

    for backend in (httpcore.SyncBackend, httpcore.AnyIOBackend):
        real = backend.connect_tcp

        def connect(self, host, port, *args, _real=real, **kwargs):
            return _real(self, "127.0.0.1" if host == PRIVATE else host, port, *args, **kwargs)

        monkeypatch.setattr(backend, "connect_tcp", connect)
    return f"http://mcp.corp.example:{server.server_port}"


def test_an_open_connection_is_not_used_once_the_address_is_taken_back(h, server, elsewhere):
    put(h, "mcp.corp.example")
    with outbound_http.outbound_client() as client:
        assert client.get(elsewhere).status_code == client.get(elsewhere).status_code == 200
        assert len(server.seen) == 1, "one connection, used twice"
        take(h, "mcp.corp.example")
        with pytest.raises(OutboundRefused):
            client.get(elsewhere)
        put(h, "mcp.corp.example")
        assert client.get(elsewhere).status_code == 200


def test_an_open_connection_of_the_async_client_neither(h, server, elsewhere):
    async def twice():
        async with outbound_http.outbound_async_client() as client:
            assert (await client.get(elsewhere)).status_code == 200
            take(h, "mcp.corp.example")
            with pytest.raises(OutboundRefused):
                await client.get(elsewhere)

    put(h, "mcp.corp.example")
    asyncio.run(twice())


def test_a_redirect_from_an_allowed_address_is_judged(h, elsewhere):
    put(h, "mcp.corp.example")
    with outbound_http.outbound_client(follow_redirects=True) as client, pytest.raises(OutboundRefused) as refused:
        client.get(f"{elsewhere}/hop")
    assert refused.value.host == "10.77.0.1"


# --- the routes ---------------------------------------------------------------------------------------------


def allow(h, address, status=201, proof=PASSWORD, **fields):
    body = {"address": address, "reason": "the new MCP server", **fields}
    if proof:
        body["proof"] = {"current_password": proof}
    answer = h.client.post(PATH, headers=operator(h), json=body)
    assert answer.status_code == status, answer.text
    return answer.json() if status == 201 else answer.json()["detail"]


def recorded(h):
    from app.database.models.admin import SystemAdminAuditLog

    table = TenantAdminAuditLog if edition_under_test() == COMMUNITY else SystemAdminAuditLog
    with h.Factory() as s:
        return [(row.action, row.success, row.details) for row in s.query(table).order_by(table.timestamp)
                if row.action.startswith("allowed_address")]


def test_an_administrator_allows_an_address_and_takes_it_back(h):
    assert h.client.get(PATH, headers=operator(h)).json() == {
        "entries": [], "from_configuration": [], "limits": [], "locked": False, "most": 200}
    entry = allow(h, "MCP.Corp.Example.")
    assert (entry["address"], entry["state"], entry["expires_at"]) == ("mcp.corp.example", "in_force", None)
    assert permitted_addresses("mcp.corp.example")
    assert allow(h, "mcp.corp.example", 409)["code"] == "address_is_listed"
    assert [one["address"] for one in h.client.get(PATH, headers=operator(h)).json()["entries"]] == ["mcp.corp.example"]
    assert h.client.delete(f"{PATH}/{entry['id']}", headers=operator(h)).status_code == 204
    with pytest.raises(OutboundRefused):
        permitted_addresses("mcp.corp.example")
    assert h.client.delete(f"{PATH}/{entry['id']}", headers=operator(h)).status_code == 404
    trail = recorded(h)
    assert [(action, success) for action, success, _ in trail] == [("allowed_address_add", True), ("allowed_address_remove", True)]
    assert trail[0][2]["after"]["address"] == trail[1][2]["before"]["address"] == "mcp.corp.example"
    assert trail[0][2]["after"]["reason"] == "the new MCP server" and trail[0][2]["proved_with"] == "password"


def test_allowing_takes_a_fresh_proof_and_so_does_a_later_end(h):
    asked = allow(h, PRIVATE, 428, proof=False)
    assert (asked["code"], asked["methods"], asked["act"]) == ("fresh_proof_required", ["password"], "allow_address")
    assert allow(h, PRIVATE, 401, proof="wrong")["code"] == "proof_wrong"
    end = datetime.now(timezone.utc) + timedelta(hours=1)
    entry = allow(h, PRIVATE, expires_at=end.isoformat())
    where = f"{PATH}/{entry['id']}"

    def change(end, **more):
        return h.client.put(where, headers=operator(h),
                            json={"reason": "still", "expires_at": end and end.isoformat(), **more}).status_code

    assert change(end) == 200
    assert change(end - timedelta(minutes=5)) == 200, "a shorter time needs none"
    assert change(end) == 428
    assert change(None) == 428
    assert change(None, proof={"current_password": PASSWORD}) == 200
    assert change(datetime.now(timezone.utc) - timedelta(hours=1)) == 422
    assert allow(h, "10.20.0.8", 422, expires_at="2020-01-01T00:00:00Z")["code"] == "expiry_is_over"


@pytest.mark.parametrize("address, why", [
    ("postgres", "without a dot"), ("db.corp.example", "own services"), ("10.30.0.5", "own services"),
    ("10.30.0.0/16", "own services"), ("10.99.1.0/24", "own services"), ("10.30.0.200", "this machine"), ("127.0.0.1", "this machine"), ("::1", "this machine"),
    ("169.254.169.254", "metadata"), ("10.0.0.0/8", "/16"), ("0.0.0.0/0", "/16"), ("fd00::/8", "/48"), ("8.8.8.8", "public"),
    ("::ffff:10.20.0.7", "IPv4"), ("::ffff:0:0/96", "IPv4"), ("64:ff9b::/96", "IPv4"), ("2002:a14:7::/48", "IPv4"),
    ("*.svc.cluster.local", "our own network"), ("http://10.20.0.7", "not a host name"), ("10.20.0.7:8000", "not a host name"),
    ("*", "not a host name"), ("ours.corp.example", "own services"), ("meta.corp.example", "metadata"),
])
def test_what_has_no_place_in_the_list(h, dns, address, why):
    dns["ours.corp.example"], dns["meta.corp.example"] = ["10.30.0.6"], ["169.254.169.254"]
    refused = allow(h, address, 422, proof=False)
    assert refused["code"] == "address_refused" and why in refused["message"], refused


def test_a_domain_with_a_service_of_ours_in_it_is_refused(h):
    assert "own services" in allow(h, "*.corp.example", 422, proof=False)["message"]


def test_the_operator_locks_the_list_and_limits_it(h, monkeypatch):
    monkeypatch.setenv("BRUTOR_OUTBOUND_LIST_LIMITS", "10.20.0.0/16,*.corp.example")
    assert "outside" in allow(h, "10.21.0.7", 422)["message"]
    assert "outside" in allow(h, "mcp.other.example", 422)["message"]
    entry = allow(h, PRIVATE)
    allow(h, "mcp.corp.example")
    monkeypatch.setenv("BRUTOR_OUTBOUND_LIST_LOCK_ENABLED", "true")
    assert h.client.get(PATH, headers=operator(h)).json()["locked"] is True
    assert allow(h, "10.20.0.8", 409)["code"] == "list_locked"
    where = f"{PATH}/{entry['id']}"
    assert h.client.put(where, headers=operator(h), json={"reason": "x"}).status_code == 409
    assert h.client.delete(where, headers=operator(h)).status_code == 409
    allowed_addresses.KEPT.forget()
    assert permitted_addresses(PRIVATE), "what is in it goes on holding"
    assert "ask whoever operates" in outbound_policy.way_out(outbound_policy.REASON_RFC1918)


def test_the_test_says_what_the_policy_answers_and_connects_to_nothing(h, dns, monkeypatch):
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("it connected"))
    monkeypatch.setenv("BRUTOR_OUTBOUND_ALLOW_HOSTS", "10.40.0.1")
    put(h, "10.41.0.1")
    dns["public.example"] = ["93.184.216.34"]

    def ask(destination):
        answer = h.client.post(f"{PATH}/test", headers=operator(h), json={"destination": destination})
        assert answer.status_code == 200, answer.text
        said = answer.json()
        assert "10.30.0.5" not in said["because"]
        return said["allowed"], said["by"], said["add"]

    assert ask("https://public.example/mcp") == (True, "public", None)
    assert ask("10.40.0.1") == (True, "configuration", None)
    assert ask("http://10.41.0.1:9000/") == (True, "list", None)
    assert ask("http://mcp.corp.example:9000/mcp") == (False, None, "mcp.corp.example")
    assert ask("db.corp.example") == (False, None, None)
    assert ask("169.254.169.254") == (False, None, None)
    assert ask("nowhere.example") == (False, None, None)
    answers = [h.client.post(f"{PATH}/test", headers=operator(h), json={"destination": f"10.42.0.{n}"}).status_code
               for n in range(8)]
    assert 429 in answers


def test_nobody_without_the_permission_reads_or_changes_it(h):
    for method, path in (("GET", PATH), ("POST", PATH), ("POST", f"{PATH}/test"), ("DELETE", f"{PATH}/1"), ("PUT", f"{PATH}/1")):
        assert h.client.request(method, path, json={}).status_code == 401


@pytest.mark.skipif(not PRINCIPALS.has_platform_wide(), reason="an installation with a system administrator")
def test_a_tenants_administrator_neither_sees_nor_changes_the_list_of_all(h):
    body = {"address": PRIVATE, "reason": "mine", "proof": {"current_password": PASSWORD}}
    for tenant_id in ("t1", "t2"):
        for method, path, sent in (("GET", PATH, None), ("POST", PATH, body), ("POST", f"{PATH}/test", {"destination": PRIVATE}),
                                   ("PUT", f"{PATH}/1", {"reason": "x"}), ("DELETE", f"{PATH}/1", None)):
            assert h.client.request(method, path, headers=h.headers(tenant_id), json=sent).status_code == 403
    assert h.client.get(PATH, headers=h.sys_headers()).json()["entries"] == []


def test_addresses_in_a_network_are_compared_as_what_they_are():
    assert outbound_policy._canonical(ipaddress.ip_address("::ffff:10.0.0.1")) == ipaddress.ip_address("10.0.0.1")
