# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The egress proxy's configuration is refused at start, by variable name and
never by value, for every rule (`app/services/egress_proxy.py`):

* BRUTOR_OUTBOUND_PROXY: another scheme than http/https, credentials in the
  URL, a path other than empty or `/`, a query or a fragment, no host, a port
  out of range;
* BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE: set without the proxy, unreadable,
  not `username:password` on its first line (an empty user name);
* BRUTOR_OUTBOUND_NO_PROXY: set without the proxy, an entry with a port, a
  scheme, or a bare `*`;
* the environment's HTTP(S)_PROXY / ALL_PROXY (either case) naming another
  proxy than BRUTOR_OUTBOUND_PROXY, or set while it is unset; NO_PROXY
  listing other entries than BRUTOR_OUTBOUND_NO_PROXY.

The check runs at start right after BRUTOR_EXTRA_CA_FILE
(`composition/startup.py`), before anything connects. How a request is
routed is `tests/test_egress_proxy_live.py`'s.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from app.env_registry import EnvError

SECRET = "pw-never-shown-9f1c"
AMBIENT = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "all_proxy",
           "no_proxy")
BRUTOR = ("BRUTOR_OUTBOUND_PROXY", "BRUTOR_OUTBOUND_NO_PROXY", "BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE")


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for name in AMBIENT + BRUTOR:
        monkeypatch.delenv(name, raising=False)


def _start():
    """The start's step; returns what it raised, or None."""
    from app.composition import startup

    try:
        startup._check_egress_proxy(SimpleNamespace(logger=MagicMock()))
    except (EnvError, RuntimeError) as refused:
        return refused
    return None


def test_the_check_runs_at_start_right_after_the_extra_ca():
    from app.composition import startup

    assert [step.name for step in startup.STARTUP][:2] == ["extra_ca", "egress_proxy"]


def test_nothing_set_starts_and_connects_directly():
    from app.services import egress_proxy

    assert _start() is None
    assert egress_proxy.configured() is None


def test_the_empty_values_the_packages_pass_without_a_proxy_are_unset(monkeypatch):
    """Both Compose packages give every reader BRUTOR_OUTBOUND_PROXY=${...:-}
    and the credentials file as ${...:+...}: empty when .env sets no proxy.
    Empty is "no proxy", at the start's check and in the registry's refusal
    of the environment, which runs before it."""
    from app import env_registry, env_vars  # noqa: F401 - the table registers itself
    from app.services import egress_proxy

    for name in BRUTOR:
        monkeypatch.setenv(name, "")
    view = env_registry.REGISTRY.view(False)
    assert [p for p in view.problems(missing=False) if p.name in BRUTOR] == []
    assert _start() is None
    assert egress_proxy.configured() is None


@pytest.mark.parametrize("raw, word", [
    ("socks5://proxy.corp.example:1080", "no other scheme"),
    ("ftp://proxy.corp.example", "no other scheme"),
    (f"http://user:{SECRET}@proxy.corp.example:3128", "BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE"),
    (f"http://{SECRET}@proxy.corp.example:3128", "BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE"),
    (f"http://proxy.corp.example:3128/{SECRET}", "no path"),
    (f"http://proxy.corp.example:3128/?{SECRET}", "no query"),
    (f"http://proxy.corp.example:3128#{SECRET}", "no query or fragment"),
    ("http://:3128", "host"),
    ("http://proxy.corp.example:0", "port"),
    ("http://proxy.corp.example:70000", "port"),
    ("proxy.corp.example:3128", "a URL"),
])
def test_a_malformed_proxy_refuses_the_start_by_name(monkeypatch, raw, word):
    monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY", raw)
    refused = _start()
    assert refused is not None, raw
    assert "BRUTOR_OUTBOUND_PROXY is not valid" in str(refused) and word in str(refused), str(refused)
    assert SECRET not in str(refused) and "proxy.corp.example" not in str(refused)
    # And by the registry's check at the entry point.
    from app.env_registry import REGISTRY

    assert [p.name for p in REGISTRY.view(False).problems(missing=False)] == ["BRUTOR_OUTBOUND_PROXY"]


@pytest.mark.parametrize("raw, expected", [
    ("http://proxy.corp.example", ("http", "proxy.corp.example", 80)),
    ("https://Proxy.Corp.Example", ("https", "proxy.corp.example", 443)),
    ("http://proxy.corp.example:3128/", ("http", "proxy.corp.example", 3128)),
    ("https://10.1.2.3:8443", ("https", "10.1.2.3", 8443)),
    ("http://[fd00::3]:3128", ("http", "fd00::3", 3128)),
])
def test_a_proxy_url_is_read_with_its_default_port(monkeypatch, raw, expected):
    from app.services import egress_proxy

    monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY", raw)
    assert _start() is None
    proxy = egress_proxy.configured()
    assert (proxy.scheme, proxy.host, proxy.port) == expected


@pytest.mark.parametrize("name", ["BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE", "BRUTOR_OUTBOUND_NO_PROXY"])
def test_a_proxy_setting_without_the_proxy_refuses_the_start(monkeypatch, tmp_path, name):
    path = tmp_path / "c"
    path.write_text("u:p\n")
    monkeypatch.setenv(name, str(path) if name.endswith("FILE") else "models.internal")
    refused = _start()
    assert refused is not None and f"{name} is set without BRUTOR_OUTBOUND_PROXY" in str(refused)


@pytest.mark.parametrize("content", [
    None, f"{SECRET}\n".encode(), f":{SECRET}\n".encode(), b"", b"\n", b"\xff\xfe:x\n",
], ids=["unreadable", "no-colon", "empty-user", "empty-file", "empty-line", "not-utf8"])
def test_a_bad_credentials_file_refuses_the_start_without_its_content(monkeypatch, tmp_path, content):
    path = tmp_path / "creds"
    if content is not None:
        path.write_bytes(content)
    monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY", "http://proxy.corp.example:3128")
    monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE", str(path))
    refused = _start()
    assert refused is not None and "BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE" in str(refused)
    assert SECRET not in str(refused) and SECRET not in repr(refused)


@pytest.mark.parametrize("content, user, password", [
    (b"alice:wonder\n", "alice", "wonder"),
    (b"alice:won:der\r\n", "alice", "won:der"),
    (b"alice:\n", "alice", ""),
    (b"alice:pw\nsecond line ignored\n", "alice", "pw"),
    (b"alice:pw", "alice", "pw"),
])
def test_the_credentials_file_is_split_at_the_first_colon(monkeypatch, tmp_path, content, user, password):
    from app.services import egress_proxy

    path = tmp_path / "creds"
    path.write_bytes(content)
    monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY", "http://proxy.corp.example:3128")
    monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY_CREDENTIALS_FILE", str(path))
    assert _start() is None
    credentials = egress_proxy.configured().credentials
    assert (credentials.username, credentials.password) == (user, password)
    assert user not in repr(credentials) and (not password or password not in repr(credentials))


@pytest.mark.parametrize("raw", ["models.internal:443", "https://models.internal", "*", "models.internal/x",
                                 "*.*.corp", "a b"])
def test_a_malformed_no_proxy_entry_refuses_the_start(monkeypatch, raw):
    monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY", "http://proxy.corp.example:3128")
    monkeypatch.setenv("BRUTOR_OUTBOUND_NO_PROXY", f"ok.example,{raw}")
    refused = _start()
    assert refused is not None and "BRUTOR_OUTBOUND_NO_PROXY is not valid" in str(refused), raw


@pytest.mark.parametrize("host, entries, bypassed", [
    ("models.internal", "models.internal", True),
    ("MODELS.internal.", "models.internal", True),
    ("a.models.internal", "models.internal", False),
    ("a.corp.example", "*.corp.example", True),
    ("corp.example", "*.corp.example", True),
    ("xcorp.example", "*.corp.example", False),
    ("10.20.1.2", "10.20.0.0/16", True),
    ("10.21.1.2", "10.20.0.0/16", False),
    ("10.20.1.2", "*.corp.example,10.20.1.2", True),
    ("fd00::5", "fd00::/8", True),
    ("[fd00::5]", "fd00::/8", True),
    # A name is never resolved for the match, and an address never matches a name entry.
    ("localhost", "127.0.0.0/8", False),
    ("127.0.0.1", "localhost", False),
])
def test_no_proxy_matches_the_host_as_written(monkeypatch, host, entries, bypassed):
    from app.services import egress_proxy

    monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY", "http://proxy.corp.example:3128")
    monkeypatch.setenv("BRUTOR_OUTBOUND_NO_PROXY", entries)
    proxy = egress_proxy.configured()
    assert proxy.bypasses(host) is bypassed
    assert proxy.applies_to("https", host) is (not bypassed)
    assert proxy.applies_to("http", host) is False


# --- the environment's own proxy variables ----------------------------------------------


@pytest.mark.parametrize("name", ["HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"])
def test_an_ambient_proxy_without_ours_refuses_the_start(monkeypatch, name):
    monkeypatch.setenv(name, f"http://user:{SECRET}@proxy.corp.example:3128")
    refused = _start()
    assert refused is not None
    text = str(refused)
    assert f"set BRUTOR_OUTBOUND_PROXY to the same proxy, or unset {name}" in text
    assert "the Brutor services read only BRUTOR_OUTBOUND_PROXY and BRUTOR_OUTBOUND_NO_PROXY" in text
    assert SECRET not in text and "proxy.corp.example" not in text


@pytest.mark.parametrize("ambient, ours, conflicts", [
    ("http://proxy.corp.example:3128", "http://proxy.corp.example:3128", False),
    ("proxy.corp.example:3128", "http://proxy.corp.example:3128", False),
    (f"http://u:{SECRET}@PROXY.corp.example:3128/", "http://proxy.corp.example:3128", False),
    ("http://proxy.corp.example", "http://proxy.corp.example:80", False),
    ("https://proxy.corp.example", "https://proxy.corp.example:443", False),
    ("http://proxy.corp.example:3129", "http://proxy.corp.example:3128", True),
    ("https://proxy.corp.example:3128", "http://proxy.corp.example:3128", True),
    ("http://other.corp.example:3128", "http://proxy.corp.example:3128", True),
    ("socks5://proxy.corp.example:3128", "http://proxy.corp.example:3128", True),
    ("http://proxy.corp.example:port", "http://proxy.corp.example:3128", True),
    ("http://", "http://proxy.corp.example:3128", True),
])
def test_an_ambient_proxy_must_name_the_same_proxy(monkeypatch, ambient, ours, conflicts):
    monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY", ours)
    monkeypatch.setenv("HTTPS_PROXY", ambient)
    refused = _start()
    assert (refused is not None) is conflicts, refused
    if refused is not None:
        assert "HTTPS_PROXY" in str(refused) and SECRET not in str(refused)


def test_an_empty_ambient_variable_is_unset(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "")
    monkeypatch.setenv("no_proxy", " ")
    assert _start() is None


@pytest.mark.parametrize("ambient, ours, conflicts", [
    ("localhost,.corp.example, 10.0.0.0/8", "10.0.0.0/8,*.corp.example,LOCALHOST", False),
    (".corp.example", "*.corp.example", False),
    ("a.example,,", "a.example", False),
    ("a.example", "a.example,b.example", True),
    ("a.example,b.example", "a.example", True),
    ("a.example", None, True),
])
@pytest.mark.parametrize("name", ["NO_PROXY", "no_proxy"])
def test_an_ambient_no_proxy_must_list_the_same_entries(monkeypatch, name, ambient, ours, conflicts):
    monkeypatch.setenv("BRUTOR_OUTBOUND_PROXY", "http://proxy.corp.example:3128")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp.example:3128")
    if ours is not None:
        monkeypatch.setenv("BRUTOR_OUTBOUND_NO_PROXY", ours)
    monkeypatch.setenv(name, ambient)
    refused = _start()
    assert (refused is not None) is conflicts, refused
    if refused is not None:
        assert f"or unset {name}" in str(refused) and "a.example" not in str(refused)


def test_an_ambient_no_proxy_without_a_proxy_refuses_the_start(monkeypatch):
    monkeypatch.setenv("NO_PROXY", "localhost")
    refused = _start()
    assert refused is not None and "NO_PROXY" in str(refused)


def test_every_problem_is_named_at_once(monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://a.example:1")
    monkeypatch.setenv("http_proxy", "http://b.example:1")
    monkeypatch.setenv("NO_PROXY", "x.example")
    refused = _start()
    assert [p.split(" ", 1)[0] for p in refused.problems] == ["HTTPS_PROXY", "http_proxy", "NO_PROXY"]


# --- the builders ---------------------------------------------------------------------------


@pytest.mark.parametrize("kwarg", ["proxy", "mounts", "transport", "verify"])
def test_an_outbound_client_takes_no_routing_of_its_own(kwarg):
    from app.services.outbound_http import outbound_async_client, outbound_client

    for build in (outbound_client, outbound_async_client):
        with pytest.raises(TypeError):
            build(**{kwarg: None if kwarg != "verify" else False})


def test_an_outbound_client_ignores_the_environment_proxy(monkeypatch):
    """With the environment's proxy agreeing with ours, the clients still
    route by ours only: the environment is never read (`trust_env=False`)."""
    from app.services.outbound_http import outbound_async_client, outbound_client

    for build in (outbound_client, outbound_async_client):
        client = build()
        assert client.trust_env is False


@pytest.mark.parametrize("kwargs", [{"verify": False}, {"verify": "/etc/ssl/cert.pem"}])
def test_an_aws_client_takes_no_verify(kwargs):
    from app.services.outbound_aws import aws_client

    with pytest.raises(TypeError, match="verify"):
        aws_client("s3", region_name="us-east-1", **kwargs)


def test_an_aws_client_takes_no_proxies_of_its_own():
    from botocore.config import Config

    from app.services.outbound_aws import aws_client

    with pytest.raises(TypeError, match="prox"):
        aws_client("s3", region_name="us-east-1", config=Config(proxies={"https": "http://p:1"}))


def test_an_aws_client_never_reads_the_environment_proxy(monkeypatch):
    """Without BRUTOR_OUTBOUND_PROXY, botocore would read HTTPS_PROXY itself
    (its `proxies=None`): the builder hands it an explicit empty set."""
    from app.services.outbound_aws import aws_client

    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.corp.example:3128")
    client = aws_client("s3", region_name="us-east-1", aws_access_key_id="a", aws_secret_access_key="b")
    assert client._endpoint.http_session._proxy_config.proxy_url_for("https://s3.amazonaws.com/") is None
