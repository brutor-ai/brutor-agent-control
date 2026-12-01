# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Which redirect URIs an OAuth client may have
(`app/services/oauth/redirect_uris.py`).

Dynamic client registration: `https` anywhere; `http` only on a loopback
host (`127.0.0.1`, `[::1]`, `localhost`) with any port; a native
application's private-use URI (RFC 8252 §7.1): a reverse-domain scheme with a
dot, a single slash after it, and never `http`, `https`, `javascript`,
`data` or `file`. What a stored client may hold: an http(s) URI or such a
private-use URI — the model's validator and the database's check
(`ck_oauth_app_clients_redirect_uri`) say the same, which Postgres proves.
"""

from __future__ import annotations

import os

import pytest

from app.services.oauth.redirect_uris import registration_problem, stored_problem

ACCEPTED = [
    ("https://client.example.com/cb", "web"),
    ("https://client.example.com:8443/cb?x=1", "native"),
    ("http://127.0.0.1/cb", "native"),
    ("http://127.0.0.1:51004/oauth2redirect", "native"),
    ("http://[::1]:8080/cb", "web"),
    ("http://localhost:3000/callback", "web"),
    ("com.example.app:/oauth2redirect/provider", "native"),
    ("io.brutor.cli:/cb", "native"),
]

REFUSED = [
    ("http://evil.example.com/cb", "web"),        # http off loopback
    ("http://127.0.0.2/cb", "web"),               # loopback range, not the address
    ("http://10.0.0.1/cb", "web"),
    ("http://localhost.evil.example/cb", "web"),
    ("https://client.example.com/cb#frag", "web"),
    ("https://user:pw@client.example.com/cb", "web"),
    ("http://127.0.0.1:notaport/cb", "web"),
    ("/relative/cb", "web"),
    ("com.example.app:/cb", "web"),               # private-use, but not native
    ("myapp:/cb", "native"),                       # no dot: not a reverse domain name
    ("com.example.app://cb", "native"),           # two slashes: an authority it has none of
    ("com.example.app:cb", "native"),             # no slash
    ("Com.Example.App:/cb", "native"),            # not lower case
    ("javascript:alert(1)", "native"),
    ("data:text/html,x", "native"),
    ("file:/etc/passwd", "native"),
    ("ftp://client.example.com/cb", "native"),
    ("com.example.app:/c b", "native"),
]


@pytest.mark.parametrize("uri,kind", ACCEPTED)
def test_registration_accepts(uri, kind):
    assert registration_problem(uri, kind) is None
    assert stored_problem(uri) is None


@pytest.mark.parametrize("uri,kind", REFUSED)
def test_registration_refuses(uri, kind):
    assert registration_problem(uri, kind)


@pytest.mark.parametrize("uri", [
    "javascript:alert(1)", "data:text/html,x", "file:/etc/passwd", "myapp:/cb", "com.example.app://cb",
    "https://a.example/cb#f", "ftp://a.example/cb", "com.example.app:/c b",
])
def test_a_stored_client_never_holds(uri):
    assert stored_problem(uri)


def test_the_model_validates_with_the_same_rule():
    from app.database.models.oauth_app_client import OAuthAppClient

    row = OAuthAppClient()
    row.redirect_uri = "com.example.app:/cb"
    with pytest.raises(ValueError):
        row.redirect_uri = "javascript:alert(1)"


@pytest.mark.skipif(os.environ.get("BRUTOR_PG_TESTS") != "1", reason="needs Postgres (BRUTOR_PG_TESTS=1)")
@pytest.mark.parametrize("uri", [u for u, _ in ACCEPTED] + [
    "javascript:alert(1)", "data:text/html,x", "file:/etc/passwd", "myapp:/cb", "com.example.app://cb",
    "https://a.example/cb#f", "ftp://a.example/cb",
])
def test_the_database_agrees_with_the_rule(pg_conn, uri):
    from sqlalchemy import text

    from app.services.oauth.redirect_uris import STORED_SQL

    sql = STORED_SQL.replace("redirect_uri", ":u")
    assert bool(pg_conn.execute(text(f"SELECT {sql}"), {"u": uri}).scalar()) is (stored_problem(uri) is None)


@pytest.fixture(scope="module")
def pg_conn():
    from sqlalchemy import create_engine

    from tests.admin_endpoint_harness import throwaway_pg_database

    for url in throwaway_pg_database("fx_auth_redirect_uris"):
        engine = create_engine(url)
        with engine.connect() as conn:
            yield conn
        engine.dispose()
