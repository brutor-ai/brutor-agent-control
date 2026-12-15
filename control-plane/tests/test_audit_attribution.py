# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The attribution of an admin audit row: the channel, the client and the user
agent of the request that made it (`app/core/audit_attribution.py`).

* The channel is one of five words and is decided by the server from the
  credential the request presents: the Admin Console's cookie session is
  `console`, a session token presented as a bearer is `api_token`, a service
  account's token is `service_account`, and nothing at all (a scheduler, a
  command on the server) is `system`. A sign-in, which presents no
  credential yet, names the session it issues (`confirm_sign_in`). No
  header names it.
* The client is what the caller says it is (`X-Brutor-Client`): a label,
  bounded and restricted to the characters of a product token and its
  comment. A value outside the bound is dropped, never cut: a cut label is
  a different label.
* The user agent is kept as sent, without control characters, at most 512
  characters.
* The request's slot survives the threadpool copy a sync dependency runs in,
  as the authorship slot does.
"""

from __future__ import annotations

import contextvars
import json
import threading

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from app.core import audit_attribution as aa
from app.middleware.audit_attribution import AuditAttributionMiddleware
from tests.core_repo import core_repo_path


class TestVocabulary:
    def test_the_five_channels_and_unrecorded(self):
        assert aa.RECORDED_CHANNELS == {"console", "cli", "api_token", "service_account", "system"}
        assert aa.CHANNELS == frozenset(c.value for c in aa.Channel) == aa.RECORDED_CHANNELS | {"unrecorded"}

    def test_no_new_row_is_unrecorded(self):
        """`unrecorded` is an earlier release's row (the revision aud1 marks it);
        the server never decides it."""
        with pytest.raises(ValueError):
            aa._channel(aa.Channel.UNRECORDED)

    def test_the_header_and_the_bounds(self):
        assert aa.CLIENT_HEADER == "X-Brutor-Client"
        assert aa.MAX_CLIENT_LEN == 128
        assert aa.MAX_USER_AGENT_LEN == 512

    @pytest.mark.parametrize("via_cookie,kind,expected", [
        (True, None, "console"),
        (True, "cli", "console"),       # a cookie is the console's, whatever the session says
        (False, None, "api_token"),
        (False, "cli", "cli"),
        (False, "browser", "api_token"),  # a kind nobody defined is not a channel
    ])
    def test_a_session_channel_is_decided_by_how_it_is_presented_and_its_kind(self, via_cookie, kind, expected):
        assert aa.session_channel(via_cookie=via_cookie, session_kind=kind) == expected


class TestClientLabel:
    @pytest.mark.parametrize("raw,expected", [
        ("brutor/0.12.0", "brutor/0.12.0"),
        ("brutor/0.12.0; agent=claude-code", "brutor/0.12.0; agent=claude-code"),
        ("brutor/0.12.0 (darwin-arm64; agent=claude-code)", "brutor/0.12.0 (darwin-arm64; agent=claude-code)"),
        ("  terraform-provider-brutor/1.2.3+build.7  ", "terraform-provider-brutor/1.2.3+build.7"),
        ("a   b  c", "a b c"),
        ("x" * 128, "x" * 128),
    ])
    def test_a_legal_label_is_kept(self, raw, expected):
        assert aa.normalise_client(raw) == expected

    @pytest.mark.parametrize("raw", [None, "", "   "])
    def test_an_absent_label_is_none(self, raw):
        assert aa.normalise_client(raw) is None

    @pytest.mark.parametrize("raw", [
        "x" * 129,                              # over the bound: dropped, never cut
        "brutor\r\nX-Admin: yes",            # a header injected into the stored text
        "brutor\x00",                        # NUL
        "brutor\tx",                         # a tab is a control character too
        "brutor\x1b[31m",                    # a terminal escape for whoever reads the export
        "brütor-cli",                             # not ASCII
        "<script>alert(1)</script>",             # markup
        "brutor\"; DROP TABLE x; --",        # quotes
        "a" * 10_000,                            # a large value is refused before it is scanned
    ])
    def test_an_illegal_label_is_dropped(self, raw):
        assert aa.normalise_client(raw) is None


def _client_label_cases():
    path = core_repo_path() / "tests" / "fixtures" / "client_label_cases.json"
    if not path.exists():
        pytest.fail(f"{path} is not in the core: the shared X-Brutor-Client fixture is required")
    return json.loads(path.read_text(encoding="utf-8"))["cases"]


class TestOneGrammarWithTheCore:
    """The core holds `X-Brutor-Client` to the same grammar
    (`src/services/agent_impl.rs` `normalise_client_header`) and keeps the
    product name of a kept label as a run's client label; the fixture both
    test suites read pins what each keeps."""

    def test_the_fixture_has_the_cli_label(self):
        headers = [c["header"] for c in _client_label_cases()]
        assert "brutor/0.12.0 (darwin-arm64; agent=claude-code)" in headers

    def test_each_case_is_kept_as_the_fixture_says(self):
        for case in _client_label_cases():
            assert aa.normalise_client(case["header"]) == case["kept"], case["why"]

    def test_the_pattern_and_the_bound_are_the_cores(self):
        core = (core_repo_path() / "src" / "services" / "agent_impl.rs").read_text(encoding="utf-8")
        assert f'CLIENT_LABEL_PATTERN: &str = r"{aa.CLIENT_PATTERN}";' in core
        assert f"MAX_CLIENT_HEADER_LEN: usize = {aa.MAX_CLIENT_LEN};" in core


class TestUserAgent:
    def test_it_is_kept_as_sent(self):
        ua = "brutor/0.12.0 (darwin-arm64; agent=claude-code)"
        assert aa.bound_user_agent(ua) == ua

    def test_control_characters_are_removed(self):
        assert aa.bound_user_agent("curl/8.0\r\nX-Evil: 1\x00\x1b[0m") == "curl/8.0X-Evil: 1[0m"

    def test_it_is_bounded(self):
        assert aa.bound_user_agent("u" * 5000) == "u" * aa.MAX_USER_AGENT_LEN

    @pytest.mark.parametrize("raw", [None, "", "  ", "\r\n"])
    def test_an_empty_one_is_none(self, raw):
        assert aa.bound_user_agent(raw) is None


class TestScope:
    def test_outside_a_request_it_is_the_system(self):
        def outside():
            assert aa.current() is None
            assert aa.current_channel() == "system"
            assert aa.current_client() is None
            assert aa.current_user_agent("given/1.0") == "given/1.0"

        contextvars.Context().run(outside)

    def test_a_request_scope_answers_what_it_holds(self):
        def inside():
            aa.open_scope(channel=aa.Channel.API_TOKEN, client="brutor/0.12.0", user_agent="ua/1")
            assert aa.current_channel() == "api_token"
            assert aa.current_client() == "brutor/0.12.0"
            # The request's user agent wins over whatever a caller passes.
            assert aa.current_user_agent("something else") == "ua/1"

        contextvars.Context().run(inside)

    def test_an_unknown_channel_is_refused(self):
        def inside():
            aa.open_scope(channel=aa.Channel.API_TOKEN, client=None, user_agent=None)
            with pytest.raises(ValueError):
                aa.confirm_channel("root")
            assert aa.current_channel() == "api_token"

        contextvars.Context().run(inside)
        with pytest.raises(ValueError):
            aa.open_scope(channel="admin", client=None, user_agent=None)

    @pytest.mark.parametrize("kind,expected", [("cli", "cli"), ("console", "api_token")])
    def test_a_sign_in_names_the_bearer_session_it_issues(self, kind, expected):
        """A sign-in presents no credential: its rows name the session it
        issues as a bearer token (a cookie to a browser page is decided
        before, by the middleware)."""
        def inside():
            aa.open_scope(channel=aa.Channel.API_TOKEN, client=None, user_agent=None)
            aa.confirm_sign_in(kind)
            assert aa.current_channel() == expected

        contextvars.Context().run(inside)

    def test_a_cli_session_is_cli_whichever_page_asked(self):
        """What the sign-in issues decides, not who sent it: a CLI session
        is a bearer token, never a cookie."""
        def inside():
            aa.open_scope(channel=aa.Channel.CONSOLE, client=None, user_agent=None)
            aa.confirm_sign_in("cli")
            assert aa.current_channel() == "cli"

        contextvars.Context().run(inside)

    def test_confirming_without_a_scope_changes_nothing(self):
        def outside():
            aa.confirm_channel(aa.Channel.CONSOLE)
            assert aa.current_channel() == "system"

        contextvars.Context().run(outside)

    def test_a_confirmation_in_a_threadpool_copy_reaches_the_request(self):
        def inside():
            aa.open_scope(channel=aa.Channel.API_TOKEN, client=None, user_agent=None)
            copy = contextvars.copy_context()
            t = threading.Thread(target=lambda: copy.run(aa.confirm_channel, aa.Channel.SERVICE_ACCOUNT))
            t.start()
            t.join()
            assert aa.current_channel() == "service_account"

        contextvars.Context().run(inside)


def _app():
    app = FastAPI()
    app.add_middleware(AuditAttributionMiddleware)

    def confirm():  # a sync dependency: runs in a threadpool copy, like get_current_admin
        aa.confirm_channel(aa.Channel.SERVICE_ACCOUNT)

    @app.get("/seen")
    def seen():
        return {"channel": aa.current_channel(), "client": aa.current_client(), "ua": aa.current_user_agent(None)}

    @app.get("/confirmed", dependencies=[Depends(confirm)])
    def confirmed():
        return {"channel": aa.current_channel()}

    return TestClient(app)


class TestMiddleware:
    def test_it_opens_a_slot_with_the_client_and_the_user_agent(self):
        r = _app().get("/seen", headers={"X-Brutor-Client": "brutor/0.12.0; agent=codex", "User-Agent": "ua/2"})
        assert r.json() == {"channel": "api_token", "client": "brutor/0.12.0; agent=codex", "ua": "ua/2"}

    def test_a_bearer_session_token_is_an_api_token_until_verified(self):
        r = _app().get("/seen", headers={"Authorization": "Bearer eyJhbGciOi.x.y"})
        assert r.json()["channel"] == "api_token"

    def test_a_service_account_token_is_the_service_account_channel(self):
        r = _app().get("/seen", headers={"Authorization": "Bearer bsa_abc"})
        assert r.json()["channel"] == "service_account"

    def test_a_cookie_session_is_the_console(self):
        from app.core.admin_user import browser_session

        client = _app()
        client.cookies.set(browser_session.SESSION_COOKIE, "eyJ.x.y")
        assert client.get("/seen").json()["channel"] == "console"

    def test_a_sign_in_from_a_browser_page_is_the_console(self):
        # No credential yet: the channel is the session the sign-in issues,
        # a cookie to a browser page.
        assert _app().get("/seen", headers={"Origin": "https://admin.example"}).json()["channel"] == "console"

    @pytest.mark.parametrize("header", ["X-Brutor-Channel", "X-Brutor-Session-Kind", "X-Channel"])
    def test_no_header_names_the_channel(self, header):
        r = _app().get("/seen", headers={header: "system", "Authorization": "Bearer eyJ.x.y"})
        assert r.json()["channel"] == "api_token"

    def test_an_illegal_client_is_dropped(self):
        r = _app().get("/seen", headers={"X-Brutor-Client": "x" * 500})
        assert r.json()["client"] is None

    def test_the_dependency_confirms_the_channel_for_the_handler(self):
        assert _app().get("/confirmed").json() == {"channel": "service_account"}

    def test_two_requests_never_share_a_slot(self):
        client = _app()
        client.get("/confirmed")
        assert client.get("/seen").json()["channel"] == "api_token"


class TestPrincipals:
    """A principal with opaque tokens says which channel they are; the
    registry refuses one that does not, or names a word that is not a
    channel."""

    def test_the_builtin_bearer_principals_name_their_channel(self):
        from app.composition.principals import PRINCIPALS

        assert PRINCIPALS.get("service_account").audit_channel == "service_account"
        assert PRINCIPALS.get("integration").audit_channel == "api_token"

    @pytest.mark.parametrize("channel", [None, "root", "console "])
    def test_a_bearer_principal_without_a_channel_is_refused(self, channel):
        from dataclasses import replace

        from app.composition.principals import SERVICE_ACCOUNT, PrincipalRegistry

        spec = replace(SERVICE_ACCOUNT, name="other_bearer", bearer_prefix="bxx_", audit_channel=channel)
        with pytest.raises(ValueError):
            PrincipalRegistry([spec])

    def test_a_session_principal_names_none(self):
        from dataclasses import replace

        from app.composition.principals import TENANT_ADMIN, PrincipalRegistry

        assert TENANT_ADMIN.audit_channel is None
        with pytest.raises(ValueError):
            PrincipalRegistry([replace(TENANT_ADMIN, name="other_tenant", audit_channel="console")])


class TestModels:
    """A row written outside the audit logger (a sweep, a command on the
    server) is attributed from the context too: the system's, outside a
    request."""

    def test_both_trails_have_the_columns(self):
        from app.database.models.admin import SystemAdminAuditLog, TenantAdminAuditLog

        for model in (TenantAdminAuditLog, SystemAdminAuditLog):
            cols = model.__table__.c
            assert not cols.channel.nullable and cols.client.type.length == aa.MAX_CLIENT_LEN

    def test_to_dict_carries_both(self):
        from datetime import datetime, timezone

        from app.database.models.admin import SystemAdminAuditLog, TenantAdminAuditLog

        now = datetime.now(timezone.utc)
        for row in (TenantAdminAuditLog(id="a", tenant_id="t", action="x", success=True, timestamp=now,
                                        channel="cli", client="c/1"),
                    SystemAdminAuditLog(id="b", action="x", success=True, timestamp=now, channel="cli", client="c/1")):
            d = row.to_dict()
            assert (d["channel"], d["client"]) == ("cli", "c/1")


def test_the_application_opens_the_slot_before_the_dependencies_and_inside_the_trusted_proxy():
    from app.middleware.authorship import AuthorshipContextMiddleware
    from app.middleware.trusted_proxies import TrustedProxyMiddleware
    from tests.app_factory import create_app

    stack = [m.cls for m in create_app().user_middleware]  # outermost first
    assert AuditAttributionMiddleware in stack
    assert stack.index(TrustedProxyMiddleware) < stack.index(AuditAttributionMiddleware)
    assert abs(stack.index(AuditAttributionMiddleware) - stack.index(AuthorshipContextMiddleware)) == 1
