# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Passkeys of administrators over HTTP: signing in with one alone and at the
second step, adding, naming and removing, and everything that must be refused:
another origin, another host, a used challenge, no fingerprint, face or PIN, a
removed passkey, somebody else's, a copied one.
"""

import pytest
from fastapi.testclient import TestClient

from app.api.v1.endpoints.admin.mfa import create_2fa_login_router, create_me_router, create_mfa_router
from app.api.v1.endpoints.admin.mfa_resets import create_mfa_reset_router
from app.api.v1.endpoints.admin.passkeys import create_passkey_router, create_passkey_sign_in_router
from app.api.v1.endpoints.admin.passkeys_only import create_passkeys_only_router
from app.api.v1.endpoints.admin.service_accounts import create_service_account_router
from app.api.v1.endpoints.admin.tenant_settings import create_tenant_settings_router
from app.core.logging_system import BrutorLogger
from app.database.models.admin import TenantAdmin, TenantAdminAuditLog, TenantAdminSession
from app.database.models.admin_passkey import AdminPasskey
from app.database.models.tenant import Tenant
from app.services.mfa import notify, webauthn_answers
from tests.admin_endpoint_harness import PASSWORD, build_admin_harness
from tests.passkey_browser import LOGIN, ME, USERS, Page
from tests.totp_codes import next_code, totp_steps  # noqa: F401 (totp_steps: an autouse fixture)

CONSOLE = "https://admin.suite.test"
PROOF = {"current_password": PASSWORD}


@pytest.fixture
def h(monkeypatch):
    monkeypatch.setenv("BRUTOR_CORS_ORIGINS", f"{CONSOLE},http://localhost:3002,http://10.0.0.7:3002,http://127.0.0.1:3002")
    # Its question is asked more often here than by any person.
    from app.middleware import rate_limit

    monkeypatch.setattr(rate_limit, "enforce", lambda *a, **k: None)
    harness = build_admin_harness([
        create_mfa_router(), create_2fa_login_router(), create_me_router(), create_mfa_reset_router(),
        create_passkey_router(), create_passkey_sign_in_router(), create_passkeys_only_router(),
        create_service_account_router(), create_tenant_settings_router(BrutorLogger("passkeys")),
    ])
    yield harness
    harness.close()


@pytest.fixture
def mails(monkeypatch):
    sent = []
    monkeypatch.setattr(notify, "send", lambda row, kind, detail="", db=None, of_all=False: sent.append((row.username, kind, detail)) or True)
    return sent


def page(h, origin=CONSOLE) -> Page:
    # What the page is served over is its origin; the client only has to keep
    # a Secure cookie.
    return Page(TestClient(h.app, base_url="https://testserver"), origin)


def admin(h, username="admin_t1", password=PASSWORD, origin=CONSOLE) -> Page:
    """Signed in with the password: the harness's tenants ask for no more."""
    at = page(h, origin)
    assert at.password(username, password, username.removeprefix("admin_")).status_code == 200
    return at


def rows(h, model, *where):
    with h.Factory() as s:
        return s.query(model).filter(*where).all()


def policy(h, value, tenant="t1"):
    h.seed(lambda s: s.query(Tenant).filter(Tenant.id == tenant).update({"mfa_policy": value}))


def code_of(answer):
    return answer.status_code, answer.json()["detail"]["code"]


FAILED = (401, "passkey_sign_in_failed")


# --- signing in -------------------------------------------------------------------------


@pytest.mark.parametrize("about", [{}, {"counts": True}, {"synced": True}], ids=["plain", "counting", "synced"])
def test_a_passkey_alone_signs_in(h, mails, about):
    me = admin(h)
    device = me.add(PROOF, me.device(**about))
    assert ("admin_t1", "passkey_added", "Mac") in mails
    for _ in range(2):
        other = page(h)
        answer = other.with_passkey(device)
        assert answer.status_code == 200, answer.text
        assert "access_token" not in answer.json() and answer.json()["admin"]["username"] == "admin_t1"
        assert other.signed_in()
    (session,) = rows(h, TenantAdminSession, TenantAdminSession.second_factor == "passkey")[:1]
    assert session.is_active
    log = rows(h, TenantAdminAuditLog, TenantAdminAuditLog.action == "admin_login_passkey")
    assert len(log) == 2 and log[0].details["second_factor"] == "passkey"


WRONG = {
    "another origin": {"origin": "https://evil.suite.test"},
    "a page below ours": {"origin": "https://x.admin.suite.test"},
    "another host": {"host": "evil.suite.test"},
    "no fingerprint, face or PIN": {"verified": False},
    "nobody there": {"present": False},
    "somebody else's name": {"user": b"tenant:someone-else"},
    "no name": {"user": b""},
    "of a registration": {"kind": "create"},
    "inside another page": {"crossOrigin": True},
}


@pytest.mark.parametrize("wrong", WRONG.values(), ids=WRONG)
def test_a_wrong_answer_never_signs_in(h, wrong):
    device = admin(h).add(PROOF)
    other = page(h)
    assert code_of(other.with_passkey(device, **wrong)) == FAILED
    assert not other.signed_in()


def test_the_page_that_asks_must_be_ours(h):
    stranger = page(h, "https://evil.suite.test")
    assert code_of(stranger.post(f"{LOGIN}/passkey/options")) == (403, "origin_not_allowed")
    # Not a page at all: a script has no passkey, and its Origin is nobody's.
    assert h.client.post(f"{LOGIN}/passkey/options").status_code == 403


def test_a_challenge_is_used_once(h):
    device = admin(h).add(PROOF)
    other = page(h)
    answer = {"credential": device.get(other.options(f"{LOGIN}/passkey/options"))}
    assert other.post(f"{LOGIN}/passkey", answer).status_code == 200
    again = page(h)
    again.client.cookies = other.client.cookies
    assert code_of(other.post(f"{LOGIN}/passkey", answer)) == FAILED
    assert rows(h, TenantAdminAuditLog, TenantAdminAuditLog.action == "admin_login_passkey_failed")[-1].details["reason"] == "used"


def test_a_wrong_answer_uses_its_challenge_up(h):
    device = admin(h).add(PROOF)
    other = page(h)
    asked = other.options(f"{LOGIN}/passkey/options")
    assert code_of(other.post(f"{LOGIN}/passkey", {"credential": device.get(asked, verified=False)})) == FAILED
    assert code_of(other.post(f"{LOGIN}/passkey", {"credential": device.get(asked)})) == FAILED


def test_a_challenge_ends(h, monkeypatch):
    device = admin(h).add(PROOF)
    other = page(h)
    answer = device.get(other.options(f"{LOGIN}/passkey/options"))
    now = webauthn_answers.time.time()
    monkeypatch.setattr(webauthn_answers, "_now", lambda: now + webauthn_answers.CHALLENGE_HOLDS + 2)
    assert code_of(other.post(f"{LOGIN}/passkey", {"credential": answer})) == FAILED


def test_a_challenge_is_for_one_browser_and_one_purpose(h):
    me = admin(h)
    device = me.add(PROOF)
    # Asked by one browser, answered in another.
    asked = page(h).options(f"{LOGIN}/passkey/options")
    assert code_of(page(h).post(f"{LOGIN}/passkey", {"credential": device.get(asked)})) == FAILED
    # Asked for a proof, used to sign in; and one made up.
    asked = me.options(f"{ME}/proof/passkey", {"act": "remove_passkey"})
    assert code_of(me.post(f"{LOGIN}/passkey", {"credential": device.get(asked)})) == FAILED
    assert code_of(me.post(f"{LOGIN}/passkey", {"credential": device.get({"challenge": "A" * 120})})) == FAILED


def test_a_stranger_learns_nothing(h):
    known = admin(h).add(PROOF)
    first, second = (page(h).options(f"{LOGIN}/passkey/options") for _ in range(2))
    assert {**first, "challenge": ""} == {**second, "challenge": ""} and "allowCredentials" not in str(first).replace("'allowCredentials': []", "")
    unknown = page(h).device()
    a, b = page(h).with_passkey(known, verified=False), page(h).with_passkey(unknown)
    assert (a.status_code, a.content) == (b.status_code, b.content)


def test_a_copied_key_is_refused_and_told(h, mails):
    me = admin(h)
    device = me.add(PROOF, me.device(counts=True))
    assert page(h).with_passkey(device).status_code == 200
    device.uses = 0
    mails.clear()
    assert code_of(page(h).with_passkey(device)) == FAILED
    assert mails == [("admin_t1", "passkey_refused", "Mac")]


def test_a_passkey_that_says_it_may_be_synchronised_after_all_is_refused(h):
    device = admin(h).add(PROOF)
    device.synced = True
    assert code_of(page(h).with_passkey(device)) == FAILED


def test_garbage_is_refused(h):
    at = page(h)
    at.options(f"{LOGIN}/passkey/options")
    for junk in ({}, {"response": None}, {"response": {"clientDataJSON": "%%"}}, {"rawId": 7, "response": {"clientDataJSON": "e30"}}):
        assert code_of(at.post(f"{LOGIN}/passkey", {"credential": junk})) == FAILED


def test_a_deactivated_administrator_and_a_removed_passkey_are_out(h):
    me = admin(h)
    first, second = me.add(PROOF), None
    second = me.add(me.proof(first, "add_passkey"))
    listed = {one["name"]: one["id"] for one in me.client.get(f"{ME}/passkeys").json()["passkeys"]}
    assert len(rows(h, AdminPasskey)) == 2 and listed
    gone = rows(h, AdminPasskey, AdminPasskey.credential_id == first.id)[0].id
    assert me.post(f"{ME}/passkeys/{gone}/remove", me.proof(second, "remove_passkey")).status_code == 200
    assert code_of(page(h).with_passkey(first)) == FAILED
    assert page(h).with_passkey(second).status_code == 200
    h.seed(lambda s: s.query(TenantAdmin).filter(TenantAdmin.username == "admin_t1").update({"is_active": False}))
    assert code_of(page(h).with_passkey(second)) == FAILED


def test_the_tenant_that_was_typed_must_be_its_own(h):
    device = admin(h).add(PROOF)
    for body, status in (({"tenant_id": "t2"}, 401), ({"admin_type": "system"}, 401), ({"tenant_id": "t1", "admin_type": "tenant"}, 200)):
        at = page(h)
        asked = at.options(f"{LOGIN}/passkey/options")
        assert at.post(f"{LOGIN}/passkey", {"credential": device.get(asked), **body}).status_code == status, body


# --- where browsers have passkeys ---------------------------------------------------------


@pytest.mark.parametrize("origin, works", [
    ("http://localhost:3002", True), ("http://10.0.0.7:3002", False), ("http://127.0.0.1:3002", False), (CONSOLE, True)])
def test_where_there_are_none_it_says_so_and_offers_the_app(h, origin, works):
    policy(h, "required_admins")
    at = page(h, origin)
    answer = at.password("admin_t1", PASSWORD, "t1")
    assert answer.json()["enroll_with"] == ["passkey", "totp"]
    asked = at.post(f"{LOGIN}/2fa/enroll/passkey/options")
    if works:
        assert asked.status_code == 200
        at.enrol()
    else:
        assert code_of(asked) == (409, "passkeys_not_here")
        assert "authenticator app" in asked.json()["detail"]["message"]
        secret = at.ok(f"{LOGIN}/2fa/enroll/setup")["secret"]
        assert at.ok(f"{LOGIN}/2fa/enroll/verify", {"code": next_code(secret)})["recovery_codes"]
    assert at.signed_in()


# --- at the second step, and as the first second factor -------------------------------------


def test_the_first_second_factor_can_be_a_passkey(h, mails):
    policy(h, "required_admins")
    at = page(h)
    first = at.password("admin_t1", PASSWORD, "t1")
    assert first.json()["requires_2fa_enrollment"] and not at.signed_in()
    device = at.device()
    made = device.create(at.options(f"{LOGIN}/2fa/enroll/passkey/options"))
    done = at.ok(f"{LOGIN}/2fa/enroll/passkey", {"name": "Mac", "credential": made})
    assert len(done["recovery_codes"]) == 10 and at.signed_in()
    # Next time the password is half of it.
    again = page(h)
    owed = again.password("admin_t1", PASSWORD, "t1").json()
    assert owed["requires_2fa"] and owed["second_factors"] == ["passkey", "recovery_code"] and not again.signed_in()
    answer = {"passkey": device.get(again.options(f"{LOGIN}/2fa/passkey"))}
    assert again.post(f"{LOGIN}/2fa", answer).status_code == 200 and again.signed_in()
    # A recovery code does too.
    third = page(h)
    third.password("admin_t1", PASSWORD, "t1")
    assert third.post(f"{LOGIN}/2fa", {"code": done["recovery_codes"][0]}).status_code == 200 and third.signed_in()


@pytest.mark.parametrize("wrong", [WRONG["another origin"], WRONG["no fingerprint, face or PIN"], WRONG["another host"]])
def test_a_wrong_second_step_opens_nothing(h, wrong):
    policy(h, "required_admins")
    at = page(h)
    at.password("admin_t1", PASSWORD, "t1")
    device = at.device()
    asked = at.options(f"{LOGIN}/2fa/enroll/passkey/options")
    assert code_of(at.post(f"{LOGIN}/2fa/enroll/passkey", {"name": "x", "credential": device.create(asked, **wrong)})) == (401, "passkey_not_right")
    assert not at.signed_in() and not rows(h, AdminPasskey)
    at.enrol(device)
    other = page(h)
    other.password("admin_t1", PASSWORD, "t1")
    answer = {"passkey": device.get(other.options(f"{LOGIN}/2fa/passkey"), **wrong)}
    assert other.post(f"{LOGIN}/2fa", answer).status_code == 401 and not other.signed_in()


def test_the_passkey_at_the_second_step_must_be_of_the_one_whose_password_it_was(h):
    for tenant in ("t1", "t2"):
        policy(h, "required_admins", tenant)
    one, two = page(h), page(h)
    one.password("admin_t1", PASSWORD, "t1")
    mine = one.enrol()
    two.password("admin_t2", PASSWORD, "t2")
    two.enrol()
    other = page(h)
    other.password("admin_t2", PASSWORD, "t2")
    asked = other.options(f"{LOGIN}/2fa/passkey")
    assert other.post(f"{LOGIN}/2fa", {"passkey": mine.get(asked)}).status_code == 401 and not other.signed_in()


def test_the_token_of_the_enrolment_sets_up_one_factor(h):
    policy(h, "required_admins")
    at, copy = page(h), page(h)
    at.password("admin_t1", PASSWORD, "t1")
    copy.client.cookies = at.client.cookies.__class__(at.client.cookies)
    asked = copy.options(f"{LOGIN}/2fa/enroll/passkey/options")
    at.enrol()
    late = copy.post(f"{LOGIN}/2fa/enroll/passkey", {"name": "x", "credential": copy.device().create(asked)})
    assert late.status_code == 409 and len(rows(h, AdminPasskey)) == 1


# --- a signed-in person's own -----------------------------------------------------------------


def test_adding_and_removing_takes_a_fresh_proof(h, mails):
    me = admin(h)
    refused = me.post(f"{ME}/passkeys/options")
    assert code_of(refused) == (428, "fresh_proof_required") and refused.json()["detail"]["methods"] == ["password"]
    assert code_of(me.post(f"{ME}/passkeys/options", {"current_password": "wrong-password"})) == (401, "proof_wrong")
    device = me.add(PROOF)
    # The password is no longer enough, and a proof is for one act.
    assert code_of(me.post(f"{ME}/passkeys/options", PROOF)) == (428, "fresh_proof_required")
    for_another = me.proof(device, "add_passkey")
    (row,) = rows(h, AdminPasskey)
    assert code_of(me.post(f"{ME}/passkeys/{row.id}/remove", for_another)) == (401, "proof_wrong")
    assert code_of(me.post(f"{ME}/passkeys/{row.id}/remove")) == (428, "fresh_proof_required")
    # A proof given in another session is none here.
    other = page(h)
    other.with_passkey(device)
    assert code_of(me.post(f"{ME}/passkeys/{row.id}/remove", other.proof(device, "remove_passkey"))) == (401, "proof_wrong")
    proof = me.proof(device, "remove_passkey")
    assert me.post(f"{ME}/passkeys/{row.id}/remove", proof).status_code == 200
    assert me.signed_in() and not other.signed_in(), "whoever has the device is out"
    assert ("admin_t1", "passkey_removed", "Mac") in mails
    log = rows(h, TenantAdminAuditLog, TenantAdminAuditLog.action == "admin_passkey_removed")
    assert log[0].details["proved_with"] == "passkey" and log[0].details["signed_out"] == 1


def test_a_registration_without_its_proof_is_refused(h):
    me = admin(h)
    device = me.device()
    asked = {"challenge": "A" * 100, "user": {"id": "eA"}}
    assert code_of(me.post(f"{ME}/passkeys", {"name": "x", "credential": device.create(asked)})) == (401, "passkey_not_right")


def test_the_last_factor_stays_where_one_is_required(h):
    policy(h, "required_admins")
    me = page(h)
    me.password("admin_t1", PASSWORD, "t1")
    device = me.enrol()
    (row,) = rows(h, AdminPasskey)
    assert code_of(me.post(f"{ME}/passkeys/{row.id}/remove", me.proof(device, "remove_passkey"))) == (409, "last_second_factor")
    secret = me.app(me.proof(device, "set_up_app"))
    assert me.post(f"{ME}/passkeys/{row.id}/remove", me.proof(device, "remove_passkey")).status_code == 200
    assert code_of(me.post(f"{ME}/2fa/disable", {"code": next_code(secret)})) == (409, "last_second_factor")


def test_the_app_can_go_when_a_passkey_stays_and_the_codes_go_on(h):
    policy(h, "required_admins")
    me = page(h)
    me.password("admin_t1", PASSWORD, "t1")
    device = me.enrol()
    me.app(me.proof(device, "set_up_app"))
    assert me.client.get(f"{ME}/2fa/status").json()["recovery_codes_remaining"] == 10
    assert me.post(f"{ME}/2fa/disable", me.proof(device, "remove_app")).status_code == 200
    status = me.client.get(f"{ME}/2fa/status").json()
    assert (status["enabled"], status["passkeys"], status["recovery_codes_remaining"]) == (False, 1, 10)


def test_nobody_sees_names_or_removes_another_ones(h):
    one, two = admin(h), admin(h, "admin_t2")
    one.add(PROOF)
    device = two.add(PROOF)
    (row,) = rows(h, AdminPasskey, AdminPasskey.tenant_id == "t1")
    assert [p["id"] for p in two.client.get(f"{ME}/passkeys").json()["passkeys"]] != [row.id]
    assert two.post(f"{ME}/passkeys/{row.id}", {"name": "mine"}, "PATCH").status_code == 404
    assert two.post(f"{ME}/passkeys/{row.id}/remove", two.proof(device, "remove_passkey")).status_code == 404
    assert one.ok(f"{ME}/passkeys/{row.id}", {"name": "Work laptop"}, "PATCH")["name"] == "Work laptop"
    assert one.post(f"{ME}/passkeys/{row.id}", {"name": "  "}, "PATCH").status_code == 422


def test_automation_has_none(h):
    account = h.client.post("/v1/admin/service-accounts", headers=h.headers("t1"),
                            json={"name": "ci-bot", "permissions": ["admin:user:read"]}).json()
    token = h.client.post(f"/v1/admin/service-accounts/{account['id']}/tokens", headers=h.headers("t1"), json={"name": "t"}).json()["token"]
    headers = {"Authorization": f"Bearer {token}", "Origin": CONSOLE}
    for path, body in ((f"{ME}/passkeys/options", {}), (f"{ME}/proof/passkey", {"act": "change_policy"}),
                       (f"{ME}/passkeys", {"name": "x", "credential": {}})):
        assert h.client.post(path, headers=headers, json=body).status_code == 403, path
    assert h.client.get(f"{ME}/passkeys", headers=headers).status_code == 403


# --- the policy -----------------------------------------------------------------------------------


def test_the_policy_is_not_switched_off_without_a_proof(h, mails):
    policy(h, "required_admins")
    me = page(h)
    me.password("admin_t1", PASSWORD, "t1")
    device = me.enrol()
    settings, off = "/v1/admin/tenants/current", {"mfa_policy": "optional"}
    assert code_of(me.post(settings, off, "PATCH")) == (428, "fresh_proof_required")
    for wrong in (PROOF, me.proof(device, "add_passkey")):
        assert me.post(settings, {**off, "proof": wrong}, "PATCH").status_code in (401, 428)
    assert rows(h, Tenant, Tenant.id == "t1")[0].mfa_policy == "required_admins"
    mails.clear()
    assert me.post(settings, {**off, "proof": me.proof(device, "change_policy")}, "PATCH").status_code == 200
    assert rows(h, Tenant, Tenant.id == "t1")[0].mfa_policy == "optional"
    assert mails == [("admin_t1", "second_factor_policy_loosened", "Changed by admin_t1.")]
    (entry,) = rows(h, TenantAdminAuditLog, TenantAdminAuditLog.action == "second_factor_policy_loosened")
    assert entry.details["before"] == "required_admins" and entry.details["proved_with"] == "passkey"
    # Stricter again needs no proof.
    assert me.post(settings, {"mfa_policy": "required_admins"}, "PATCH").status_code == 200


ONLY = "/v1/admin/tenants/current/passkeys-only"


def second_administrator(h, username="ben"):
    from app.core.admin_user.services.unified_auth_service import UnifiedAuthService

    def make(s):
        role = s.query(TenantAdmin).filter(TenantAdmin.username == "admin_t1").one().role_id
        UnifiedAuthService().create_tenant_admin(username=username, email=f"{username}@t1.example", password=PASSWORD,
                                                 tenant_id="t1", db=s, role_id=role)
    h.seed(make)


def limited_administrator(h):
    """One who cannot reset another's second factor."""
    from app.core.admin_user.permissions import Permission

    h.limited_headers("t1", [Permission.GATEWAY_CONFIG_READ], username="cleo")


def test_passkeys_only(h, mails, monkeypatch):
    second_administrator(h)
    limited_administrator(h)
    me, ben, cleo = admin(h), page(h), page(h)
    device = me.add(PROOF)
    assert ben.password("ben", PASSWORD, "t1").status_code == 200
    assert cleo.password("cleo", PASSWORD, "t1").status_code == 200
    secret = cleo.app(PROOF)
    assert me.client.get(ONLY).json() == {"on": False, "app_until": None, "days": 14, "must_first": ["ben"], "others_without": ["cleo"]}

    # Not with another proof, and not while somebody who can help has none.
    assert code_of(me.post(ONLY, {"proof": PROOF}, "PUT")) == (428, "fresh_proof_required")
    refused = me.post(ONLY, {"proof": me.proof(device, "change_policy")}, "PUT")
    assert code_of(refused) == (409, "administrators_without_passkey") and refused.json()["detail"]["administrators"] == ["ben"]
    bens = ben.add(PROOF)
    mails.clear()
    assert me.ok(ONLY, {"proof": me.proof(device, "change_policy")}, "PUT")["on"] is True
    assert {(who, kind) for who, kind, _ in mails} == {(who, "passkeys_only_on") for who in ("admin_t1", "ben", "cleo")}
    # Who came in another way is out, and comes in with the passkey.
    assert me.signed_in() and not ben.signed_in() and not cleo.signed_in()
    assert page(h).with_passkey(bens).status_code == 200

    # The app lets somebody add a passkey, and no session comes of it before.
    assert cleo.password("cleo", PASSWORD, "t1").json()["passkeys_only"] is True
    step = cleo.ok(f"{LOGIN}/2fa", {"code": next_code(secret)})
    assert step["requires_2fa_enrollment"] and step["enroll_with"] == ["passkey"] and not cleo.signed_in()
    assert code_of(cleo.post(f"{LOGIN}/2fa/enroll/setup")) == (409, "passkeys_only")
    cleos = cleo.enrol()
    assert cleo.signed_in()

    # The last one stays, and only a passkey switches it off.
    (row,) = rows(h, AdminPasskey, AdminPasskey.credential_id == device.id)
    assert code_of(me.post(f"{ME}/passkeys/{row.id}/remove", me.proof(device, "remove_passkey"))) == (409, "last_second_factor")
    assert code_of(cleo.post(f"{ME}/2fa/disable", {"code": next_code(secret)})) == (428, "fresh_proof_required")
    assert cleo.post(f"{ME}/2fa/disable", cleo.proof(cleos, "remove_app")).status_code == 200
    assert code_of(me.post(f"{ONLY}/off", {"proof": PROOF})) == (428, "fresh_proof_required")
    assert me.ok(f"{ONLY}/off", {"proof": me.proof(device, "change_policy")})["on"] is False


def test_a_code_does_not_switch_passkeys_only_on(h):
    """Whoever switches it on shows that a passkey of theirs works here."""
    me = admin(h)
    secret = me.app(PROOF)
    device = me.add({"code": next_code(secret)})
    asked = me.post(ONLY, {"proof": {"code": next_code(secret)}}, "PUT")
    assert code_of(asked) == (428, "fresh_proof_required") and asked.json()["detail"]["methods"] == ["passkey"]
    assert me.client.get(ONLY).json()["on"] is False
    assert me.ok(ONLY, {"proof": me.proof(device, "change_policy")}, "PUT")["on"] is True


def test_passkeys_only_after_the_time_of_the_app(h):
    from datetime import datetime, timedelta, timezone

    me = admin(h)
    secret = me.app(PROOF)
    h.seed(lambda s: s.query(Tenant).filter(Tenant.id == "t1").update(
        {"passkeys_only_app_until": datetime.now(timezone.utc) - timedelta(minutes=1)}))
    at = page(h)
    assert at.password("admin_t1", PASSWORD, "t1").json()["second_factors"] == ["recovery_code"]
    assert code_of(at.post(f"{LOGIN}/2fa", {"code": next_code(secret)})) == (403, "passkeys_only")
    # A recovery code still does, only to add a passkey.
    codes = me.ok(f"{ME}/2fa/status", method="GET")
    assert codes["recovery_codes_remaining"] == 10


def test_a_recovery_code_adds_a_new_passkey_where_only_they_are_taken(h):
    policy(h, "required_admins")
    me = page(h)
    me.password("admin_t1", PASSWORD, "t1")
    device = me.device()
    made = device.create(me.options(f"{LOGIN}/2fa/enroll/passkey/options"))
    codes = me.ok(f"{LOGIN}/2fa/enroll/passkey", {"name": "Mac", "credential": made})["recovery_codes"]
    me.ok(ONLY, {"proof": me.proof(device, "change_policy")}, "PUT")
    # The device is lost.
    at = page(h)
    at.password("admin_t1", PASSWORD, "t1")
    step = at.ok(f"{LOGIN}/2fa", {"code": codes[0]})
    assert step["requires_2fa_enrollment"] and not at.signed_in()
    copy = page(h)
    copy.client.cookies = at.client.cookies.__class__(at.client.cookies)
    asked = copy.options(f"{LOGIN}/2fa/enroll/passkey/options")
    at.enrol()
    assert at.signed_in() and not me.signed_in(), "whoever has the lost device is out"
    # That step is used up.
    late = copy.post(f"{LOGIN}/2fa/enroll/passkey", {"name": "x", "credential": copy.device().create(asked)})
    assert late.status_code == 409 and len(rows(h, AdminPasskey)) == 2


# --- a reset takes everything, and the CLI --------------------------------------------------------------


def test_a_reset_removes_the_passkeys_too(h):
    second_administrator(h)
    second_administrator(h, "dora")
    policy(h, "required_admins")
    pages, devices = {}, {}
    for name in ("admin_t1", "ben", "dora"):
        pages[name] = page(h)
        pages[name].password(name, PASSWORD, "t1")
        devices[name] = pages[name].enrol()
    target = rows(h, TenantAdmin, TenantAdmin.username == "dora")[0].id
    asked = pages["admin_t1"].ok("/v1/admin/mfa-resets", {"admin_type": "tenant", "admin_id": target, "reason": "lost her laptop, seen in person"})
    assert pages["ben"].post(f"/v1/admin/mfa-resets/{asked['id']}/approve").status_code == 200
    assert not pages["dora"].signed_in() and code_of(page(h).with_passkey(devices["dora"])) == FAILED
    again = page(h)
    assert again.password("dora", PASSWORD, "t1").json()["requires_2fa_enrollment"] is True


def test_a_terminal_is_sent_to_the_browser(h):
    policy(h, "required_admins")
    me = page(h)
    me.password("admin_t1", PASSWORD, "t1")
    device = me.enrol()
    body = {"username": "admin_t1", "password": PASSWORD, "tenant_id": "t1", "client_kind": "cli"}
    # Its recovery codes would do; without any, only the browser has a way.
    assert h.client.post(f"{USERS}/tenant/login", json=body).json()["second_factors"] == ["recovery_code"]
    from app.database.models.admin_mfa import AdminRecoveryCode

    h.seed(lambda s: s.query(AdminRecoveryCode).delete())
    assert code_of(h.client.post(f"{USERS}/tenant/login", json=body)) == (403, "sign_in_with_browser")
    assert device
