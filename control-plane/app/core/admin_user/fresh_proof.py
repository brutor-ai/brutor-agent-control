# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A fresh proof: the person at the keyboard, asked again for one act.

Whoever has somebody's session (a copied cookie, an unlocked computer) must
not be able to change how that person signs in, or what the company asks of
its administrators. So those acts carry their proof in the request itself:

* `passkey`: what the browser answered to `POST /v1/admin/users/me/proof/passkey`,
  which was asked for this act (`act`) in this session. It proves nothing for
  another act, in another session, or twice; nor, where the act is about one
  thing (`about`: an export's id), for another thing.
* `code`: a code of the authenticator app, not used before, or a recovery code
  (which is spent).
* `current_password`: only from somebody who has no second factor
  yet: it is all they have.

Without one: `428 fresh_proof_required`, with the `methods` this person has.
Wrong: `401 proof_wrong`. An act that a password alone never does
(`NOT_WITH_A_PASSWORD`): `403 second_factor_needed` to who has nothing else. Wrong ones are limited and counted as the codes of a
sign-in are. A person who may use passkeys only (`factors.Rule`) proves with a
passkey; a recovery code then does for adding one, and for nothing else.

An administrator without a row of its own (a service account) can prove
nothing and is refused before.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from fastapi import Request
from pydantic import ConfigDict, Field
from sqlalchemy.orm import Session

from app.composition.principals import HUMAN_SESSION, PRINCIPALS
from app.core.admin_user import lockout
from app.core.model_base import BrutorModel
from app.core.refusal import Refusal
from app.middleware import rate_limit
from app.middleware.trusted_proxies import client_ip
from app.services.mfa import factors, notify, passkeys, recovery_codes
from app.services.mfa.factors import PASSKEY, PASSWORD, RECOVERY_CODE, TOTP
from app.services.mfa.webauthn_answers import PasskeyRefused

ADD_PASSKEY = "add_passkey"
REMOVE_PASSKEY = "remove_passkey"
SET_UP_APP = "set_up_app"
REMOVE_APP = "remove_app"
NEW_RECOVERY_CODES = "new_recovery_codes"
CHANGE_POLICY = "change_policy"
APPROVE_RECOVERY = "approve_recovery"
DOWNLOAD_EXPORT = "download_export"
PRIVATE_NETWORKS = "private_networks"
ALLOW_ADDRESS = "allow_address"

#: The acts a proof is for. Written out for the API document.
Act = Literal[
    "add_passkey", "remove_passkey", "set_up_app", "remove_app", "new_recovery_codes", "change_policy",
    "approve_recovery", "download_export", "private_networks", "allow_address",
]

#: A recovery code gets a person back to a factor of their own, no further: a
#: sheet of paper somebody found must not decide for others, nor take
#: everything the company has, nor open its network.
NOT_WITH_A_RECOVERY_CODE = frozenset({CHANGE_POLICY, APPROVE_RECOVERY, DOWNLOAD_EXPORT, PRIVATE_NETWORKS, ALLOW_ADDRESS})
#: Not without a second factor, whatever the company's policy.
NOT_WITH_A_PASSWORD = frozenset({DOWNLOAD_EXPORT, PRIVATE_NETWORKS})

RESPONSES: Dict[Any, Dict[str, Any]] = {
    428: {"description": "`fresh_proof_required`: send a proof of now, by one of `methods`"},
    401: {"description": "`proof_wrong`: the proof is not right, or was used before; or no session"},
}


class FreshProof(BrutorModel):
    """One of the three. Which ones a person has: `methods` of the refusal, or
    `GET /v1/admin/users/me/2fa/status`."""

    model_config = ConfigDict(extra="forbid")

    code: Optional[str] = Field(
        None, min_length=6, max_length=20,
        description="A code of the authenticator app not used before, or a recovery code",
    )
    passkey: Optional[Dict[str, Any]] = Field(
        None, description="The browser's answer to `POST /v1/admin/users/me/proof/passkey`, asked for this act"
    )
    current_password: Optional[str] = Field(
        None, min_length=1, max_length=1024, description="The current password, from somebody without a second factor"
    )


def purpose_of(request: Request, act: str, about: Optional[str] = None) -> str:
    """What a passkey's challenge is sealed for: this act in this session, and
    on this one thing where the act names one."""
    return f"prove {act} {getattr(request.state, 'admin_session_id', None) or ''}" + (f" {about}" if about else "")


def methods(had: factors.Factors, rule: factors.Rule, rp_id: Optional[str], codes_left: int, act: str) -> List[str]:
    """What this person can prove `act` with here, best first."""
    if not had.any:
        return [] if act in NOT_WITH_A_PASSWORD else [PASSWORD]
    found = [PASSKEY] if had.here(rp_id) else []
    if had.app and not rule.passkeys_only:
        found.append(TOTP)
    if codes_left and act not in NOT_WITH_A_RECOVERY_CODE and (not rule.passkeys_only or act == ADD_PASSKEY):
        found.append(RECOVERY_CODE)
    return found


def _count(request: Request, db: Session, audit: Any, admin: Any, admin_type: str, act: str, why: str) -> Refusal:
    """A wrong proof, counted and written; the refusal to raise."""
    failures = lockout.count_failure(admin, db)
    lockout.guard_of(request.app).failed(
        lockout.account_name(admin_type, getattr(admin, "tenant_id", None), admin.username), client_ip(request))
    audit.log(
        action="fresh_proof_refused", db=db, admin=admin, success=False, resource_type="admin_user",
        resource_id=str(admin.id), details={"act": act, "reason": why, "failed_attempts": failures},
        ip_address=client_ip(request), request_method=request.method, request_path=str(request.url.path),
    )
    return Refusal(401, "proof_wrong", "This is not right, or it was used before. Try again.")


def require(
    request: Request, db: Session, audit: Any, admin: Any, admin_type: Any, proof: Optional[FreshProof], act: str,
    about: Optional[str] = None,
) -> str:
    """The method `admin` proved `act` with just now; a refusal otherwise.
    `admin` is the caller's own row. A code that was right is spent, whatever
    becomes of the act."""
    name = getattr(admin_type, "value", admin_type)
    principal = PRINCIPALS.get(name)
    if principal is None or principal.credential_class != HUMAN_SESSION:
        raise Refusal(403, "decision_needs_a_person", "Only a person who is signed in does this, never automation.")
    had, rule = factors.of(db, name, admin), factors.rule_of(db, principal, admin)
    can = methods(had, rule, passkeys.rp_id_of(request), recovery_codes.remaining(db, name, admin.id), act)
    given = proof if proof is not None else FreshProof()
    if not had.any and not can:
        raise Refusal(
            403, "second_factor_needed",
            "This takes a second factor, and you have none yet. Set up "
            + ("a passkey" if rule.passkeys_only else "a passkey or an authenticator app")
            + " in your own profile, under Security, and come back.")

    def missing() -> Refusal:
        return Refusal(428, "fresh_proof_required", _asks(can, had, rule), methods=can, act=act)

    code = (given.code or "").strip()
    is_app = len(code) == 6 and code.isdigit()
    method = (
        PASSKEY if given.passkey is not None
        else (TOTP if is_app else RECOVERY_CODE) if code
        else PASSWORD if given.current_password else None
    )
    if method is None or method not in can:
        raise missing()
    rate_limit.enforce(request, "admin_reauthentication", account=f"{name}:{admin.id}")

    if method == PASSKEY:
        assert given.passkey is not None
        try:
            passkeys.answered(db, passkeys.place_of(request), purpose_of(request, act, about), given.passkey, of=(name, admin.id))
        except PasskeyRefused as refused:
            tell_of_a_copy(db, admin, refused)
            raise _count(request, db, audit, admin, name, act, refused.reason) from None
    elif method == TOTP:
        from app.services.mfa.totp_service import verify_sealed_totp_code

        if not verify_sealed_totp_code(admin, code, db):
            raise _count(request, db, audit, admin, name, act, "code")
    elif method == RECOVERY_CODE:
        if not recovery_codes.spend(db, name, admin.id, code):
            raise _count(request, db, audit, admin, name, act, "recovery_code")
    else:
        from app.core.password_rule import password_matches

        assert given.current_password is not None
        if not password_matches(given.current_password, admin.password_hash):
            raise _count(request, db, audit, admin, name, act, "password")
    db.commit()  # it is spent
    return method


def tell_of_a_copy(db: Session, admin: Any, refused: PasskeyRefused) -> None:
    """Everything was right but the count of uses, which should have risen. The
    standard says that this may mean two devices with the same key. It is
    refused, and the person decides."""
    passkey = getattr(refused, "passkey", None)
    if passkey is not None and refused.reason == "counter":
        notify.send(admin, "passkey_refused", passkey.name, db=db)


def _asks(can: List[str], had: factors.Factors, rule: factors.Rule) -> str:
    if can:
        words = {PASSKEY: "your passkey", TOTP: "a new code of your authenticator app",
                 RECOVERY_CODE: "one of your recovery codes", PASSWORD: "your current password"}
        return "Show that it is you: with " + ", or ".join(words[one] for one in can) + "."
    if had.passkeys:
        return "Your passkeys belong to another address of this console: " + ", ".join(had.elsewhere(None)) + ". Do this there."
    return "You have nothing left to prove it with. Another administrator can reset your second factor."


__all__ = [
    "ADD_PASSKEY", "ALLOW_ADDRESS", "APPROVE_RECOVERY", "Act", "CHANGE_POLICY", "DOWNLOAD_EXPORT", "FreshProof", "NEW_RECOVERY_CODES", "PRIVATE_NETWORKS", "REMOVE_APP",
    "REMOVE_PASSKEY", "RESPONSES", "SET_UP_APP", "methods", "purpose_of", "require", "tell_of_a_copy",
]
