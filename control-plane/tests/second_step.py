# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The rest of a sign-in, for a test that is about something else.

Where administrators must have a second factor (a new installation, every
tenant in Cloud mode) a password alone opens nothing. `session_of` takes the
answer of the password step and gives a session token whatever it owed: the
administrator gets an authenticator app, if it has nothing, and a session as
the second step issues it. The steps themselves are tested in
`test_mfa_policy_enforcement.py` and `test_passkeys.py`.
"""

from __future__ import annotations

from typing import Any, Callable, Dict

import pyotp


def authenticator_for(db: Any, admin: Any) -> str:
    """Give `admin` an authenticator app; its secret. The caller commits."""
    from datetime import datetime, timezone

    from app.services.mfa.totp_service import seal_totp_secret

    secret = pyotp.random_base32()
    admin.totp_secret, admin.totp_enabled = seal_totp_secret(admin, secret), True
    admin.totp_verified_at, admin.totp_last_step = datetime.now(timezone.utc), None
    return secret


def session_of(sessions: Callable[[], Any], answer: Any) -> str:
    """The session token of a sign-in whose password step answered `answer`."""
    assert answer.status_code == 200, answer.text
    body: Dict[str, Any] = answer.json()
    if not (body.get("requires_2fa") or body.get("requires_2fa_enrollment")):
        return body.get("access_token") or body["token"]
    from app.composition.principals import PRINCIPALS
    from app.core.admin_user.dependencies import get_auth_service
    from app.services import issuer_keys
    from app.services.mfa import factors

    with sessions() as db:
        claims = issuer_keys.verify(db, issuer_keys.SIGN_IN, body["temp_token"])
        principal = PRINCIPALS.get(claims["admin_type"])
        admin = principal.find_admin(db, claims["admin_id"])
        if not factors.of(db, principal.name, admin).any:
            authenticator_for(db, admin)
        done = principal.complete_sign_in(get_auth_service(), admin, {**claims, "second_factor": factors.TOTP}, db)
        db.commit()
    return done.get("access_token") or done["token"]
