# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Recovery codes: an administrator's way through the second step of a sign-in
without the authenticator app.

`COUNT` codes are made when 2FA is enabled and again when the administrator
regenerates them (which spends every code it had). A code is `GROUPS` groups
of `GROUP_LENGTH` characters of an alphabet without look-alikes (60 random
bits), shown once, and stored as the SHA-256 of the principal, the
administrator and the code (`AdminRecoveryCode`). It is compared without its
dashes, spaces or case.

A code is spent by ONE conditional UPDATE (`used_at IS NULL`): of two
requests that send the same code at the same moment, exactly one passes.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import datetime, timezone
from typing import List

from sqlalchemy import update
from sqlalchemy.orm import Session

from app.database.models.admin_mfa import AdminRecoveryCode

COUNT = 10
GROUPS = 3
GROUP_LENGTH = 4
#: Crockford's base 32: no I, L, O, U.
ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def normalise(code: str) -> str:
    return "".join(ch for ch in (code or "").upper() if ch not in "- \t")


def looks_like_a_code(code: str) -> bool:
    text = normalise(code)
    return len(text) == GROUPS * GROUP_LENGTH and all(ch in ALPHABET for ch in text)


def _digest(principal: str, admin_id: str, code: str) -> str:
    return hashlib.sha256(f"{principal}\x00{admin_id}\x00{normalise(code)}".encode("utf-8")).hexdigest()


def _new_code() -> str:
    raw = "".join(secrets.choice(ALPHABET) for _ in range(GROUPS * GROUP_LENGTH))
    return "-".join(raw[i : i + GROUP_LENGTH] for i in range(0, len(raw), GROUP_LENGTH))


def issue(db: Session, principal: str, admin_id: str) -> List[str]:
    """Replace the administrator's codes with `COUNT` new ones and return
    them (the only time they are seen). The caller commits."""
    revoke_all(db, principal, admin_id)
    codes = [_new_code() for _ in range(COUNT)]
    for code in codes:
        db.add(
            AdminRecoveryCode(
                id=str(uuid.uuid4()),
                principal=principal,
                admin_id=admin_id,
                code_sha256=_digest(principal, admin_id, code),
            )
        )
    db.flush()
    return codes


def spend(db: Session, principal: str, admin_id: str, code: str) -> bool:
    """Spend `code` if it is one of the administrator's unspent codes. Commits
    the spending at once: a refusal later in the request must not give the
    code back."""
    if not looks_like_a_code(code):
        return False
    result = db.execute(
        update(AdminRecoveryCode)
        .where(
            AdminRecoveryCode.principal == principal,
            AdminRecoveryCode.admin_id == admin_id,
            AdminRecoveryCode.code_sha256 == _digest(principal, admin_id, code),
            AdminRecoveryCode.used_at.is_(None),
        )
        .values(used_at=datetime.now(timezone.utc))
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        return False
    db.commit()
    return True


def remaining(db: Session, principal: str, admin_id: str) -> int:
    return (
        db.query(AdminRecoveryCode)
        .filter(
            AdminRecoveryCode.principal == principal,
            AdminRecoveryCode.admin_id == admin_id,
            AdminRecoveryCode.used_at.is_(None),
        )
        .count()
    )


def revoke_all(db: Session, principal: str, admin_id: str) -> None:
    """Delete the administrator's codes, spent and unspent. The caller commits."""
    db.query(AdminRecoveryCode).filter(
        AdminRecoveryCode.principal == principal, AdminRecoveryCode.admin_id == admin_id
    ).delete(synchronize_session=False)
