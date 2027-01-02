# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What an administrator can prove beside the password, and what the rules ask.

Second factors: a passkey (`admin_passkeys`), an authenticator app (the
account's `totp_*` columns), and recovery codes, which come with the first of
the two and stand in for one that is lost. "Has a second factor" is asked here
and nowhere else.

The rule of an administrator (`rule_of`) is its principal's to say
(`PrincipalSpec.second_factor_rule`): a tenant administrator's comes from the
tenant (`tenants.mfa_policy`, `tenants.passkeys_only_app_until`), a system
administrator's from the installation (`platform_settings`).

**Passkeys only.** A tenant can refuse authenticator apps. Whoever has no
passkey yet then signs in with password and app until `app_until`, and only to
add a passkey: no session comes of it before. A recovery code goes on working,
also only for that. The switch: `app/api/v1/endpoints/admin/passkeys_only.py`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.database.models.admin_passkey import AdminPasskey
from app.services.mfa import recovery_codes
from app.services.mfa.policy import has_2fa

# What a sign-in or a fresh proof was given with. Kept on the session
# (`second_factor`) and in the audit trail.
PASSKEY = "passkey"
TOTP = "totp"
RECOVERY_CODE = "recovery_code"
PASSWORD = "password"

#: For how long password and app let somebody add the first passkey after a
#: tenant went over to passkeys only.
APP_STILL_GOOD = timedelta(days=14)


def aware(moment: Optional[datetime]) -> Optional[datetime]:
    return moment if moment is None or moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)


@dataclass(frozen=True)
class Rule:
    """What one administrator has to have."""

    required: bool = False
    #: Set: passkeys only; until then the app lets a person add the first one.
    app_until: Optional[datetime] = None

    @property
    def passkeys_only(self) -> bool:
        return self.app_until is not None

    def app_is_good(self, now: Optional[datetime] = None) -> bool:
        """Whether a code of an app is taken at all (under passkeys only: to
        add a passkey, for a while)."""
        until = aware(self.app_until)
        return until is None or (now or datetime.now(timezone.utc)) < until


@dataclass(frozen=True)
class Factors:
    """What one administrator has."""

    app: bool
    passkeys: Tuple[AdminPasskey, ...]

    @property
    def any(self) -> bool:
        return self.app or bool(self.passkeys)

    def here(self, rp_id: Optional[str]) -> Tuple[AdminPasskey, ...]:
        """The passkeys that work at the address `rp_id`."""
        return tuple(one for one in self.passkeys if one.rp_id == rp_id)

    def elsewhere(self, rp_id: Optional[str]) -> List[str]:
        """The other addresses the person has passkeys at."""
        return sorted({one.rp_id for one in self.passkeys if one.rp_id != rp_id})


def rule_of(db: Session, principal: Any, admin: Any) -> Rule:
    """The rule of `admin`, an administrator of the registered `principal`. One
    that states none asks for nothing (automation has no second factor)."""
    ask = getattr(principal, "second_factor_rule", None)
    return ask(db, admin) if ask is not None else Rule()


def of(db: Session, principal_name: str, admin: Any) -> Factors:
    rows = (
        db.query(AdminPasskey)
        .filter(AdminPasskey.principal == principal_name, AdminPasskey.admin_id == str(admin.id))
        .order_by(AdminPasskey.created_at, AdminPasskey.id)
        .all()
    )
    return Factors(app=has_2fa(admin), passkeys=tuple(rows))


def ways(factors: Factors, rule: Rule, rp_id: Optional[str], codes_left: int) -> List[str]:
    """How the person can go on at the second step of a sign-in, best first."""
    found = [PASSKEY] if factors.here(rp_id) else []
    if factors.app and rule.app_is_good():
        found.append(TOTP)
    if codes_left:
        found.append(RECOVERY_CODE)
    return found


def passkey_counts(db: Session, principal_name: str, admin_ids: Iterable[Any]) -> Dict[str, int]:
    """How many passkeys each of these administrators has: one query."""
    ids = [str(one) for one in admin_ids]
    if not ids:
        return {}
    rows = (
        db.query(AdminPasskey.admin_id, func.count(AdminPasskey.id))
        .filter(AdminPasskey.principal == principal_name, AdminPasskey.admin_id.in_(ids))
        .group_by(AdminPasskey.admin_id)
        .all()
    )
    return {admin_id: count for admin_id, count in rows}


def locked(db: Session, admin: Any) -> Any:
    """The administrator's row, locked until the transaction ends: of two
    changes of one person's factors the second sees what the first left."""
    model = type(admin)
    return db.query(model).filter(model.id == admin.id).populate_existing().with_for_update().one()


def first_codes(db: Session, principal_name: str, admin: Any, had: Factors) -> List[str]:
    """Recovery codes with the first second factor; with a further one the old
    ones go on, and none are shown. The caller commits."""
    if had.any and recovery_codes.remaining(db, principal_name, admin.id):
        return []
    return recovery_codes.issue(db, principal_name, admin.id)


def remove_app(admin: Any) -> None:
    admin.totp_secret = None
    admin.totp_enabled = False
    admin.totp_verified_at = None


def remove_passkeys(db: Session, principal_name: str, admin_id: Any) -> int:
    return (
        db.query(AdminPasskey)
        .filter(AdminPasskey.principal == principal_name, AdminPasskey.admin_id == str(admin_id))
        .delete(synchronize_session=False)
    )


def remove_all(db: Session, principal_name: str, admin: Any) -> None:
    """Take every second factor off an account: the app, the passkeys and the
    recovery codes. The caller commits."""
    remove_app(admin)
    remove_passkeys(db, principal_name, admin.id)
    recovery_codes.revoke_all(db, principal_name, admin.id)
