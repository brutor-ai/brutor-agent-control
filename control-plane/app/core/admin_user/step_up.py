# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Step-up on decisions

A decision is human oversight: approving or rejecting a held tool call,
approving, rejecting or promoting an AI System's contract. A coding agent runs
as the same operating-system user as the person and can read the person's
keychain, so it can present the person's CLI session. It does not have the
person's authenticator.

So a decision made with a session whose kind asks for it
(`SessionKindSpec.step_up_for_decisions`: the `cli` kind) carries a fresh
second-factor code when the person has one enrolled:

    X-Brutor-Step-Up: totp=123456

* A person whose only second factor is a passkey has no code to send, and a
  terminal has no passkey: `403 step_up_in_console`, the decision is made in the
  Admin Console. (Never "has no code, so needs none".) The same where
  administrators use passkeys only.
* Missing or not of that form: `428 step_up_required` (nothing is decided).
* Checked as the sign-in's code step checks it: the code's time step must be
  later than the last one the account used (`totp_last_step`, RFC 6238
  §5.2), so a code seen once (at sign-in, or at another decision) is never
  accepted again; limited per account and address as that step is
  (`admin_second_step`, one budget for both); a wrong code counts toward the
  account's proof of work and is audited. `401 step_up_failed`.
* A session of another kind (the Admin Console's) is unchanged: the header is
  not read and no code is spent.
* Never possible for automation: a decision is a person's, and a principal
  that is not a person's session is refused here (`403
  decision_needs_a_person`) whatever permissions it claims.

What was checked is recorded on the decision's audit row and, for a tool
approval, on the decision row the core writes (`StepUp.record`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Dict, Optional

from fastapi import Depends, Request
from sqlalchemy.orm import Session

from app.core import audit_attribution
from app.core.admin_user import lockout
from app.core.admin_user.dependencies import get_audit_logger, get_current_admin
from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger
from app.core.admin_user.session_kinds import spec_of
from app.core.refusal import Refusal
from app.database import get_db

#: The header a decision's second factor travels in.
STEP_UP_HEADER = "X-Brutor-Step-Up"

#: The one method: a TOTP code of the person's authenticator.
TOTP = "totp"
METHODS = (TOTP,)

#: What a decision's record says of its step-up.
CHECKED = "totp"
NOT_ENROLLED = "not_enrolled"
NOT_REQUIRED = "not_required"

_HEADER = re.compile(r"^totp=(\d{6})$")

#: The OpenAPI answers a decision route adds.
RESPONSES = {
    428: {
        "description": (
            "`step_up_required`: the decision is made with a CLI session and the person has a second "
            f"factor: send `{STEP_UP_HEADER}: totp=<code>` with a code not used before"
        )
    },
    403: {"description": "`step_up_in_console`: the person has a passkey and no app to send a code of; or no permission"},
    401: {"description": "`step_up_failed`: the code is wrong or was used already; or no session"},
}


@dataclass(frozen=True)
class StepUp:
    """What a decision's credential proved beyond the session."""

    session_kind: Optional[str]
    channel: str
    outcome: str

    def record(self) -> Dict[str, Any]:
        """For the audit row's details and the decision row."""
        return {"session_kind": self.session_kind, "channel": self.channel, "step_up": self.outcome}


def _code(request: Request) -> Optional[str]:
    raw = request.headers.get(STEP_UP_HEADER)
    if raw is None:
        return None
    match = _HEADER.match(raw.strip())
    return match.group(1) if match else None


def require_step_up(decision: str):
    """The dependency of a decision route (`decision`, e.g.
    `tool_approval.approve`): the `StepUp` the request proved, or a
    refusal. Declare it after the route's permission."""
    from app.composition.principals import HUMAN_SESSION, PRINCIPALS

    def dependency(
        request: Request,
        admin_and_type: tuple = Depends(get_current_admin),
        audit: UnifiedAdminAuditLogger = Depends(get_audit_logger),
        db: Session = Depends(get_db),
    ) -> StepUp:
        admin, admin_type = admin_and_type
        principal = PRINCIPALS.get(admin_type)
        if principal is None or principal.credential_class != HUMAN_SESSION:
            raise Refusal(
                403, "decision_needs_a_person",
                "A decision is a person's: automation never decides an approval or a contract.",
            )
        kind = getattr(request.state, "session_kind", None)
        channel = audit_attribution.current_channel()
        spec = spec_of(kind)
        if spec is None or not spec.step_up_for_decisions:
            return StepUp(session_kind=kind, channel=channel, outcome=NOT_REQUIRED)

        from app.services.mfa import factors

        had = factors.of(db, principal.name, admin)
        if not had.any:
            return StepUp(session_kind=kind, channel=channel, outcome=NOT_ENROLLED)
        if not had.app or factors.rule_of(db, principal, admin).passkeys_only:
            raise Refusal(
                403, "step_up_in_console",
                "A decision made from the CLI needs a code of an authenticator app, and you sign in with a passkey: "
                "decide in the Admin Console.",
            )

        code = _code(request)
        if code is None:
            raise Refusal(
                428, "step_up_required",
                f"A decision made from the CLI needs a fresh code from your authenticator: send "
                f"{STEP_UP_HEADER}: totp=<code>.",
                header=STEP_UP_HEADER, methods=list(METHODS),
            )

        from app.middleware import rate_limit
        from app.middleware.trusted_proxies import client_ip
        from app.services.mfa.totp_service import verify_sealed_totp_code

        rate_limit.enforce(request, "admin_second_step", account=f"{principal.name}:{admin.id}")
        if verify_sealed_totp_code(admin, code, db):
            # The code's time step is spent now, whatever the decision's
            # outcome: a refused decision does not hand it back.
            db.commit()
            return StepUp(session_kind=kind, channel=channel, outcome=CHECKED)

        failures = lockout.count_failure(admin, db)
        lockout.guard_of(request.app).failed(
            lockout.account_name(principal.name, getattr(admin, "tenant_id", None), admin.username),
            client_ip(request),
        )
        audit.log(
            action=f"{decision}.step_up_failed",
            db=db,
            admin=admin,
            admin_type=admin_type,
            tenant_id=getattr(admin, "tenant_id", None),
            success=False,
            resource_type="step_up",
            resource_id=str(admin.id),
            details={"decision": decision, "session_kind": kind, "failed_attempts": failures},
            ip_address=client_ip(request),
            request_method=request.method,
            request_path=str(request.url.path),
        )
        raise Refusal(
            401, "step_up_failed",
            "The code is wrong or was used already: wait for the next code of your authenticator.",
        )

    dependency.step_up_decision = decision  # type: ignore[attr-defined]
    return dependency


__all__ = [
    "CHECKED",
    "METHODS",
    "NOT_ENROLLED",
    "NOT_REQUIRED",
    "RESPONSES",
    "STEP_UP_HEADER",
    "StepUp",
    "require_step_up",
]
