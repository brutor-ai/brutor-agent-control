# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`python main.py admin-2fa-reset USERNAME [--tenant ID] --reason TEXT --witness NAME`:
the operator's break-glass reset of an administrator's second factor.

For the installation where nobody is left who could approve a reset in the
console (`/v1/admin/mfa-resets`): the only administrator lost the
authenticator app and the recovery codes, or every other administrator is
gone. It needs a shell on the control plane's host and its database: the
operator's access, not an administrator's.

The Enterprise Edition's form of the command also resets a platform-wide
administrator (`brutor_enterprise/multi_tenant/cli.py`).

What it does, in one transaction:

* removes the authenticator app, the passkeys and every recovery code and ends the administrator's
  sessions (the password is unchanged);
* writes the record of it in `admin_mfa_resets` (`via` = `break_glass`): the
  operator (the account and host the command runs as), the WITNESS, a second
  person named on the command line who watched it being done, and the
  reason;
* writes an audit row in the administrator's own audit trail naming both.

With `--end-passkeys-only` it also lets the tenant's administrators use
authenticator apps again: for a console whose address has no passkeys any more
(it lost its certificate, or its name).

Then it tells the administrator by e-mail. It prints no secret.

Exit status: 0 when the second factor is removed; 2 when there is no such
administrator, the administrator has no second factor, or the request is
malformed; 1 when it failed (nothing was changed).
"""

from __future__ import annotations

import getpass
import socket
import sys
import uuid
from datetime import datetime, timezone
from typing import Optional

import click



def _engine():
    from app.database import engine

    return engine


def _operator() -> str:
    """The account and host the command runs as."""
    try:
        return f"{getpass.getuser()}@{socket.gethostname()}"
    except Exception:  # noqa: BLE001 - no user database in some containers
        return "unknown"

COMMAND = "admin-2fa-reset"
AUDIT_ACTION = "admin_mfa_reset_break_glass"


class _Logger:
    """What a principal's `audit_entry` logs a skipped row to."""

    def warning(self, message, context=None):
        click.echo(f"warning: {message} {context or ''}")


@click.command(name=COMMAND)
@click.argument("username")
@click.option("--tenant", default="default", show_default=True, metavar="ID", help="The tenant the administrator belongs to.")
@click.option("--reason", required=True, help="Why, and how the administrator's identity was checked (at least 10 characters).")
@click.option("--witness", required=True, help="The second person who watched the reset being done (recorded).")
@click.option("--end-passkeys-only", is_flag=True, help="Also let the tenant's administrators use authenticator apps again.")
def admin_2fa_reset(username: str, tenant: str, reason: str, witness: str, end_passkeys_only: bool = False) -> None:
    """Break glass: remove the second factor of the administrator USERNAME."""
    from app.composition.principals import PRINCIPALS
    from app.database.models.admin import TenantAdmin

    break_glass(PRINCIPALS.get("tenant"), TenantAdmin, username, tenant, reason, witness, end_passkeys_only)


def break_glass(
    spec, model, name: str, tenant_id: Optional[str], reason: str, witness: str, end_passkeys_only: bool = False
) -> None:
    """Reset the second factor of `model`'s administrator `name` (of
    `tenant_id`, or of none) for principal `spec`; see the module docstring."""
    if len(reason.strip()) < 10:
        click.echo("--reason must say why, in at least 10 characters.")
        sys.exit(2)
    operator = _operator()
    if not witness.strip() or witness.strip().lower() == operator.split("@")[0].lower():
        click.echo("--witness must name a second person, not the operator.")
        sys.exit(2)
    where = "" if tenant_id is None else f" of tenant '{tenant_id}'"

    from sqlalchemy.orm import Session

    from app.api.v1.endpoints.admin.mfa_resets import complete_reset
    from app.database.models.admin_mfa import RESET_PENDING, VIA_BREAK_GLASS, AdminMfaReset
    from app.database.models.tenant import Tenant
    from app.database.names import same_name
    from app.services.mfa import factors

    engine = _engine()
    click.echo(f"Database: {engine.url.render_as_string(hide_password=True)}")
    try:
        with Session(bind=engine, autoflush=False, expire_on_commit=False) as db:
            query = db.query(model).filter(same_name(model.username, name))
            if tenant_id is not None:
                query = query.filter(model.tenant_id == tenant_id)
            row = query.first()
            if row is None:
                click.echo(f"No administrator '{name}'{where}. Nothing was changed.")
                sys.exit(2)
            tenant_row = db.get(Tenant, tenant_id) if tenant_id is not None and end_passkeys_only else None
            ends_rule = tenant_row is not None and tenant_row.passkeys_only_app_until is not None
            if not factors.of(db, spec.name, row).any and not ends_rule:
                click.echo(f"Administrator '{row.username}'{where} has no second factor. Nothing was changed.")
                sys.exit(2)

            now = datetime.now(timezone.utc)
            # Any request waiting in the console is superseded by this one.
            db.query(AdminMfaReset).filter(
                AdminMfaReset.principal == spec.name,
                AdminMfaReset.target_admin_id == row.id,
                AdminMfaReset.status == RESET_PENDING,
            ).update({"status": "cancelled", "cancelled_by_name": operator, "cancelled_at": now})
            reset = AdminMfaReset(
                id=str(uuid.uuid4()),
                principal=spec.name,
                target_admin_id=row.id,
                target_username=row.username,
                tenant_id=tenant_id,
                reason=reason.strip(),
                via=VIA_BREAK_GLASS,
                status=RESET_PENDING,
                requested_by_principal=None,
                requested_by_id=None,
                requested_by_name=operator,
                requested_at=now,
                expires_at=now,
                approved_by_name=witness.strip(),
            )
            db.add(reset)
            ended = complete_reset(db, reset, row, now)
            if ends_rule:
                tenant_row.passkeys_only_app_until = None
            audit_id = str(uuid.uuid4())
            entry = spec.audit_entry(
                db, _Logger(), admin=None, admin_id=None, tenant_id=tenant_id, affected_tenant_id=tenant_id,
                id=audit_id, action=AUDIT_ACTION, resource_type="admin_user", resource_id=row.id,
                request_method="CLI", request_path=COMMAND, success=True, timestamp=now,
                details={
                    "reset_id": reset.id, "operator": operator, "witness": witness.strip(),
                    "reason": reset.reason, "username": row.username, "sessions_ended": ended,
                    "passkeys_only_ended": ends_rule,
                },
            ) if spec.audit_entry else None
            if entry is None:
                click.echo("FAILED: the audit record could not be written. Nothing was changed.")
                sys.exit(1)
            db.add(entry)
            db.commit()
    except SystemExit:
        raise
    except Exception as error:  # noqa: BLE001 - report it and leave with an error
        click.echo(f"FAILED: {type(error).__name__}. Nothing was changed.")
        sys.exit(1)

    click.echo(f"RESET the second factor of administrator '{row.username}'{where}.")
    click.echo(f"Recovery codes removed; {ended} session(s) ended. The password is unchanged.")
    if ends_rule:
        click.echo("The tenant's administrators may use authenticator apps again (passkeys only is off).")
    click.echo(f"Recorded as reset {reset.id} (operator {operator}, witness {witness.strip()}) and audit record {audit_id}.")

    from app.services.mfa import notify

    if not notify.send(row, "2fa_reset"):
        click.echo("Note: the administrator could not be told by e-mail (see the log).")
