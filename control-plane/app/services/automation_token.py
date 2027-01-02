# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`python main.py automation-token NAME --reason TEXT [--minutes N] [--tenant ID] [--permission P ...]`:
a token of the admin API for a script, from the operator's shell.

A script cannot sign in as an administrator: administrators have a second
factor, and a person holds it. A service account is what a script uses, and an
administrator makes one in the Admin Console. This command is for the script
that runs before any administrator has signed in, or beside them on the same
host: the package's own set-up steps, a smoke test, continuous integration. It
needs a shell on the control plane's host and its database: the operator's
access, which could change every row already.

What it makes is an ordinary service account, seen and revoked in the console:

* account NAME, made if it is not there. One that somebody made in the console
  is never used: their account is not this command's to widen;
* one token of it, which ends after `--minutes` (15 when not given, a day at
  most);
* never a permission a service account cannot hold (it decides nothing,
  and manages no administrator, role, second factor or service account);
* rows in the tenant's audit trail that name the operator and the reason.

Prints the token on a line of its own and nothing else to standard output.
Exit status: 0; 2 when the request is malformed or refused (nothing was
changed); 1 when it failed.
"""

from __future__ import annotations

import re
import secrets
import sys
import uuid
from datetime import datetime, timedelta, timezone
from typing import Tuple

import click

COMMAND = "automation-token"
MOST_MINUTES = 24 * 60
#: `created_by` of the accounts this command made.
MADE_BY = f"operator ({COMMAND})"
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{2,99}")


def _refuse(why: str) -> None:
    click.echo(f"{why} Nothing was changed.", err=True)
    sys.exit(2)


@click.command(name=COMMAND)
@click.argument("name")
@click.option("--reason", required=True, help="What the token is for (at least 10 characters; recorded).")
@click.option("--minutes", type=click.IntRange(1, MOST_MINUTES), default=15, show_default=True, help="When it ends.")
@click.option("--tenant", default="default", show_default=True, metavar="ID", help="The tenant it acts in.")
@click.option("--permission", "wanted", multiple=True, metavar="PERMISSION",
              help="One it may use (repeatable). None given: every permission a service account can hold.")
def automation_token(name: str, reason: str, minutes: int, tenant: str, wanted: Tuple[str, ...]) -> None:
    """Issue a short-lived admin API token for a script, as the service account NAME."""
    if not _NAME.fullmatch(name):
        _refuse("NAME has 3 to 100 letters, digits, dots, dashes or underscores.")
    if len(reason.strip()) < 10:
        _refuse("--reason must say what the token is for, in at least 10 characters.")

    from app.services.mfa.policy import always_required

    if always_required():
        # An installation run for customers: what acts in a customer's tenant
        # is the customer's own to make, or needs its support access.
        _refuse("Here every tenant is a customer's, and makes its own service accounts.")

    from sqlalchemy.orm import Session

    from app.composition.permissions import PERMISSIONS
    from app.composition.principals import PRINCIPALS
    from app.core.admin_user.service_account_principal import NOT_GRANTABLE, sha256_hex
    from app.database.models.service_account import TOKEN_PREFIX, ServiceAccount, ServiceAccountToken
    from app.database.models.tenant import Tenant
    from app.database.names import same_name
    from app.services.mfa.break_glass import _engine, _Logger, _operator

    grantable = sorted(set(PERMISSIONS.values()) - NOT_GRANTABLE)
    wrong = sorted(set(wanted) - set(grantable))
    if wrong:
        _refuse(f"Not a permission a service account can hold: {', '.join(wrong)}.")
    permissions, operator, now = sorted(set(wanted)) or grantable, _operator(), datetime.now(timezone.utc)
    try:
        with Session(bind=_engine(), autoflush=False, expire_on_commit=False) as db:
            if db.get(Tenant, tenant) is None:
                _refuse(f"No tenant '{tenant}'.")
            account = db.query(ServiceAccount).filter(
                ServiceAccount.tenant_id == tenant, same_name(ServiceAccount.name, name)).with_for_update().first()
            if account is not None and account.created_by != MADE_BY:
                _refuse(f"An administrator made the service account '{account.name}'. Choose another name.")
            if account is not None and not account.is_active:
                _refuse(f"The service account '{account.name}' was deactivated.")
            if account is None:
                account = ServiceAccount(id=f"sa-{uuid.uuid4()}", tenant_id=tenant, name=name, is_active=True, created_by=MADE_BY,
                                         description="Made on the server for a script. Its tokens are short-lived.", permissions=permissions)
                db.add(account)
            # As this call asks; its earlier tokens carry their own.
            account.permissions = sorted({*account.permissions, *permissions})
            db.flush()
            token = TOKEN_PREFIX + secrets.token_urlsafe(32)
            issued = ServiceAccountToken(
                id=str(uuid.uuid4()), service_account_id=account.id, tenant_id=tenant, name=reason.strip()[:100],
                token_prefix=token[:12], token_sha256=sha256_hex(token), permissions=permissions,
                expires_at=now + timedelta(minutes=minutes), created_by=MADE_BY, created_at=now)
            db.add(issued)
            principal = PRINCIPALS.get("tenant")
            assert principal is not None and principal.audit_entry is not None
            entry = principal.audit_entry(
                db, _Logger(), admin=None, admin_id=None, tenant_id=tenant, affected_tenant_id=tenant,
                id=str(uuid.uuid4()), action="service_account_token_issued_by_operator", resource_type="service_account_token",
                resource_id=issued.id, request_method="CLI", request_path=COMMAND, success=True, timestamp=now,
                details={"operator": operator, "reason": reason.strip(), "account_id": account.id, "account_name": account.name,
                         "prefix": issued.token_prefix, "minutes": minutes, "permissions": len(permissions)})
            if entry is None:
                click.echo("FAILED: the audit record could not be written. Nothing was changed.", err=True)
                sys.exit(1)
            db.add(entry)
            db.commit()
    except SystemExit:
        raise
    except Exception as error:  # noqa: BLE001 - report it and leave with an error
        click.echo(f"FAILED: {type(error).__name__}. Nothing was changed.", err=True)
        sys.exit(1)
    click.echo(token)
