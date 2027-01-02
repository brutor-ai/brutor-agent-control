# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The command line of the control plane.

    <entry> [options]        run the server (development: uvicorn)
    <entry> init             create the schema and seed a first install
    <entry> edition-reset    delete the Enterprise Edition's data
    <entry> edition-upgrade (inventory | verify --against FILE|- | preflight)
                             the move to the Enterprise Edition, verified: the
                             inventory before it, the comparison after it
    <entry> admin-2fa-reset  break glass: remove an administrator's second factor
                             (USERNAME --reason TEXT --witness NAME)
    <entry> automation-token NAME --reason TEXT
                             a short-lived admin API token for a script on this host
    <entry> rotate-token-keys (--tenant ID ... | --all)
                             rotate the keys that sign Brutor tokens, and retire
                             the retiring keys whose window has passed
    <entry> keyring (status | stage | activate | retire --kid KID | reencrypt | verify |
                     rewrap --new-master-key-file PATH)
                             the installation keyring: its status and rotation
    <entry> --print-env      print every environment variable of the edition as JSON

`<entry>` is `python main.py` in a source tree or the console script
`brutor-agent-control-plane` of the installed Community package; both call
`main()` here. The Enterprise Edition's entry points
(`python enterprise/main.py`, `brutor-agent-control-plane-enterprise`) call
`brutor_enterprise.cli.main()`, which makes the process the Enterprise
Edition and then hands over to `dispatch()` here: one command line, two
editions, and the edition is the application factory that was handed over.

`edition-reset` lives here, in the Community package, because the operator
who needs it holds the Community Edition: it empties the Enterprise-only
tables of a database Enterprise has used so that Community starts on it. It
needs nothing of the Enterprise package (the list of those tables is
`app/composition/edition.py`). The Enterprise entry points offer it too, by
the same code.

This module imports nothing of the application at import time: the `.env`
file has to be loaded first (`app.database` reads `DATABASE_URL` when it is
imported).
"""

from __future__ import annotations

import sys
from typing import Any


def load_environment() -> None:
    """Load `.env`: the one in or above the working directory, else the one
    in or above the source tree."""
    from app import env_registry

    env_registry.load_dotenv_file()


def print_environment_registry(enterprise: bool) -> None:
    """`--print-env`: print the registry of the edition as JSON and exit.
    Nothing of the environment is read for it."""
    from app import env_registry, env_vars  # noqa: F401 - the table registers itself

    if env_registry.print_requested():
        sys.stdout.write(env_registry.REGISTRY.view(enterprise).json_text())
        sys.exit(0)


def check_environment(enterprise: bool) -> None:
    """Refuse the environment (exit status 1, one line per name, never a
    value) for a name this edition no longer reads or a value that is not
    of its variable's type. Called after `.env` is loaded and before
    anything else reads configuration or connects."""
    from app import env_registry, env_vars  # noqa: F401 - the table registers itself

    env_registry.refuse_or_exit(enterprise, missing=False)


def require_environment() -> None:
    """For a command that runs or installs the control plane: refuse it
    (exit status 1) when a required variable is not set. `edition-reset`,
    `admin-2fa-reset`, `automation-token` and `--help` serve nothing and ask for nothing here.

    The required variables of the Enterprise Edition are its own to ask
    for: its licence check, which runs before this, says more than a line
    here would."""
    from app import env_registry

    arguments = sys.argv[1:]
    if arguments[:1] in (["edition-reset"], ["admin-2fa-reset"], ["automation-token"]) or "--help" in arguments or "--show-config" in arguments:
        return
    enterprise = env_registry.REGISTRY.holds_enterprise_variables()
    view = env_registry.REGISTRY.view(enterprise)
    env_registry.refuse_or_exit(
        enterprise,
        missing=True,
        reported_elsewhere=[var for var in view.vars if var.edition == env_registry.ENTERPRISE],
    )


def prepare() -> Any:
    """Make this process the Community Edition: load the environment and
    hand the Community application factory to the launcher. Returns the
    launcher module."""
    print_environment_registry(enterprise=False)
    load_environment()
    check_environment(enterprise=False)
    from app import launcher
    from app.app import create_app

    launcher.launch(launcher.Edition(create_app=create_app))
    return launcher


def rotate_token_keys(arguments: list) -> int:
    """`rotate-token-keys`: rotate the named tenants' (or every tenant's)
    Brutor token signing key, one transaction per tenant. Prints the key ids
    (public), never a key. Returns the exit status."""
    import argparse

    parser = argparse.ArgumentParser(
        prog="rotate-token-keys",
        description=(
            "Rotate the keys that sign Brutor tokens: the active key becomes retiring "
            "(it still verifies for 20 minutes) and a new active key signs; retiring "
            "keys past their window become retired."
        ),
    )
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--tenant", action="append", metavar="ID", help="a tenant to rotate (repeatable)")
    which.add_argument("--all", action="store_true", help="every tenant")
    options = parser.parse_args(arguments)

    from app.database import SessionLocal
    from app.services import brutor_token_keys

    db = SessionLocal()
    try:
        known = brutor_token_keys.all_tenant_ids(db)
        tenants = known if options.all else list(dict.fromkeys(options.tenant))
        unknown = [tenant for tenant in tenants if tenant not in known]
        if unknown:
            sys.stderr.write(f"rotate-token-keys: no such tenant: {', '.join(unknown)}\n")
            return 1
        for result in brutor_token_keys.rotate(db, tenants):
            sys.stdout.write(
                f"{result.tenant_id}: active {result.new_kid}"
                + (f", retiring {result.retiring_kid}" if result.retiring_kid else "")
                + (f", retired {len(result.retired_kids)}" if result.retired_kids else "")
                + "\n"
            )
        return 0
    finally:
        db.close()


def dispatch() -> None:
    """Run the command named on the command line, in the edition the entry
    point has launched."""
    from app import launcher

    require_environment()
    if len(sys.argv) > 1 and sys.argv[1] == 'init':
        # Remove 'init' from argv and call init command
        sys.argv.pop(1)
        launcher.init()
    elif len(sys.argv) > 1 and sys.argv[1] == 'edition-reset':
        # The operator command that deletes the Enterprise
        # Edition's data (a dry run unless confirmed on the command line).
        # Reached by its name here and by nothing else.
        sys.argv.pop(1)
        from app.services.edition.cli import edition_reset

        edition_reset()
    elif len(sys.argv) > 1 and sys.argv[1] == 'admin-2fa-reset':
        # The operator's break-glass reset of an administrator's second
        # factor: for the installation where no second administrator is
        # left to approve one in the console.
        sys.argv.pop(1)
        from app.services.mfa import break_glass

        break_glass.admin_2fa_reset()
    elif len(sys.argv) > 1 and sys.argv[1] == 'automation-token':
        # A script's way in, where administrators have a second factor.
        sys.argv.pop(1)
        from app.services.automation_token import automation_token

        automation_token()
    elif len(sys.argv) > 1 and sys.argv[1] == 'rotate-token-keys':
        sys.exit(rotate_token_keys(sys.argv[2:]))
    elif len(sys.argv) > 1 and sys.argv[1] == 'edition-upgrade':
        from app.services.edition import upgrade_cli

        sys.exit(upgrade_cli.main(sys.argv[2:]))
    elif len(sys.argv) > 1 and sys.argv[1] == 'keyring':
        from app.services.keyring import cli as keyring_cli

        sys.exit(keyring_cli.main(sys.argv[2:]))
    else:
        # Default to run command
        launcher.run()


def main() -> None:
    """The Community Edition's command line."""
    prepare()
    dispatch()
