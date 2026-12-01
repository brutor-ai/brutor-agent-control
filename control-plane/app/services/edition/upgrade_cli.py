# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
`edition-upgrade`: the move from the Community Edition to the Enterprise
Edition, verified (`upgrade.py`).

    <entry> edition-upgrade inventory [--out FILE]
    <entry> edition-upgrade verify --against FILE|- [--out FILE]
    <entry> edition-upgrade preflight

`inventory` in the Community Edition before the move; `preflight` and
`verify` in the Enterprise Edition (`python enterprise/main.py`, whose
licence is verified before any command runs). The Enterprise start scripts
of the Compose package run all three (`docker-start.sh --upgrade-from`).

Standard output is the JSON document (the inventory, the preflight, the
verification); each problem or failed check is also one line on standard
error. Exit status: 0 everything verified; 1 a check failed (`verify`), or
the installation does not verify before the move (`inventory`, which still
writes the inventory); 2 refused (another release, a file that is no
inventory, `preflight` in the Community Edition).

`verify --against -` reads the inventory from standard input: the start
scripts pass the backup's file that way, so the file (0600, the operator's)
never has to be readable by the container's user and no copy of it is left
in the container.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Iterable, List, Optional

COMMAND = "edition-upgrade"


def _write(document: Any, out: Optional[str]) -> None:
    text = json.dumps(document, indent=2, sort_keys=True, default=str) + "\n"
    if out:
        with open(out, "w", encoding="utf-8") as handle:
            handle.write(text)
    else:
        sys.stdout.write(text)


def _say(line: str) -> None:
    sys.stderr.write(line + "\n")


def main(arguments: List[str], engine: Any = None, enterprise_features: Optional[Iterable[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog=COMMAND, description="The move from the Community Edition to the Enterprise Edition, verified."
    )
    sub = parser.add_subparsers(dest="action", required=True)
    inventory = sub.add_parser("inventory", help="what the installation holds now, and whether it verifies")
    inventory.add_argument("--out", metavar="FILE", help="write the inventory here instead of standard output")
    verify = sub.add_parser("verify", help="compare the installation with an inventory taken before the move")
    verify.add_argument("--against", required=True, metavar="FILE", help="the inventory taken before the move (- for standard input)")
    verify.add_argument("--out", metavar="FILE", help="write the report here instead of standard output")
    sub.add_parser("preflight", help="whether this Enterprise Edition may start on this database")
    options = parser.parse_args(arguments)

    from app.composition.edition import ENTERPRISE, composed_enterprise_features, edition_of
    from app.services.edition import upgrade
    from app.services.edition.move import EditionMoveRefusal

    features = frozenset(composed_enterprise_features() if enterprise_features is None else enterprise_features)
    enterprise = edition_of(features) == ENTERPRISE

    if options.action == "preflight" and not enterprise:
        _say(f"{COMMAND} preflight: the preflight is the Enterprise Edition's: run it with the Enterprise "
             "Edition's control plane (python enterprise/main.py), on the database it is to start on.")
        return 2

    if options.action == "verify":
        source = "standard input" if options.against == "-" else options.against
        try:
            if options.against == "-":
                before = json.load(sys.stdin)
            else:
                with open(options.against, encoding="utf-8") as handle:
                    before = json.load(handle)
        except (OSError, ValueError) as error:
            _say(f"{COMMAND} verify: {source} cannot be read as JSON ({type(error).__name__})")
            return 2
        if not isinstance(before, dict) or before.get("format") != upgrade.FORMAT:
            _say(f"{COMMAND} verify: {source} is not an inventory of this command ({upgrade.FORMAT})")
            return 2

    if engine is None:
        from app.database import engine as database_engine

        engine = database_engine

    if options.action == "preflight":
        from app.env_vars import BRUTOR_VERSION

        try:
            found = upgrade.preflight(engine, features, BRUTOR_VERSION.require())
        except EditionMoveRefusal as refusal:
            _write({"ok": False, "from_version": refusal.from_version, "to_version": refusal.to_version}, None)
            _say(str(refusal))
            return 2
        _write(found, None)
        _say(f"{COMMAND} preflight: {found['detail']}")
        return 0

    verifier = upgrade.Verifier.of_the_core()
    if options.action == "inventory":
        found = upgrade.inventory(engine, verifier)
        _write(found, options.out)
        problems = upgrade.problems_of(found)
        for problem in problems:
            _say(f"does not verify: {problem}")
        tables = sum(t["rows"] for t in found["tables"].values())
        _say(f"{COMMAND} inventory: release {found['release']['version']}, {tables} carried row(s), "
             f"{len(found['audit_chains'])} audit chain(s), {len(found['evidence_logs'])} evidence log(s), "
             f"{sum(k.get('opened', 0) for k in found['keyring'].values())} sealed value(s); "
             + ("everything verifies" if not problems else f"{len(problems)} problem(s)"))
        return 1 if problems else 0

    result = upgrade.verify(engine, verifier, before, expect_enterprise=enterprise)
    _write(result.to_dict(), options.out)
    for check in result.checks:
        _say(f"{'ok  ' if check.ok else 'FAIL'} {check.name}: {check.detail}")
    _say(f"{COMMAND} verify: " + ("everything the installation held before the move is there and verifies"
                                  if result.ok else f"{sum(not c.ok for c in result.checks)} check(s) failed"))
    return 0 if result.ok else 1
