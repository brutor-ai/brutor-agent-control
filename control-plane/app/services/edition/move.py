# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The move from the Community Edition to the Enterprise Edition keeps the
release.

One schema serves both editions, so the Enterprise Edition starts on a
database the Community Edition has run: that is the upgrade from one edition
to the other. It is made at one release: the Enterprise Edition of the
version the Community Edition last ran. A move and a version upgrade at once
would leave nothing to verify the move against (the inventory before it is
of another release), and a refused move after the migrations of a newer
release would leave the Community Edition unable to start on its own
database.

So, at start, inside the lock `init_database` holds and BEFORE the
migrations, an **Enterprise** composition reads two rows:

* the edition marker (`edition_marker`, `guard.py`): a row means the
  Enterprise Edition has run here already, and the start is an Enterprise
  start like any other (a version upgrade migrates as usual);
* the schema version (`schema_version`): the version that last ran here.

No marker and a recorded version that is not this process's: the start is
refused (`EditionMoveRefusal`), and nothing is changed, not even the schema.
An empty database, or a schema whose first start never recorded a version,
is no move. A **Community** composition is not checked here (its own check
is `guard.py`).

It fails closed: when the two rows cannot be read on a database that has a
schema, the start is refused. The refusal names versions and the class of an
error, never a statement or a row.

`python enterprise/main.py edition-upgrade preflight` (`upgrade.py`) runs the
same check without starting anything.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Optional, Tuple

from sqlalchemy import inspect, text
from sqlalchemy.engine import Connection, Engine

from app.composition.edition import ENTERPRISE, composed_enterprise_features, edition_of
from app.core.logging_system import BrutorLogger
from app.env_vars import BRUTOR_VERSION

logger = BrutorLogger("edition")

#: Where the move is described, for the operator who is refused.
GUIDE = "https://docs.brutor.ai/installation/upgrades/#community-to-enterprise"

_VERSION_SQL = "SELECT app_version FROM schema_version WHERE id = 1"
_MARKER_SQL = "SELECT count(*) FROM edition_marker"


@dataclass(frozen=True)
class Move:
    """A first Enterprise start on a database the Community Edition ran."""

    from_version: str
    to_version: str


class EditionMoveRefusal(RuntimeError):
    """The Enterprise Edition will not start on this Community database."""

    def __init__(self, from_version: Optional[str], to_version: str, undecided: Optional[str] = None):
        self.from_version = from_version
        self.to_version = to_version
        self.undecided = undecided
        super().__init__(refusal_message(from_version, to_version, undecided))


def refusal_message(from_version: Optional[str], to_version: str, undecided: Optional[str] = None) -> str:
    lines = ["The Enterprise Edition does not start on this database."]
    if undecided is not None:
        lines += [
            "Whether the Community Edition last ran it at this release could not be decided: the edition "
            f"marker and the schema version could not be read ({undecided}), and the Enterprise Edition does "
            "not start on a Community database when it cannot decide.",
            "Nothing was changed: no migration ran.",
        ]
    else:
        lines += [
            f"This database was last run by the Community Edition {from_version}, and this is the "
            f"Enterprise Edition {to_version}. A move to the Enterprise Edition keeps the release: the "
            "Enterprise Edition starts on a database of the Community Edition of its own version only.",
            "Nothing was changed: no migration ran.",
            "Two ways forward:",
            f"  1. Start the Enterprise Edition {from_version} on this database (the release the Community "
            f"Edition runs), then upgrade the Enterprise Edition to {to_version} as usual.",
            f"  2. Upgrade the Community Edition to {to_version} first, then start the Enterprise Edition "
            f"{to_version} on this database.",
        ]
    lines.append(f"The move, step by step: {GUIDE}")
    return "\n".join(lines)


def _read_versions(conn: Connection) -> Tuple[bool, Optional[str]]:
    """(has the Enterprise Edition run here, the version that last ran)."""
    marker = conn.execute(text(_MARKER_SQL)).scalar()
    version = conn.execute(text(_VERSION_SQL)).scalar()
    if isinstance(marker, bool) or not isinstance(marker, int) or marker < 0:
        raise ValueError("the marker check did not answer a count")
    if version is not None and not isinstance(version, str):
        raise ValueError("the schema version is not text")
    return marker > 0, version


def check_edition_move(conn: Connection, enterprise_features: Iterable[str], version: str) -> Optional[Move]:
    """The move this start is, or None when it is none.

    Raises `EditionMoveRefusal` for an Enterprise start on a database the
    Community Edition last ran at another version, or that it cannot read.
    Writes nothing.
    """
    if edition_of(enterprise_features) != ENTERPRISE:
        return None
    tables = set(inspect(conn).get_table_names())
    if "schema_version" not in tables:
        # No schema yet: a new installation, not a move.
        return None
    try:
        enterprise_ran, last_version = _read_versions(conn)
    except Exception as error:  # noqa: BLE001 - fail closed, whatever went wrong
        raise EditionMoveRefusal(None, version, undecided=type(error).__name__) from None
    if enterprise_ran or last_version is None:
        return None
    if last_version != version:
        raise EditionMoveRefusal(last_version, version)
    return Move(from_version=last_version, to_version=version)


def check_edition_move_at_start(engine: Engine, enterprise_features: Optional[Iterable[str]] = None) -> Optional[Move]:
    """`check_edition_move` for `init_database`, before the migrations."""
    if enterprise_features is None:
        enterprise_features = composed_enterprise_features()
    version = BRUTOR_VERSION.require()
    with engine.connect() as conn:
        try:
            found = check_edition_move(conn, enterprise_features, version)
        except EditionMoveRefusal as refusal:
            logger.error(
                "Edition move refused the start",
                context={"from_version": refusal.from_version, "to_version": refusal.to_version,
                         "not_checked": refusal.undecided},
                exc_info=False,
            )
            raise
    if found is not None:
        logger.info(f"Edition move: the Community Edition {found.from_version} database moves to the Enterprise "
                    f"Edition {found.to_version}")
    return found
