# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The re-encryption job: move every stored value that is not under the
encrypting key version to it, in every sealed column of the schema
(`columns.py`).

A pass walks a column in key order, a page at a time. A value already under
the encrypting version is left alone; any other is opened and sealed again
for the same row (its table, column, key and tenant: `columns.py`) and, in
a JSON or YAML document, the same place (its JSON Pointer: `places.py`), and
written back only if the row still holds the value that was read
(compare and set, each row in its own statement). So a pass:

* can run beside the writers, and beside another pass: a row that changed
  in between is counted as a conflict and left to its writer, whose value
  is under the encrypting version anyway;
* can stop anywhere (a crash, a shutdown, a database error): every value is
  either old or new, both decrypt, and the next pass carries on;
* never writes a value it could not open: such a value is reported and left
  as it is, and it keeps its version from being retired.

One process of the installation runs the passes at a time: they hold the
advisory lock `brutor.keyring.reencrypt`, which the core gateway's own pass
takes too. A pass that cannot take it does nothing; one that cannot ask for
it (the database is unreachable) does nothing either.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import yaml

from sqlalchemy import text

from app.database import stored_json
from app.services.keyring import audit, envelope, places
from app.services.keyring.columns import SEALED_COLUMNS, SealedColumn, Shape
from app.services.keyring.errors import KeyringError

#: The advisory lock of the passes, the core gateway's included.
LOCK = "brutor.keyring.reencrypt"
PAGE_SIZE = 200
#: The most values of one pass reported one by one; the rest are counted.
MAX_VALUE_EVENTS = 20
#: Where an envelope may be inside an `EMBEDDED` value.
_EMBEDDED = re.compile(r"bk1\.[A-Za-z0-9_-]+")


@dataclass
class PassReport:
    store: str
    encrypting_kid: str
    scanned: int = 0
    rewrapped: int = 0
    conflicts: int = 0
    failed: int = 0
    #: Values in the column holding clear text where a secret belongs
    #: (`clear_text`): never rewritten, reported.
    not_sealed: int = 0
    #: Envelopes not under the encrypting version after the pass, by key id.
    remaining: Dict[str, int] = field(default_factory=dict)

    def remaining_total(self) -> int:
        return sum(self.remaining.values())

    def to_dict(self) -> Dict[str, Any]:
        return {
            "store": self.store, "encrypting_kid": self.encrypting_kid, "scanned": self.scanned,
            "rewrapped": self.rewrapped, "conflicts": self.conflicts, "failed": self.failed,
            "not_sealed": self.not_sealed, "remaining": dict(sorted(self.remaining.items())),
        }


@dataclass
class _Outcome:
    """What one stored value needs."""

    value: str
    #: The value under the encrypting version, when it changed.
    rewritten: Optional[str] = None
    #: The key ids of envelopes left under another version.
    stale: List[str] = field(default_factory=list)
    failures: List[str] = field(default_factory=list)
    not_sealed: bool = False


class _Rewrap:
    """The encryption service, for one pass: the encrypting key id is fixed
    for the pass, and an envelope already under it is left alone."""

    def __init__(self, service, encrypting_kid: str):
        self.service = service
        self.kid = encrypting_kid

    def token(self, column: SealedColumn, context: bytes, token: str, out: _Outcome) -> str:
        header = envelope.header(token)
        if header is None or header.kid == self.kid:
            return token
        try:
            if header.purpose is not column.purpose:
                raise KeyringError(f"the value was sealed for {header.purpose}, not {column.purpose}")
            new = self.service.rewrap(column.purpose, context, token)
            if envelope.header(new).kid != self.kid:
                # The keyring moved on during the pass: leave it to the next.
                raise KeyringError("the encrypting version changed during the pass")
            return new
        except (KeyringError, ValueError) as e:
            out.stale.append(header.kid)
            out.failures.append(str(e))
            return token


class _Open:
    """Opens every envelope and writes nothing: a verification pass
    (`verify_pass`). Each token is returned as it is."""

    def __init__(self, service):
        self.service = service
        self.opened = 0

    def token(self, column: SealedColumn, context: bytes, token: str, out: _Outcome) -> str:
        from app.services.keyring.runtime import runtime

        header = envelope.header(token)
        if header is None:
            return token
        try:
            if header.purpose is not column.purpose:
                raise KeyringError(f"the value was sealed for {header.purpose}, not {column.purpose}")
            envelope.open_(runtime().keyring(self.service.master, sealing=False), column.purpose, context, token)
            self.opened += 1
        except (KeyringError, ValueError) as e:
            out.stale.append(header.kid)
            out.failures.append(str(e))
        return token


def plan(column: SealedColumn, value: str, context_at: Callable[[Optional[str]], bytes],
         rewrap) -> _Outcome:
    """What `value` of `column` needs: its rewritten form (None: nothing to
    write), what stays under another version and why. `context_at(path)` is
    the context of the envelope at `path` of the value's document (None:
    the whole value). `rewrap` is a `_Rewrap`, or an `_Open`, which opens
    every envelope and rewrites none."""
    out = _Outcome(value)
    if column.shape is Shape.WHOLE:
        if not envelope.is_envelope(value):
            out.not_sealed = bool(value)
            return out
        new = rewrap.token(column, context_at(None), value, out)
    elif column.shape is Shape.JSON:
        try:
            doc = json.loads(value)
        except ValueError:
            out.failures.append("the column does not hold JSON")
            return out
        replacements = {
            pointer: rewrap.token(column, context_at(pointer), leaf, out)
            for pointer, leaf in places.json_strings(doc) if envelope.is_envelope(leaf)
        }
        changed = places.replace_json_strings(doc, replacements)
        new = value if changed == doc else stored_json.dumps(changed)
    else:
        try:
            found = places.yaml_scalars(value)
        except yaml.YAMLError:
            out.failures.append("the column does not hold a YAML document")
            return out
        sealed = {p: s.value for p, s in found.scalars.items() if envelope.is_envelope(s.value)}
        if any(envelope.is_envelope(v) for v in found.ambiguous.values()):
            out.failures.append("an envelope at more than one place of the document (a YAML alias or a repeated key)")
            return out
        if len(sealed) != len(_EMBEDDED.findall(value)):
            out.failures.append("an envelope that is not a whole value written at its place in the document")
            return out
        replacements = {p: rewrap.token(column, context_at(p), token, out) for p, token in sealed.items()}
        changed = {p: t for p, t in replacements.items() if t != sealed[p]}
        try:
            new = places.replace_yaml_scalars(value, changed)
        except places.UnplaceableDocument as e:
            out.failures.append(str(e))
            return out
    if new != value and not out.failures:
        out.rewritten = new
    elif new != value:
        # A value is written whole or not at all: one envelope that does not
        # open keeps the others where they are, under versions that decrypt.
        out.stale.extend(h.kid for h in _headers(column, value) if h.kid != rewrap.kid and h.kid not in out.stale)
    return out


#: The keys whose values are secrets inside a JSON or embedded column.
SECRET_KEYS = frozenset({"api_key", "aws_secret_access_key", "aws_session_token"})
_YAML_SECRET = re.compile(r"^\s*-?\s*(api_key|aws_secret_access_key|aws_session_token)\s*:\s*(.+?)\s*$", re.M)


def clear_text(column: SealedColumn, value: Optional[str]) -> List[str]:
    """Where `value` of `column` holds a secret that is not an envelope: the
    whole value of a `WHOLE` column; the secret keys of a JSON column (and
    each `*_encrypted` key) and of an embedded YAML document, each by its
    JSON Pointer.
    Empty for NULL. A sealed column holds an envelope or NULL, nothing else."""
    if value is None:
        return []
    if column.shape is Shape.WHOLE:
        return [] if envelope.is_envelope(value) else ["(the value)"]
    found: List[str] = []
    if column.shape is Shape.JSON:
        try:
            doc = json.loads(value)
        except ValueError:
            return ["(not JSON)"]

        for pointer, leaf in places.json_strings(doc):
            name = pointer.rsplit("/", 1)[-1]
            if (name in SECRET_KEYS or name.endswith("_encrypted")) and leaf and not envelope.is_envelope(leaf):
                found.append(pointer)
        return found
    try:
        scalars = places.yaml_scalars(value).scalars
    except yaml.YAMLError:
        # Not a document the scan can read: each line that names a secret.
        for match in _YAML_SECRET.finditer(value):
            text = match.group(2).strip().strip('"').strip("'")
            if text and not envelope.is_envelope(text):
                found.append(match.group(1))
        return found
    for pointer, scalar in scalars.items():
        name = pointer.rsplit("/", 1)[-1]
        if (name in SECRET_KEYS or name.endswith("_encrypted")) and scalar.value \
                and not envelope.is_envelope(scalar.value):
            found.append(pointer)
    return found


def _headers(column: SealedColumn, value: str) -> List[envelope.EnvelopeHeader]:
    if column.shape is Shape.WHOLE:
        tokens: Iterable[str] = [value]
    elif column.shape is Shape.JSON:
        try:
            doc = json.loads(value)
        except ValueError:
            return []
        tokens = [leaf for _, leaf in places.json_strings(doc)]
    else:
        tokens = _EMBEDDED.findall(value)
    return [h for h in (envelope.header(t) for t in tokens) if h is not None]


# --- the database ------------------------------------------------------------


def _page_sql(column: SealedColumn) -> str:
    extra = "".join(f", {c}::text" for c in column.read_columns)
    return (
        f"SELECT {column.key}::text, {column.column}::text{extra} FROM {column.table} "
        f"WHERE {column.column} IS NOT NULL "
        f"AND (CAST(:after AS text) IS NULL OR {column.key}::text > CAST(:after AS text)) "
        f"ORDER BY {column.key}::text LIMIT :limit"
    )


def _replace_sql(column: SealedColumn) -> str:
    if column.sql_type == "text":
        return (f"UPDATE {column.table} SET {column.column} = :next "
                f"WHERE {column.key}::text = :key AND {column.column} = :expected")
    return (f"UPDATE {column.table} SET {column.column} = CAST(:next AS {column.sql_type}) "
            f"WHERE {column.key}::text = :key AND {column.column}::text = :expected")


def pages(engine, column: SealedColumn, page_size: int = PAGE_SIZE):
    """Every row of `column` holding a value: `(key, value, context row)`."""
    after: Optional[str] = None
    while True:
        with engine.connect() as connection:
            rows = connection.execute(text(_page_sql(column)), {"after": after, "limit": page_size}).all()
        for row in rows:
            yield row[0], row[1], dict(zip(column.read_columns, row[2:]))
        if len(rows) < page_size:
            return
        after = rows[-1][0]


def replace(engine, column: SealedColumn, key: str, expected: str, nxt: str) -> bool:
    """Write `nxt` if the row still holds `expected`; False: it changed or
    is gone, nothing was written."""
    with engine.begin() as connection:
        done = connection.execute(text(_replace_sql(column)), {"key": key, "expected": expected, "next": nxt})
    return done.rowcount == 1


def run_pass(engine, service, column: SealedColumn, page_size: int = PAGE_SIZE) -> PassReport:
    """One pass over `column`. A database error ends it with the error: what
    was rewritten stays rewritten, and the next pass carries on."""
    from app.services.keyring.runtime import now, runtime

    kid = runtime().keyring(service.master, sealing=True).encrypting_kid(now())
    rewrap = _Rewrap(service, kid)
    report = PassReport(store=column.name, encrypting_kid=kid)
    for key, value, context_row in pages(engine, column, page_size):
        report.scanned += 1
        out = plan(column, value, lambda path: column.context_of(key, context_row, path), rewrap)
        report.not_sealed += int(bool(clear_text(column, value)))
        if out.failures:
            report.failed += 1
            if report.failed <= MAX_VALUE_EVENTS:
                audit.record("reencryption_value_failed", store=column.name, id=key, reason=out.failures[0])
        if out.rewritten is not None:
            if replace(engine, column, key, value, out.rewritten):
                report.rewrapped += 1
                continue
            report.conflicts += 1
            out.stale = [h.kid for h in _headers(column, value) if h.kid != kid]
        for stale in out.stale:
            report.remaining[stale] = report.remaining.get(stale, 0) + 1
    audit.record("reencryption_pass", store=column.name, scanned=report.scanned, rewrapped=report.rewrapped,
                 conflicts=report.conflicts, failed=report.failed, remaining=report.remaining_total())
    return report


@dataclass
class VerifyReport:
    """A verification pass over one column: every envelope opened, nothing
    written."""

    store: str
    #: Rows holding a value.
    scanned: int = 0
    #: Envelopes that opened.
    opened: int = 0
    #: Rows with an envelope that did not open, or a value that cannot be read.
    failed: int = 0
    #: Rows holding clear text where a secret belongs.
    not_sealed: int = 0
    #: Envelopes by key id.
    by_kid: Dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "store": self.store, "scanned": self.scanned, "opened": self.opened, "failed": self.failed,
            "not_sealed": self.not_sealed, "by_kid": dict(sorted(self.by_kid.items())),
        }


def verify_pass(engine, service, column: SealedColumn, page_size: int = PAGE_SIZE) -> VerifyReport:
    """Open every envelope of `column` with this process's keyring and write
    nothing: whether the stored secrets open (after a restore, or a move to
    another edition of the same installation). Reports counts and key ids,
    never a value."""
    opener = _Open(service)
    report = VerifyReport(store=column.name)
    for key, value, context_row in pages(engine, column, page_size):
        report.scanned += 1
        out = plan(column, value, lambda path: column.context_of(key, context_row, path), opener)
        report.not_sealed += int(bool(clear_text(column, value)))
        report.failed += int(bool(out.failures))
        for header in _headers(column, value):
            report.by_kid[header.kid] = report.by_kid.get(header.kid, 0) + 1
    report.opened = opener.opened
    return report


def verify_all(engine, service, columns: Sequence[SealedColumn] = SEALED_COLUMNS,
               page_size: int = PAGE_SIZE) -> List[Tuple[SealedColumn, Optional[VerifyReport], Optional[str]]]:
    """`verify_pass` over each column. A column whose pass fails (its table
    cannot be read) is reported with the error's class; the others run."""
    results = []
    for column in columns:
        try:
            results.append((column, verify_pass(engine, service, column, page_size), None))
        except Exception as e:  # noqa: BLE001 - one column's failure stops only its pass
            results.append((column, None, type(e).__name__))
    return results


def _record_status(engine, report: PassReport) -> None:
    with engine.begin() as connection:
        connection.execute(text(
            "INSERT INTO keyring_reencryption_status (store, encrypting_kid, finished_at, scanned, rewrapped, "
            "conflicts, failed, remaining) VALUES (:store, :kid, now(), :scanned, :rewrapped, :conflicts, :failed, "
            "CAST(:remaining AS jsonb)) ON CONFLICT (store) DO UPDATE SET encrypting_kid = EXCLUDED.encrypting_kid, "
            "finished_at = EXCLUDED.finished_at, scanned = EXCLUDED.scanned, rewrapped = EXCLUDED.rewrapped, "
            "conflicts = EXCLUDED.conflicts, failed = EXCLUDED.failed, remaining = EXCLUDED.remaining"
        ), {"store": report.store, "kid": report.encrypting_kid, "scanned": report.scanned,
            "rewrapped": report.rewrapped, "conflicts": report.conflicts, "failed": report.failed,
            "remaining": stored_json.dumps(report.remaining)})


def run_all(engine, service, columns: Sequence[SealedColumn] = SEALED_COLUMNS,
            page_size: int = PAGE_SIZE) -> List[Tuple[SealedColumn, Optional[PassReport], Optional[str]]]:
    """A pass over each column, each recorded in `keyring_reencryption_status`.
    A column whose pass fails is reported with the error; the others run."""
    results = []
    for column in columns:
        try:
            report = run_pass(engine, service, column, page_size)
            _record_status(engine, report)
            results.append((column, report, None))
        except Exception as e:  # noqa: BLE001 - one column's failure stops only its pass
            results.append((column, None, str(e)))
    return results


def run_locked(engine, service, columns: Sequence[SealedColumn] = SEALED_COLUMNS,
               page_size: int = PAGE_SIZE):
    """`run_all` under the advisory lock, held for the whole run on a
    connection of its own. None when another process holds it, or when the
    lock cannot be asked for: no pass runs without it."""
    try:
        connection = engine.connect()
    except Exception:  # noqa: BLE001 - no database: no pass
        return None
    try:
        try:
            held = bool(connection.execute(text("SELECT pg_try_advisory_lock(hashtext(:lock))"),
                                           {"lock": LOCK}).scalar())
            connection.commit()
        except Exception:  # noqa: BLE001 - the lock cannot be asked for: no pass
            return None
        if not held:
            return None
        try:
            return run_all(engine, service, columns, page_size)
        finally:
            try:
                connection.execute(text("SELECT pg_advisory_unlock(hashtext(:lock))"), {"lock": LOCK})
                connection.commit()
            except Exception:  # noqa: BLE001 - closing the connection releases it
                pass
    finally:
        connection.close()


def count_under(engine, kid: str, columns: Sequence[SealedColumn] = SEALED_COLUMNS,
                page_size: int = PAGE_SIZE) -> Dict[str, int]:
    """How many values of each column are under `kid`, read now: what a
    retirement checks. Columns with none are left out."""
    counts: Dict[str, int] = {}
    for column in columns:
        n = 0
        for _key, value, _ctx in pages(engine, column, page_size):
            n += sum(1 for h in _headers(column, value) if h.kid == kid)
        if n:
            counts[column.name] = n
    return counts


def status_rows(engine) -> List[Dict[str, Any]]:
    """The last pass of each column."""
    with engine.connect() as connection:
        rows = connection.execute(text(
            "SELECT store, encrypting_kid, finished_at, scanned, rewrapped, conflicts, failed, remaining "
            "FROM keyring_reencryption_status ORDER BY store"
        )).mappings().all()
    return [dict(r) for r in rows]
