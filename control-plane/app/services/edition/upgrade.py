# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The move from the Community Edition to the Enterprise Edition, verified.

    inventory            what the installation holds now, and whether it verifies
    verify AGAINST       the same, compared with an inventory taken before the move
    preflight            whether this Enterprise Edition may start on this database

The move itself is no command: the Enterprise Edition starts on the database
the Community Edition used (one schema serves both editions; `move.py` holds
the release, `guard.py` writes the edition marker). These commands are what
makes it safe to make: the inventory before, the verification after.

**The inventory** is made in the running installation, by its control plane
(it reads the database and asks the core gateway, which holds the keys):

* the release: the version that last ran, the schema's revision, whether the
  Enterprise Edition has run here;
* the carried tables (`CARRIED`): for each, the rows that existed when the
  inventory was taken (their creation time at or before it), counted and
  digested over the columns that never change once a row is written. A row
  written later is not in it, and a column that legitimately changes (a
  run's end, an approval's decision, a last-used time) is not digested: the
  comparison after the move is exact for what must not change;
* the audit chains: each chain of `proxy_logs`, verified by the core gateway
  end to end (every row's hash, every signed checkpoint);
* the evidence: each tenant's log, its latest tree head verified by the core
  gateway (the evidence key's signature) and each witness receipt of that
  head verified against the witness's pinned key;
* the keyring: every stored envelope opened, nothing written
  (`keyring.reencrypt.verify_all`).

**The verification** takes the inventory again in the Enterprise Edition and
compares: every carried table's rows of before are there, unchanged; every
chain still verifies, at least as far as before; every evidence head of
before still verifies with its receipts, and the log has grown only by
consistent heads (it issues a head, which the witness receipts, so that the
move is also proven forward: the witness accepts the next head of the same
log); every envelope still opens; the edition marker is now written. Any
difference is a failure, with the table, chain or log named: never a row's
content.

**The preflight** (Enterprise Edition only; its licence is verified before
any command runs): the release check of `move.py`, without starting, and the
state of the database.

Nothing here prints a secret or a row's content: counts, digests, ids,
verdicts, versions.
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from sqlalchemy import inspect, text
from sqlalchemy.engine import Connection, Engine

FORMAT = "brutor-edition-upgrade-inventory/1"

#: Rows read per page when a table is digested.
PAGE = 2000

TIMESTAMP = "timestamp"
EPOCH = "epoch"


@dataclass(frozen=True)
class Carried:
    """A table whose rows a move must keep, and what of a row never changes.

    `created` is the column that says when the row was written (`kind`:
    a timestamp, or whole seconds since the epoch); `columns` are digested,
    in this order, for every row created at or before the inventory, ordered
    by `key`."""

    table: str
    key: Tuple[str, ...]
    created: str
    columns: Tuple[str, ...]
    what: str
    kind: str = TIMESTAMP


#: What "moving up keeps your systems, runs and evidence" is, table by table.
#: `tests/test_edition_upgrade.py` holds every name to the schema.
CARRIED: Tuple[Carried, ...] = (
    Carried("tenants", ("id",), "created_at", ("id", "name", "created_at"), "the tenant"),
    Carried("tenant_admins", ("id",), "created_at", ("id", "tenant_id", "username", "created_at"),
            "the administrators"),
    Carried("resource_groups", ("id",), "created_at",
            ("id", "tenant_id", "name", "group_type", "system_kind", "created_at"), "the AI Systems and groups"),
    Carried("agent_identities", ("id",), "created_at", ("id", "tenant_id", "name", "created_at"),
            "the agent identities"),
    Carried("api_keys", ("id",), "created_at", ("id", "tenant_id", "key_hash", "key_prefix", "created_at"),
            "the API keys"),
    Carried("llm_model", ("id",), "created_at", ("id", "tenant_id", "model_name", "created_at"),
            "the models"),
    Carried("ai_system_contracts", ("id",), "created_at",
            ("id", "tenant_id", "ai_system_id", "version", "contract_hash", "created_at"), "the contracts"),
    Carried("ai_system_runs", ("id",), "created_at",
            ("id", "tenant_id", "root_task_id", "ai_system_id", "started_at", "created_at"), "the runs"),
    Carried("tool_approval_requests", ("id",), "created_at",
            ("id", "tenant_id", "capability_type", "capability_name", "created_at"), "the approvals"),
    Carried("proxy_logs", ("id",), "timestamp", ("id", "tenant_id", "chain_id", "chain_seq", "prev_hash", "row_hash"),
            "the audit log (its hash chain)"),
    Carried("audit_chain_checkpoints", ("id",), "signed_at",
            ("id", "chain_id", "seq_start", "seq_end", "head_hash", "signature", "public_key"),
            "the audit chain's signed checkpoints"),
    Carried("tenant_admin_audit_logs", ("id",), "timestamp", ("id", "tenant_id", "action", "resource_id", "timestamp"),
            "the administrators' audit log"),
    Carried("action_records", ("record_id",), "created_at",
            ("record_id", "tenant_id", "log_id", "seq", "verdict", "statement", "kid"), "the evidence records"),
    Carried("evidence_log_entries", ("log_id", "seq"), "created_at", ("log_id", "seq", "kind", "leaf_hash", "ref_id"),
            "the evidence logs' leaves"),
    Carried("evidence_tree_heads", ("id",), "created_at", ("id", "log_id", "tree_size", "root", "statement"),
            "the evidence tree heads"),
    Carried("evidence_receipts", ("id",), "created_at", ("id", "tree_head_id", "witness_id", "kind", "receipt"),
            "the witness receipts"),
    Carried("evidence_signing_keys", ("kid",), "created_at", ("kid", "tenant_id", "created_at"),
            "the evidence signing keys"),
    Carried("witnesses", ("id",), "created_at", ("id", "tenant_id", "kind", "url", "pinned_key"), "the witnesses"),
    Carried("keyring_versions", ("kid",), "created_at", ("kid", "origin", "backend", "key_ref", "check_value"),
            "the keyring's versions", kind=EPOCH),
    Carried("media_files", ("id",), "created_at",
            ("id", "tenant_id", "object_key", "content_hash", "size_bytes", "created_at"), "the media files"),
)


# ---------------------------------------------------------------------------
# Digests
# ---------------------------------------------------------------------------


def _canonical(value: Any) -> Any:
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    if isinstance(value, date):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray, memoryview)):
        return "b:" + bytes(value).hex()
    return str(value)


def _cutoff_value(carried: Carried, cutoff: datetime) -> Any:
    return int(cutoff.timestamp()) if carried.kind == EPOCH else cutoff


def digest_table(conn: Connection, carried: Carried, cutoff: datetime) -> Dict[str, Any]:
    """`{rows, digest}` of the rows of `carried` created at or before
    `cutoff`: SHA-256 over one canonical JSON line per row, in key order
    (read a page at a time, after the last key read)."""
    keys = ", ".join(carried.key)
    columns = ", ".join(carried.key + carried.columns)
    after_params = {f"k{i}": None for i in range(len(carried.key))}
    after = "(" + ", ".join(f":k{i}" for i in range(len(carried.key))) + ")"
    sha = hashlib.sha256()
    rows = 0
    first = True
    width = len(carried.key)
    while True:
        where = f"{carried.created} <= :cutoff" + ("" if first else f" AND ({keys}) > {after}")
        page = conn.execute(
            text(f"SELECT {columns} FROM {carried.table} WHERE {where} ORDER BY {keys} LIMIT :limit"),
            {"cutoff": _cutoff_value(carried, cutoff), "limit": PAGE, **after_params},
        ).all()
        for row in page:
            sha.update(json.dumps([_canonical(v) for v in row[width:]], separators=(",", ":")).encode())
            sha.update(b"\n")
        rows += len(page)
        if len(page) < PAGE:
            break
        first = False
        after_params = {f"k{i}": page[-1][i] for i in range(width)}
    return {"rows": rows, "digest": sha.hexdigest()}


# ---------------------------------------------------------------------------
# The core gateway's verifications (core_client; replaced in the tests)
# ---------------------------------------------------------------------------


@dataclass
class Verifier:
    """What the core gateway verifies. Each callable is a function of
    `app.services.evidence.core_client`, which never raises."""

    verify_chain: Callable[..., Dict[str, Any]]
    verify_tree_head: Callable[..., Dict[str, Any]]
    verify_receipt: Callable[..., Dict[str, Any]]
    force_tree_head: Callable[..., Dict[str, Any]]

    @classmethod
    def of_the_core(cls) -> "Verifier":
        from app.services.evidence import core_client

        return cls(
            verify_chain=core_client.verify_chain,
            verify_tree_head=core_client.verify_tree_head,
            verify_receipt=core_client.verify_receipt,
            force_tree_head=core_client.force_tree_head,
        )


def _b64(data: Any) -> Optional[str]:
    return base64.b64encode(bytes(data)).decode("ascii") if data else None


def audit_chains(conn: Connection, verifier: Verifier) -> Dict[str, Dict[str, Any]]:
    """Each chain of `proxy_logs`, verified end to end by the core: one
    verdict for the whole chain (the worst of its pages)."""
    chains = [r[0] for r in conn.execute(
        text("SELECT DISTINCT chain_id FROM proxy_logs WHERE chain_id IS NOT NULL ORDER BY chain_id")
    )]
    out: Dict[str, Dict[str, Any]] = {}
    for chain_id in chains:
        verdicts: List[str] = []
        rows_checked = 0
        seq_end: Optional[int] = None
        error: Optional[str] = None
        from_seq = 0
        while True:
            report = verifier.verify_chain(chain_id, from_seq=from_seq)
            if "error" in report and "verdict" not in report:
                error = str(report.get("error"))
                break
            verdicts.append(str(report.get("verdict")))
            rows_checked += int(report.get("rows_checked") or 0)
            if report.get("seq_end") is not None:
                seq_end = int(report["seq_end"])
            if not report.get("truncated") or seq_end is None:
                break
            from_seq = seq_end + 1
        verdict = "error" if error else next((v for v in verdicts if v != "verified"), "verified")
        out[chain_id] = {"verdict": verdict, "rows_checked": rows_checked, "seq_end": seq_end}
        if error:
            out[chain_id]["error"] = error
    return out


def _heads(conn: Connection, log_id: str) -> List[Any]:
    return conn.execute(
        text("SELECT id, tree_size, root, statement FROM evidence_tree_heads WHERE log_id = :log ORDER BY tree_size, id"),
        {"log": log_id},
    ).all()


def _receipts(conn: Connection, head_id: str) -> List[Any]:
    return conn.execute(
        text("SELECT id, witness_id, kind, receipt FROM evidence_receipts WHERE tree_head_id = :head ORDER BY id"),
        {"head": head_id},
    ).all()


def verify_head(conn: Connection, verifier: Verifier, head: Any) -> Dict[str, Any]:
    """One tree head: its signature, and each witness receipt of it."""
    statement = _b64(head.statement)
    checked = verifier.verify_tree_head(statement) if statement else {"verified": False, "error": "no statement"}
    receipts = []
    for receipt in _receipts(conn, head.id):
        graded = verifier.verify_receipt(_b64(receipt.receipt), statement, witness_id=receipt.witness_id) \
            if receipt.witness_id else verifier.verify_receipt(_b64(receipt.receipt), statement)
        receipts.append({
            "id": receipt.id, "witness_id": receipt.witness_id, "kind": receipt.kind,
            "grade": graded.get("grade") or "error", **({"error": str(graded["error"])} if "error" in graded else {}),
        })
    return {
        "id": head.id, "tree_size": int(head.tree_size), "root": head.root,
        "verified": checked.get("verified") is True, "receipts": receipts,
        **({"error": str(checked["error"])} if checked.get("error") else {}),
    }


def evidence_logs(conn: Connection, verifier: Verifier) -> Dict[str, Dict[str, Any]]:
    """Each tenant's evidence log and its latest tree head, verified."""
    out: Dict[str, Dict[str, Any]] = {}
    for log_id, tenant_id, tree_size in conn.execute(
        text("SELECT log_id, tenant_id, tree_size FROM evidence_logs ORDER BY log_id")
    ):
        heads = _heads(conn, log_id)
        out[log_id] = {
            "tenant_id": tenant_id, "tree_size": int(tree_size or 0), "heads": len(heads),
            "head": verify_head(conn, verifier, heads[-1]) if heads else None,
        }
    return out


def keyring_report(engine: Engine) -> Dict[str, Dict[str, Any]]:
    """Every stored envelope opened with this process's keyring."""
    from app.services.config_manager import ConfigManager
    from app.services.keyring import reencrypt
    from app.services.oauth.encryption_service import EncryptionService

    service = EncryptionService(config_manager=ConfigManager(validate=False))
    out: Dict[str, Dict[str, Any]] = {}
    for column, report, error in reencrypt.verify_all(engine, service):
        if error is not None:
            out[column.name] = {"error": error}
        else:
            out[column.name] = {"scanned": report.scanned, "opened": report.opened, "failed": report.failed}
    return out


# ---------------------------------------------------------------------------
# The inventory
# ---------------------------------------------------------------------------


def release(conn: Connection) -> Dict[str, Any]:
    marker = conn.execute(text("SELECT enterprise_first_version FROM edition_marker WHERE id = 1")).scalar()
    return {
        "version": conn.execute(text("SELECT app_version FROM schema_version WHERE id = 1")).scalar(),
        "revision": conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
        if "alembic_version" in set(inspect(conn).get_table_names()) else None,
        "enterprise_has_run": marker is not None,
    }


def inventory(engine: Engine, verifier: Verifier, keyring: Callable[[Engine], Dict[str, Any]] = keyring_report,
              now: Optional[datetime] = None) -> Dict[str, Any]:
    """The inventory of the installation on `engine` (module documentation)."""
    taken = (now or datetime.now(timezone.utc)).replace(microsecond=0)
    with engine.connect() as conn:
        found = {
            "format": FORMAT,
            "taken_at": taken.isoformat(),
            "release": release(conn),
            "tables": {c.table: digest_table(conn, c, taken) for c in CARRIED},
            "audit_chains": audit_chains(conn, verifier),
            "evidence_logs": evidence_logs(conn, verifier),
        }
    found["keyring"] = keyring(engine)
    return found


def problems_of(found: Mapping[str, Any]) -> List[str]:
    """What does not verify in one inventory, each in one line."""
    out: List[str] = []
    for chain_id, chain in found.get("audit_chains", {}).items():
        if chain.get("verdict") != "verified":
            out.append(f"audit chain {chain_id}: {chain.get('verdict')}"
                       + (f" ({chain['error']})" if chain.get("error") else ""))
    for log_id, log in found.get("evidence_logs", {}).items():
        head = log.get("head")
        if head is None:
            continue
        if not head.get("verified"):
            out.append(f"evidence log {log_id}: its tree head {head['id']} does not verify")
        for receipt in head.get("receipts", []):
            if receipt.get("grade") != "witnessed":
                out.append(f"evidence log {log_id}: the receipt {receipt['id']} of witness "
                           f"{receipt.get('witness_id')} is {receipt.get('grade')}")
    for store, report in found.get("keyring", {}).items():
        if report.get("error"):
            out.append(f"keyring {store}: not read ({report['error']})")
        elif report.get("failed"):
            out.append(f"keyring {store}: {report['failed']} value(s) do not open")
    return out


# ---------------------------------------------------------------------------
# The comparison
# ---------------------------------------------------------------------------


@dataclass
class Check:
    name: str
    ok: bool
    detail: str


@dataclass
class Verification:
    checks: List[Check] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(c.ok for c in self.checks)

    def add(self, name: str, ok: bool, detail: str) -> None:
        self.checks.append(Check(name, ok, detail))

    def to_dict(self) -> Dict[str, Any]:
        return {"ok": self.ok, "checks": [c.__dict__ for c in self.checks]}


def compare(before: Mapping[str, Any], after: Mapping[str, Any], expect_enterprise: bool = True) -> Verification:
    """`after` (taken with `before`'s time as the cutoff) against `before`."""
    result = Verification()
    b_rel, a_rel = before["release"], after["release"]
    result.add("release", b_rel.get("version") == a_rel.get("version") and b_rel.get("revision") == a_rel.get("revision"),
               f"version {b_rel.get('version')} -> {a_rel.get('version')}, "
               f"schema {b_rel.get('revision')} -> {a_rel.get('revision')}")
    if expect_enterprise:
        result.add("edition", a_rel.get("enterprise_has_run") is True,
                   "the Enterprise Edition has run on this database" if a_rel.get("enterprise_has_run")
                   else "the edition marker is not written: the Enterprise Edition has not started here")

    for carried in CARRIED:
        b, a = before["tables"].get(carried.table), after["tables"].get(carried.table)
        if b is None:
            continue
        same = a is not None and a == b
        result.add(f"table {carried.table}", same,
                   f"{carried.what}: {b['rows']} row(s), unchanged" if same
                   else f"{carried.what}: {b['rows']} row(s) before, {a['rows'] if a else 'none'} after, "
                        f"{'the same' if a and a['digest'] == b['digest'] else 'not the same rows'}")

    for chain_id, b in before.get("audit_chains", {}).items():
        a = after.get("audit_chains", {}).get(chain_id)
        ok = bool(a) and a.get("verdict") == "verified" and (a.get("seq_end") or -1) >= (b.get("seq_end") or -1)
        result.add(f"audit chain {chain_id}", ok,
                   f"{a.get('verdict') if a else 'missing'}, {a.get('rows_checked') if a else 0} row(s) checked "
                   f"(before: {b.get('verdict')}, {b.get('rows_checked')})")

    for log_id, b in before.get("evidence_logs", {}).items():
        a = after.get("evidence_logs", {}).get(log_id)
        if a is None:
            result.add(f"evidence log {log_id}", False, "missing")
            continue
        grown = a["tree_size"] >= b["tree_size"]
        result.add(f"evidence log {log_id}", grown, f"{b['tree_size']} -> {a['tree_size']} entries")
        head = b.get("head")
        if head:
            again = after.get("evidence_heads_of_before", {}).get(head["id"])
            ok = bool(again) and again.get("verified") and again.get("root") == head["root"] and \
                [r.get("grade") for r in again.get("receipts", [])] == [r.get("grade") for r in head.get("receipts", [])]
            result.add(f"evidence head {head['id']}", bool(ok),
                       f"tree size {head['tree_size']}: signature "
                       f"{'verifies' if again and again.get('verified') else 'does not verify'}, receipts "
                       f"{[r.get('grade') for r in (again or {}).get('receipts', [])]}")
    for log_id, forward in after.get("evidence_forward", {}).items():
        result.add(f"evidence forward {log_id}", forward.get("ok") is True, forward.get("detail", ""))

    for store, b in before.get("keyring", {}).items():
        a = after.get("keyring", {}).get(store)
        ok = bool(a) and not a.get("error") and not a.get("failed") and a.get("opened", 0) >= b.get("opened", 0)
        result.add(f"keyring {store}", ok,
                   f"{a.get('opened') if a else 0} envelope(s) open (before: {b.get('opened')})"
                   + (f", {a['failed']} do not" if a and a.get("failed") else "")
                   + (f", not read ({a['error']})" if a and a.get("error") else ""))
    return result


def _await_receipts(engine: Engine, log_id: str, since_head: str, seconds: float) -> None:
    """Wait (up to `seconds`) until every head of the log after `since_head`
    has a receipt: the core registers a head with its witnesses after it
    has issued it."""
    deadline = time.monotonic() + seconds
    while True:
        with engine.connect() as conn:
            heads = _heads(conn, log_id)
            ids = [h.id for h in heads]
            later = heads[ids.index(since_head) + 1:] if since_head in ids else []
            if all(_receipts(conn, h.id) for h in later):
                return
        if time.monotonic() >= deadline:
            return
        time.sleep(1.0)


def forward(engine: Engine, verifier: Verifier, before: Mapping[str, Any],
            wait_seconds: float = 90.0) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """After the move: every evidence head of `before` verified again, and
    each log proven forward: a head is issued now (when anything is
    uncovered), and every head since the one of before is consistent with
    the head before it, each verified with its receipts."""
    again: Dict[str, Any] = {}
    forward_of: Dict[str, Any] = {}
    with engine.connect() as conn:
        for log_id, log in before.get("evidence_logs", {}).items():
            head = log.get("head")
            if head is None:
                continue
            rows = {r.id: r for r in _heads(conn, log_id)}
            if head["id"] in rows:
                again[head["id"]] = verify_head(conn, verifier, rows[head["id"]])
    for log_id, log in before.get("evidence_logs", {}).items():
        head = log.get("head")
        if head is None:
            continue
        issued = verifier.force_tree_head(log["tenant_id"])
        _await_receipts(engine, log_id, head["id"], wait_seconds)
        with engine.connect() as conn:
            heads = _heads(conn, log_id)
            ids = [h.id for h in heads]
            if head["id"] not in ids:
                forward_of[log_id] = {"ok": False, "detail": "the head of before is gone"}
                continue
            since = heads[ids.index(head["id"]):]
            links: List[str] = []
            ok = True
            for previous, current in zip(since, since[1:]):
                checked = verifier.verify_tree_head(_b64(current.statement), _b64(previous.statement))
                consistent = checked.get("verified") is True and checked.get("consistent_with_previous") is True
                verified = verify_head(conn, verifier, current)
                grades = [r["grade"] for r in verified["receipts"]]
                witnessed = bool(grades) and all(g == "witnessed" for g in grades)
                ok = ok and consistent and witnessed
                links.append(f"{previous.tree_size}->{current.tree_size} "
                             f"{'consistent' if consistent else 'NOT consistent'}, receipts {grades}")
        if len(since) == 1:
            detail = ("nothing new to cover: the head of before is the latest"
                      if not issued.get("issued") else "a head was issued but is not in the log")
            ok = not issued.get("issued") and "error" not in issued
            if "error" in issued:
                detail = f"no head could be issued ({issued.get('error')})"
        else:
            detail = "; ".join(links)
        forward_of[log_id] = {"ok": ok, "detail": detail}
    return again, forward_of


def verify(engine: Engine, verifier: Verifier, before: Mapping[str, Any],
           keyring: Callable[[Engine], Dict[str, Any]] = keyring_report, expect_enterprise: bool = True,
           wait_seconds: float = 90.0) -> Verification:
    """The installation on `engine` against the inventory `before`."""
    if before.get("format") != FORMAT:
        raise ValueError(f"not an inventory of this command ({FORMAT})")
    cutoff = datetime.fromisoformat(before["taken_at"])
    again, forward_of = forward(engine, verifier, before, wait_seconds)
    after = inventory(engine, verifier, keyring, now=cutoff)
    after["evidence_heads_of_before"] = again
    after["evidence_forward"] = forward_of
    return compare(before, after, expect_enterprise)


# ---------------------------------------------------------------------------
# The preflight
# ---------------------------------------------------------------------------


def preflight(engine: Engine, enterprise_features: Iterable[str], version: str) -> Dict[str, Any]:
    """Whether this Enterprise Edition may start on the database: the move
    check of `move.py`, without starting. Raises its refusal."""
    from app.services.edition.move import check_edition_move

    with engine.connect() as conn:
        found = check_edition_move(conn, enterprise_features, version)
        state = release(conn) if "schema_version" in set(inspect(conn).get_table_names()) else None
    if state is None:
        return {"ok": True, "move": None, "detail": "an empty database: a new installation, not a move"}
    if found is None:
        return {"ok": True, "move": None, "release": state,
                "detail": "the Enterprise Edition has run on this database already: an Enterprise start"
                if state["enterprise_has_run"] else "no start finished on this database yet"}
    return {"ok": True, "move": {"from": found.from_version, "to": found.to_version}, "release": state,
            "detail": f"the Community Edition {found.from_version} database moves to the Enterprise Edition "
                      f"{found.to_version}"}
