# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Guard: no fixed query bound in route or service code cuts an answer silently.

The scan is `tests/silent_cut_scan.py` (what it names and what it does not).
Every bound it finds is listed here with the reason it is not a silent cut:
the answer says the total it is a part of, or a refusal names the limit, or
the bound only sizes an internal loop that comes back for the rest. A new
bound fails this test until it pages (`tests/list_page_contract.py`), says
its total, or is listed with a reason a reviewer can check against the code.
"""

from __future__ import annotations

from pathlib import Path

from tests.silent_cut_scan import findings, findings_of

ROOT = Path(__file__).resolve().parents[1]

#: `file::function` -> why the bound is not a silent cut.
ALLOWED = {
    # -- the answer says the total it is a part of ------------------------
    "app/api/v1/endpoints/admin/ai_system_data_scope.py::reach_preview": (
        "a preview: PREVIEW_MAX_ROWS rows read with one more, and the answer says `partial` when there were more"
    ),
    "app/api/v1/endpoints/admin/guardrails.py::get_break_glass": (
        "a preview of the latest BREAK_GLASS_HISTORY_SHOWN windows beside `history_total`, every window counted"
    ),
    "app/api/v1/endpoints/admin/idp_servers.py::delete_trust_bundle_source": (
        "a refusal that names the first MAX_ORPHANS_NAMED agent identities and counts them all (`agents_total`)"
    ),
    "app/services/assurance_digest.py::build_digest": (
        "a ranking: the TOP_BREACHES_LISTED check breaches beside `check_breaches_total`"
    ),
    "app/services/edition/guard.py::direct_checks": (
        "an Enterprise-data check counts rows up to ROW_CAP and says '1000 or more rows' at the cap"
    ),
    "app/services/identity_detection/views.py::networks": (
        "a preview of each credential's EVIDENCE_LIMIT newest networks and clients beside `networks_total` and "
        "`client_labels_total`"
    ),
    "app/services/run_actions.py::project_run_actions": (
        "the run timeline's first ACTION_CAP actions beside `actions_total` (run_action_total), which the "
        "Runs tab states"
    ),
    "app/services/run_history_inbox.py::_audit_item": (
        "an Inbox item links the RUNS_LISTED newest runs with an audit hit beside `runs_total` and `hits`"
    ),
    "app/services/ai_system_tool_spend.py::unpriced_row_ids": (
        "the audit rows a withheld cost claim links to, as examples; the report counts every unpriced call "
        "(`unpriced_calls_on_cost_terms`)"
    ),
    "enterprise/brutor_enterprise/discovery/endpoints/discovery.py::list_agent_events": (
        "a ranking: the TOP_MCP_SERVERS_RANKED most-called MCP servers beside `top_mcp_servers_total`"
    ),
    "enterprise/brutor_enterprise/multi_tenant/invitations/recovery.py::listed": (
        "every request that has not ended, whole, and the ENDED_LISTED newest of the others beside `ended_total`"
    ),
    "enterprise/brutor_enterprise/multi_tenant/support/grants.py::listed": (
        "every permission that holds, whole, and the LISTED newest of the others beside `ended_total`"
    ),
    "enterprise/brutor_enterprise/multi_tenant/export/store.py::listed": "the LISTED newest beside `total`",
    # -- the bound is the rule, not a cut ---------------------------------
    "app/services/ai_system_assurance.py::_recent_runs": (
        "the liveness rule reads exactly the latest DOWN_AFTER_CONSECUTIVE_FAILURES evidence runs: 'down after "
        "N consecutive failures' is about those N"
    ),
    # -- an internal loop that comes back for the rest --------------------
    "app/services/agent_skill_clearance_sweep.py::_candidates": (
        "the clearance sweep reads versions PAGE_SIZE a page while it looks for candidates, page after page"
    ),
    "app/services/ai_system_conformance.py::evidence_mismatches": (
        "keyset batches of EVIDENCE_BATCH_RUNS: the loop reads every declared run of the window"
    ),
    "app/services/ai_system_response/assurance_scheduler.py::run_once": (
        "one tick captures at most MAX_PER_TICK systems; a large fleet drains over several ticks"
    ),
    "app/services/approval_reminders.py::sweep": (
        "one sweep handles at most MAX_PER_SWEEP holds, earliest deadline first; the next sweep takes the rest"
    ),
    "app/services/gate_exception_reminders.py::sweep": (
        "one sweep handles at most MAX_PER_SWEEP exceptions, nearest expiry first; the rest wait for the next tick"
    ),
    "app/services/assurance_checks/judge.py::run_check": (
        "one evaluation judges at most JUDGE_BATCH_PER_CHECK runs not yet judged by the check version; the "
        "next evaluation takes the next ones"
    ),
    "app/services/assurance_notifications.py::_retry_failed": (
        "one pass retries at most 50 due deliveries, oldest due first; the next pass takes the rest"
    ),
    "app/services/audit_export/service.py::_fetch_rows": (
        "one export run writes MAX_ROWS_PER_RUN rows (and the rest of the last instant) and says whether it "
        "holds them all; the next run starts where it ended"
    ),
    "app/services/identity_detection/rescan.py::_pending_gaps": (
        "one tick rescans at most MAX_GAPS_PER_TICK lost windows, oldest first; the next tick takes the rest"
    ),
    "app/services/integrations/expiry.py::run_once": (
        "one run handles at most MAX_PER_RUN credentials, nearest expiry first; the rest wait for the next run"
    ),
    "enterprise/brutor_enterprise/multi_tenant/export/build.py::_pages": (
        "DOCUMENTS_AT_ONCE rows a turn; the next turn begins after the last of them, until there are fewer"
    ),
    # -- not a query -------------------------------------------------------
    "enterprise/brutor_enterprise/licence/endpoints/licence.py::get_licence": (
        "not a query: `licence.limit(name)` reads the licence's limit of that name"
    ),
    "enterprise/brutor_enterprise/licence/limits.py::require_room_for_a_tenant": (
        "not a query: `licence.limit(MAX_TENANTS)` reads the licence's tenant limit"
    ),
}


def test_every_fixed_query_bound_is_paged_explicit_or_internal():
    found = findings(ROOT)
    unlisted = sorted(set(found) - set(ALLOWED))
    assert not unlisted, (
        "fixed query bounds that cut an answer silently (page the list, say the total, refuse with the limit "
        "named, or list the bound with its reason):\n" + "\n".join(unlisted)
    )


#: The Enterprise tree, relative to ROOT; a Community build must work with it deleted.
ENTERPRISE = "enterprise"


def stale_entries(allowed, found, root: Path) -> list[str]:
    """The allow-list entries whose bound the scan no longer finds.

    One entry is not judged: an entry under `enterprise/` while `enterprise/` is absent.
    The Community tree alone (CLAUDE.md: "a Community build must work with
    `enterprise/` deleted") cannot tell a stale Enterprise entry from a live one, so
    the full tree, where `enterprise/` is present, is where such an entry is judged.
    Every other entry is judged in every tree: a missing Community file or bound is
    stale, with or without `enterprise/`.
    """
    enterprise_absent = not (root / ENTERPRISE).is_dir()
    return sorted(
        name
        for name in allowed
        if name not in found and not (enterprise_absent and name.startswith(ENTERPRISE + "/"))
    )


def test_every_allowed_bound_is_still_there_and_has_a_reason():
    for name, reason in ALLOWED.items():
        assert reason.strip(), f"{name} has no reason"
    stale = stale_entries(ALLOWED, set(findings(ROOT)), ROOT)
    assert not stale, "allowed but the bound is gone (drop the entry):\n" + "\n".join(stale)


def test_a_stale_entry_is_caught_and_only_enterprise_entries_wait_for_the_full_tree(tmp_path):
    allowed = {
        "app/services/gone.py::f": "r",
        "enterprise/brutor_enterprise/gone.py::f": "r",
        "app/services/kept.py::f": "r",
        "enterprise/brutor_enterprise/kept.py::f": "r",
    }
    found = {"app/services/kept.py::f", "enterprise/brutor_enterprise/kept.py::f"}
    # The Community tree alone: the stale Community entry still fails; the Enterprise one is not judged.
    assert stale_entries(allowed, found, tmp_path) == ["app/services/gone.py::f"]
    # A file named `enterprise` is not the Enterprise tree: still absent.
    (tmp_path / ENTERPRISE).write_text("")
    assert stale_entries(allowed, found, tmp_path) == ["app/services/gone.py::f"]
    (tmp_path / ENTERPRISE).unlink()
    # The full tree: both stale entries fail.
    (tmp_path / ENTERPRISE).mkdir()
    assert stale_entries(allowed, found, tmp_path) == [
        "app/services/gone.py::f",
        "enterprise/brutor_enterprise/gone.py::f",
    ]
    # An entry that only starts with the word is not under the Enterprise tree.
    assert stale_entries({"enterprise_x/a.py::f": "r"}, set(), tmp_path / "missing") == ["enterprise_x/a.py::f"]


PLANTED = '''
from sqlalchemy import text

MAX_ROWS = 2000


def literal(db):
    return db.query(Row).order_by(Row.id).limit(200).all()


def constant(db):
    return db.query(Row).limit(MAX_ROWS).all()


def qualified(db):
    return db.query(Row).limit(module.MAX_ROWS + 1).all()


def sql_literal(db):
    return db.execute(text("SELECT id FROM rows ORDER BY created_at DESC LIMIT 500")).all()


def sql_constant(db):
    return db.execute(text(f"SELECT id FROM rows LIMIT {MAX_ROWS}")).all()


def probe(db):
    db.query(Row).limit(1).first()
    db.query(Row).limit(2).all()
    return db.execute(text("SELECT 1 FROM rows LIMIT 1")).first()


def paged(db, limit, offset):
    rows = db.query(Row).offset(offset).limit(limit).all()
    return db.execute(text("SELECT id FROM rows LIMIT :limit OFFSET :offset"), {"limit": limit}).all(), rows
'''


def test_the_scan_names_every_planted_bound_and_nothing_else():
    assert findings_of("app/services/planted.py", PLANTED) == [
        "app/services/planted.py::constant",
        "app/services/planted.py::literal",
        "app/services/planted.py::qualified",
        "app/services/planted.py::sql_constant",
        "app/services/planted.py::sql_literal",
    ]
