# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The vocabulary of run policies, fact extractors and the run history.

Wire contract with the core (`services/run_policy.rs`, `run_history.rs`,
`run_facts.rs`): every value below is written or read by both sides, and the
schema's CHECKs are built from these tuples.
"""

from __future__ import annotations

from typing import Tuple

#: Every kind the schema stores, and the core judges.
RUN_POLICY_KINDS: Tuple[str, ...] = (
    "requires", "forbids_after", "at_most", "sum_at_most", "exclusive", "once_per", "consumes",
    "confines",
)

#: Strictest first.
RUN_POLICY_EFFECTS: Tuple[str, ...] = ("deny", "approval_required", "warn")
RUN_POLICY_MODES: Tuple[str, ...] = ("audit", "enforce")
RUN_POLICY_VERDICTS: Tuple[str, ...] = ("pass", "deny", "approval_required", "warn")

#: A policy id: an operator-chosen slug, immutable.
RUN_POLICY_ID_PATTERN = "^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$"

#: A step's decision, the phase of an event and where an event came from.
RUN_EVENT_DECISIONS: Tuple[str, ...] = ("allowed", "refused", "held")
RUN_EVENT_PHASES: Tuple[str, ...] = ("request", "response", "error")
#: Community provenances; the schema also holds the Enterprise-only values of
#: `run_event_facts.provenance` (`app/composition/edition.py`).
RUN_EVENT_PROVENANCES: Tuple[str, ...] = ("gateway_observed", "delegate_reported")
RUN_EVENT_FACTS_STATES: Tuple[str, ...] = ("none", "extracted", "untrusted", "unparseable", "oversize")
RUN_EVENT_DURABILITIES: Tuple[str, ...] = ("sync", "async")

#: The phases a fact extractor reads, and the action families the schema holds
#: for a fact source: MCP tools, skills, A2A agents, and the host tool of the
#: Enterprise runtime hooks (`host:`, shared vocabulary: the Community
#: validators refuse it, `run_fact_extractors.validate_extractor`).
FACT_EXTRACTOR_PHASES: Tuple[str, ...] = ("response", "error")
FACT_EXTRACTOR_ACTION_PATTERN = "^(mcp:[^/]+/.+|skill:.+|a2a:.+|host:.+)$"
#: A fact extractor's name: a slug, unique per AI System (its natural key in
#: configuration as code). The admin API derives one from the action and the
#: phase when a request names none.
FACT_EXTRACTOR_NAME_PATTERN = "^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$"

#: The published limit of events per run.
RUN_HISTORY_MAX_EVENTS = 100_000
#: `ai_system_runs.run_history_level`: none, 80 % of a published limit, a limit.
RUN_HISTORY_LEVELS: Tuple[int, ...] = (0, 80, 100)

#: A dispatched A2A step whose task never reported a terminal state is final
#: `error` after this long (per AI System: 60 s to 24 h), with the reason below.
A2A_PENDING_TIMEOUT_DEFAULT_SECS = 3600
A2A_PENDING_TIMEOUT_RANGE_SECS = (60, 86_400)
#: Why the gateway, not the step's outcome, made an event final.
RUN_EVENT_FINAL_REASONS: Tuple[str, ...] = ("a2a_pending_timeout", "batch_expired")

#: A keyring key id (the version a keyed hash was made with).
KEY_ID_PATTERN = "^[a-z][a-z0-9-]{2,47}$"

#: Events a policy decision may name as relied on.
RELIED_ON_SEQS_MAX = 64

#: Per-tool trust overrides per MCP server.
TOOL_FACT_TRUST_MAX = 256

#: A delegate's event (`delegate_reported`): what the gateway records of the
#: outcome a delegate reported on an outbound A2A step, never anything the
#: caller sent. Only an A2A action has one.
DELEGATE_EVENT_ACTION_PATTERN = "^a2a:.+$"
#: How the card resolved: every final delegate event holds these two, and a
#: delegation that reported no outcome holds only these (`facts_state = 'none'`).
DELEGATE_RESOLUTION_FACTS: Tuple[str, ...] = ("dependency_id", "delegate_system_id")
#: Every fact a delegate event can hold (the call-time judgement of its outcome).
DELEGATE_EVENT_FACTS: Tuple[str, ...] = (
    *DELEGATE_RESOLUTION_FACTS, "outcome_id", "outcome_conformance", "basis_conformance", "records",
    "as_of", "ruleset", "expires",
)
#: The conformance of a reported outcome (an unreported one has no outcome id).
DELEGATE_OUTCOME_CONFORMANCES: Tuple[str, ...] = ("declared", "undeclared")
#: The `records` fact: the one list-valued fact, of 1 to this many sealed
#: records `{kind, id_hmac, version}` (the id as its keyed hash, never in clear).
DELEGATE_RECORDS_MAX = 8
RECORD_KIND_PATTERN = "^[A-Za-z0-9._-]{1,64}$"
RECORD_ID_HMAC_PATTERN = "^rid1:[a-z][a-z0-9-]{2,47}:[0-9a-f]{64}$"
RECORD_VERSION_PATTERN = "^[A-Za-z0-9._:+-]{1,64}$"
#: A reported ruleset: `<name>@<version>`, concrete.
RULESET_PATTERN = "^[A-Za-z0-9._:-]{1,64}@[A-Za-z0-9._:+-]{1,64}$"


def sql_list(values: Tuple) -> str:
    """`('a','b',…)` (or `(0, 80, 100)` for integers), for a CHECK."""
    return "(" + ",".join(f"'{v}'" if isinstance(v, str) else str(v) for v in values) + ")"


__all__ = [name for name in dir() if name.isupper() or name == "sql_list"]
