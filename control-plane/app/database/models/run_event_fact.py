# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The durable run history: one row per event of a history-keeping AI System's run.

An event is one governed step: its decision (allowed, refused or held), its
final phase, the inputs the run's policies read from its arguments and the
facts extracted from its result. The core writes it in the same batch as the
step's `proxy_logs` row (`durability = 'async'`), or before the step acts
when a run policy names its action (`durability = 'sync'`, never lowered by
a later write). `seq` is dense from 1, so a cold rebuild can tell a missing
row from an absent event. No content of the step is copied here.

`inputs` and `facts` hold scalars in one tagged form, the form of the hot
copy: a JSON string, number or boolean is itself; a time is `{"t": <ms UTC>}`
and a sensitive value is `{"h": "<64 hex>"}`, its keyed hash, never the value.
So a string that looks like a hash or a time is never read as one, and a
rebuild restores every type. A map with a keyed hash names the fact-hmac key
version it was made with (`inputs_hmac_kid`, `facts_hmac_kid`): the keyring
never retires a version a row still cites.

A delegate's event (`delegate_reported`) is what the gateway records of the
outcome a delegate reported on an outbound A2A step, never anything the
caller sent: an allowed A2A step with no inputs and no keyed hash, and a
closed set of facts, each of its type. Its `records` fact is the one list a
row holds: 1 to 8 sealed records `{kind, id_hmac, version}`, the record id as
its keyed hash, never in clear. A delegation that reported no outcome keeps
only how its card resolved (`facts_state = 'none'`).
"""

from __future__ import annotations

from typing import Any, Dict

from sqlalchemy import (
    CheckConstraint,
    Column,
    DateTime,
    Index,
    Integer,
    PrimaryKeyConstraint,
    String,
    JSON,
    Text,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.dialects.postgresql import JSONB

from app.constants.outcomes import BASIS_CONFORMANCES, OUTCOME_ID_MAX_STORED
from app.composition.edition import schema_values_check
from app.constants.run_policies import (
    DELEGATE_EVENT_ACTION_PATTERN,
    DELEGATE_EVENT_FACTS,
    DELEGATE_OUTCOME_CONFORMANCES,
    DELEGATE_RECORDS_MAX,
    DELEGATE_RESOLUTION_FACTS,
    RECORD_ID_HMAC_PATTERN,
    RECORD_KIND_PATTERN,
    RECORD_VERSION_PATTERN,
    RULESET_PATTERN,
    RUN_EVENT_DECISIONS,
    RUN_EVENT_DURABILITIES,
    RUN_EVENT_FACTS_STATES,
    RUN_EVENT_PHASES,
    RUN_EVENT_PROVENANCES,
    KEY_ID_PATTERN,
    RUN_EVENT_FINAL_REASONS,
    RUN_HISTORY_MAX_EVENTS,
    sql_list,
)
from app.database import Base

#: A tagged scalar `@.value` the column refuses: JSON null, an array, or an
#: object other than exactly `{"t": <integer>}` or `{"h": "<64 lower hex>"}`.
_NOT_A_TAGGED_SCALAR = (
    '@.value.type() == "null" || @.value.type() == "array" || (@.value.type() == "object" && ('
    'exists(@.value.keyvalue() ? (@.key != "t" && @.key != "h")) || '
    '(exists(@.value.t) && exists(@.value.h)) || (!exists(@.value.t) && !exists(@.value.h)) || '
    '(exists(@.value.t) && (@.value.t.type() != "number" || @.value.t != @.value.t.floor())) || '
    '(exists(@.value.h) && (@.value.h.type() != "string" || !(@.value.h like_regex "^[0-9a-f]{64}$")))))'
)


#: A `records` value `@.value` (an array) the column refuses: not 1 to 8
#: elements, or an element other than exactly `{kind, id_hmac, version}`, each
#: a string of its grammar (the id as its keyed hash, never in clear).
_NOT_A_RECORDS_LIST = (
    f'@.value.size() < 1 || @.value.size() > {DELEGATE_RECORDS_MAX} || exists(@.value[*] ? ('
    '@.type() != "object" || '
    'exists(@.keyvalue() ? (@.key != "kind" && @.key != "id_hmac" && @.key != "version")) || '
    '!exists(@.kind) || !exists(@.id_hmac) || !exists(@.version) || '
    f'@.kind.type() != "string" || !(@.kind like_regex "{RECORD_KIND_PATTERN}") || '
    f'@.id_hmac.type() != "string" || !(@.id_hmac like_regex "{RECORD_ID_HMAC_PATTERN}") || '
    f'@.version.type() != "string" || !(@.version like_regex "{RECORD_VERSION_PATTERN}")))'
)

#: A fact `@` the column refuses: a `records` list that is not sealed
#: records, or any other value that is not a tagged scalar. A `records` fact
#: that is a scalar is a scalar like any other (an extractor may name one so).
_NOT_A_FACT = (
    f'(@.key == "records" && @.value.type() == "array" && ({_NOT_A_RECORDS_LIST})) || '
    f'((@.key != "records" || @.value.type() != "array") && ({_NOT_A_TAGGED_SCALAR}))'
)


def _scalar_map_check(column: str, key_pattern: str, max_entries: int, refused: str = _NOT_A_TAGGED_SCALAR) -> str:
    return (
        f"{column} IS NULL OR (jsonb_typeof({column}) = 'object' AND {column} <> '{{}}'::jsonb AND "
        f"jsonb_array_length(jsonb_path_query_array({column}, '$.keyvalue()')) <= {max_entries} AND "
        f"NOT jsonb_path_exists({column}, '$.keyvalue() ? (!(@.key like_regex \"{key_pattern}\" flag \"s\") || "
        f"{refused})'))"
    )


#: Action-argument pointers to tagged scalars, at most 8 per event.
RUN_EVENT_FACTS_INPUTS_CHECK = _scalar_map_check("inputs", "^/.{0,255}$", 8)
#: Fact names to tagged scalars, at most 16 per event (one extractor's facts);
#: the delegate event's `records` is the one list.
RUN_EVENT_FACTS_FACTS_CHECK = _scalar_map_check("facts", "^[a-z][a-z0-9_]{0,63}$", 16, _NOT_A_FACT)

#: Facts are an extraction's, or the resolution of a delegation that reported
#: no outcome (its delegate event, `none`).
RUN_EVENT_FACTS_FACTS_EXTRACTED_CHECK = (
    "facts IS NULL OR facts_state = 'extracted' OR (provenance = 'delegate_reported' AND facts_state = 'none')"
)
#: A list of records is only ever the delegate event's.
RUN_EVENT_FACTS_RECORDS_CHECK = (
    "facts IS NULL OR jsonb_typeof(facts->'records') IS DISTINCT FROM 'array' "
    "OR provenance = 'delegate_reported'"
)


def _sql_array(values) -> str:
    return "ARRAY[" + ",".join(f"'{v}'" for v in values) + "]"


def _delegate_check() -> str:
    """A delegate's event is exactly what the gateway records of the outcome:
    an allowed A2A step with no inputs and no keyed hash, whose facts (once
    final) are how the card resolved, and, when an outcome was reported, its
    id, its conformance, the basis conformance exactly when declared, and the
    parsed basis, each of its type. A missing or mistyped fact is refused
    (a NULL comparison counts as false)."""
    resolution = " AND ".join(
        f"jsonb_typeof(facts->'{f}') = 'string' AND length(facts->>'{f}') BETWEEN 1 AND 255"
        for f in DELEGATE_RESOLUTION_FACTS
    )
    outcome = (
        f"jsonb_typeof(facts->'outcome_id') = 'string' "
        f"AND length(facts->>'outcome_id') BETWEEN 1 AND {OUTCOME_ID_MAX_STORED} "
        f"AND jsonb_typeof(facts->'outcome_conformance') = 'string' "
        f"AND facts->>'outcome_conformance' IN {sql_list(DELEGATE_OUTCOME_CONFORMANCES)} "
        "AND (facts ? 'basis_conformance') = (facts->>'outcome_conformance' = 'declared') "
        "AND (NOT facts ? 'basis_conformance' OR (jsonb_typeof(facts->'basis_conformance') = 'string' "
        f"AND facts->>'basis_conformance' IN {sql_list(BASIS_CONFORMANCES)})) "
        "AND (NOT facts ? 'records' OR (jsonb_typeof(facts->'records') = 'array' "
        "AND facts->>'basis_conformance' IS DISTINCT FROM 'invalid')) "
        "AND (NOT facts ? 'ruleset' OR (jsonb_typeof(facts->'ruleset') = 'string' "
        f"AND facts->>'ruleset' ~ '{RULESET_PATTERN}')) "
        "AND (NOT facts ? 'as_of' OR jsonb_typeof(facts->'as_of') = 'object') "
        "AND (NOT facts ? 'expires' OR jsonb_typeof(facts->'expires') = 'object')"
    )
    return (
        "provenance <> 'delegate_reported' OR COALESCE("
        f"action ~ '{DELEGATE_EVENT_ACTION_PATTERN}' AND decision = 'allowed' AND inputs IS NULL "
        "AND inputs_hmac_kid IS NULL AND facts_hmac_kid IS NULL AND (facts IS NULL OR ("
        f"{resolution} AND (facts - {_sql_array(DELEGATE_EVENT_FACTS)}) = '{{}}'::jsonb AND CASE "
        f"WHEN facts_state = 'none' THEN (facts - {_sql_array(DELEGATE_RESOLUTION_FACTS)}) = '{{}}'::jsonb "
        f"ELSE {outcome} END)), false)"
    )


RUN_EVENT_FACTS_DELEGATE_CHECK = _delegate_check()


def _kid_check(column: str, kid: str) -> str:
    """A map's keyed hashes name the key version they were made with, and
    only a map with a keyed hash names one."""
    return (
        f"({kid} IS NOT NULL) = ({column} IS NOT NULL AND jsonb_path_exists({column}, '$.* ? (exists(@.h))')) "
        f"AND ({kid} IS NULL OR {kid} ~ '{KEY_ID_PATTERN}')"
    )


RUN_EVENT_FACTS_INPUTS_KID_CHECK = _kid_check("inputs", "inputs_hmac_kid")
RUN_EVENT_FACTS_FACTS_KID_CHECK = _kid_check("facts", "facts_hmac_kid")


class RunEventFact(Base):
    __tablename__ = "run_event_facts"

    tenant_id = Column(String(255), nullable=False, comment="Tenant of the run")
    root_task_id = Column(String(255), nullable=False, comment="The run")
    seq = Column(Integer, nullable=False, comment="The event's place in the run: from 1, dense, in decision order")
    proxy_log_id = Column(
        String(255), nullable=False,
        comment="The step's audit row (a model: event: its model call's row); no foreign key",
    )
    decided_at = Column(DateTime(timezone=True), nullable=False, comment="Gateway clock at the step's decision")
    durability = Column(
        String(8), nullable=False,
        comment="sync: written before the step acted (a policy names its action); async: the background writer",
    )
    ai_system_id = Column(String(255), nullable=False, comment="The AI System the step was attributed to")
    action = Column(String(512), nullable=False, comment="The canonical action")
    decision = Column(String(16), nullable=False, comment="allowed, refused or held")
    phase = Column(String(16), nullable=False, comment="The final phase: request, response or error")
    provenance = Column(
        String(24), nullable=False,
        comment="Who saw the event: gateway_observed, delegate_reported (the delegate's outcome), or the Enterprise Edition's host report",
    )
    occurred_at = Column(
        DateTime(timezone=True), nullable=False,
        comment="Completion time of a dispatched step's response or error; the decision time otherwise",
    )
    inputs = Column(
        JSONB(none_as_null=True), nullable=True,
        comment="Argument pointer to scalar, in the tagged form ({\"t\": ms}, {\"h\": hex}); NULL when none",
    )
    facts = Column(
        JSONB(none_as_null=True), nullable=True,
        comment=(
            "Fact name to scalar, in the tagged form ({\"t\": ms}, {\"h\": hex}); "
            "a delegate's records: a list of sealed records; NULL when none"
        ),
    )
    facts_state = Column(
        String(16), nullable=False, comment="none, extracted, untrusted, unparseable or oversize",
    )
    inputs_hmac_kid = Column(
        String(48), nullable=True,
        comment="The fact-hmac key version the keyed hashes in inputs were made with; NULL when none is keyed",
    )
    facts_hmac_kid = Column(
        String(48), nullable=True,
        comment="The fact-hmac key version the keyed hashes in facts were made with; NULL when none is keyed",
    )
    final_reason = Column(
        String(32), nullable=True,
        comment="Why the gateway made the event final without its outcome: a2a_pending_timeout, batch_expired; NULL otherwise",
    )
    activation_ids = Column(
        ARRAY(Text).with_variant(JSON(), "sqlite"), nullable=False, server_default=text("'{}'"),
        comment="The skill activations that scoped the step when it was decided: what a skill-scoped policy counts per activation",
    )

    __table_args__ = (
        PrimaryKeyConstraint("tenant_id", "root_task_id", "seq", name="pk_run_event_facts"),
        CheckConstraint(f"seq BETWEEN 1 AND {RUN_HISTORY_MAX_EVENTS}", name="ck_run_event_facts_seq"),
        CheckConstraint(f"durability IN {sql_list(RUN_EVENT_DURABILITIES)}", name="ck_run_event_facts_durability"),
        CheckConstraint(f"decision IN {sql_list(RUN_EVENT_DECISIONS)}", name="ck_run_event_facts_decision"),
        CheckConstraint(f"phase IN {sql_list(RUN_EVENT_PHASES)}", name="ck_run_event_facts_phase"),
        CheckConstraint(
            schema_values_check("provenance", RUN_EVENT_PROVENANCES, "run_event_facts.provenance"),
            name="ck_run_event_facts_provenance",
        ),
        CheckConstraint(
            f"facts_state IN {sql_list(RUN_EVENT_FACTS_STATES)}", name="ck_run_event_facts_facts_state",
        ),
        CheckConstraint(RUN_EVENT_FACTS_INPUTS_CHECK, name="ck_run_event_facts_inputs").ddl_if(dialect="postgresql"),
        CheckConstraint(RUN_EVENT_FACTS_FACTS_CHECK, name="ck_run_event_facts_facts").ddl_if(dialect="postgresql"),
        CheckConstraint(RUN_EVENT_FACTS_FACTS_EXTRACTED_CHECK, name="ck_run_event_facts_facts_extracted"),
        CheckConstraint(RUN_EVENT_FACTS_RECORDS_CHECK, name="ck_run_event_facts_records").ddl_if(
            dialect="postgresql"),
        CheckConstraint(RUN_EVENT_FACTS_DELEGATE_CHECK, name="ck_run_event_facts_delegate").ddl_if(
            dialect="postgresql"),
        CheckConstraint(RUN_EVENT_FACTS_INPUTS_KID_CHECK, name="ck_run_event_facts_inputs_kid").ddl_if(
            dialect="postgresql"),
        CheckConstraint(RUN_EVENT_FACTS_FACTS_KID_CHECK, name="ck_run_event_facts_facts_kid").ddl_if(
            dialect="postgresql"),
        CheckConstraint(
            f"final_reason IS NULL OR (final_reason IN {sql_list(RUN_EVENT_FINAL_REASONS)} AND phase = 'error' "
            "AND decision = 'allowed')",
            name="ck_run_event_facts_final_reason",
        ),
        Index("ix_run_event_facts_inputs_kid", "inputs_hmac_kid", postgresql_where=text("inputs_hmac_kid IS NOT NULL")),
        Index("ix_run_event_facts_facts_kid", "facts_hmac_kid", postgresql_where=text("facts_hmac_kid IS NOT NULL")),
        Index("ix_run_event_facts_run_action", "tenant_id", "root_task_id", "action", "seq"),
        Index("ix_run_event_facts_log", "tenant_id", "proxy_log_id"),
        Index("ix_run_event_facts_time", "tenant_id", "occurred_at"),
        {"comment": "The durable run history: one row per event of a history-keeping AI System's run"},
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "proxy_log_id": self.proxy_log_id,
            "decided_at": self.decided_at.isoformat() if self.decided_at else None,
            "durability": self.durability,
            "ai_system_id": self.ai_system_id,
            "action": self.action,
            "decision": self.decision,
            "phase": self.phase,
            "provenance": self.provenance,
            "occurred_at": self.occurred_at.isoformat() if self.occurred_at else None,
            "inputs": self.inputs,
            "facts": self.facts,
            "facts_state": self.facts_state,
            "inputs_hmac_kid": self.inputs_hmac_kid,
            "facts_hmac_kid": self.facts_hmac_kid,
            "final_reason": self.final_reason,
        }


__all__ = [
    "RunEventFact", "RUN_EVENT_FACTS_INPUTS_CHECK", "RUN_EVENT_FACTS_FACTS_CHECK",
    "RUN_EVENT_FACTS_INPUTS_KID_CHECK", "RUN_EVENT_FACTS_FACTS_KID_CHECK", "RUN_EVENT_FACTS_FACTS_EXTRACTED_CHECK",
    "RUN_EVENT_FACTS_RECORDS_CHECK", "RUN_EVENT_FACTS_DELEGATE_CHECK",
]


def _register_citation() -> None:
    """A row's keyed hashes are verifiable only under the key version they
    were made with: the keyring refuses to retire a fact-hmac version while a
    row cites it."""
    from app.services.keyring.citations import Citation, register
    from app.services.keyring.purpose import Purpose

    register(Citation(
        name="run_event_facts",
        purpose=Purpose.FACT_HMAC,
        count_sql=(
            "SELECT (SELECT count(*) FROM run_event_facts WHERE inputs_hmac_kid = :kid) "
            "+ (SELECT count(*) FROM run_event_facts WHERE facts_hmac_kid = :kid)"
        ),
    ))


_register_citation()
