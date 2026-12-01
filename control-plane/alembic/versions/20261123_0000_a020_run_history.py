# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""Run history and run policies: the rules, the facts they read and every decision.

* `run_policies`: an AI System's rules over what happened earlier in the same
  run, keyed by an operator-chosen slug; the kind, effect and mode
  vocabularies; a partial index over the enabled ones.
* `run_fact_extractors`: the facts read out of one action's result, one
  extractor per action and phase, only for the families that can be a fact
  source (MCP tools, skills, A2A agents).
* `run_event_facts`: one row per event of a history-keeping AI System's run,
  dense by `seq` up to the published limit; inputs and facts in one tagged
  scalar form (`{"t": ms}` for a time, `{"h": hex}` for a keyed hash), held by
  CHECKs; an index per clause read, per audit row and per retention sweep.
* `run_policy_decisions`: each policy's verdict on each judged step, with the
  events it relied on (the same decisions the step's sealed audit row holds).
* `run_policy_named_actions`: the action patterns the policies reference, and
  since when; their steps are written before they act.
* `mcp_server_tool_fact_trust`: per-tool overrides of a server's trust.
* `trusted_fact_source` on `mcp_servers`, `agent_skills` and `agent_cards`;
  three run-policy counts, the history's event count, level and incomplete
  flag on `ai_system_runs`.
* `run_event_facts` names the fact-hmac key version of each map's keyed hashes
  (the keyring never retires a version a row cites) and why the gateway made
  an event final without its outcome (`a2a_pending_timeout`, `batch_expired`);
  `resource_groups.a2a_pending_timeout_seconds` (60 s to 24 h, NULL = 1 h).
* `batch_jobs.run_event_parked`: a batch job's model-call step, kept pending
  with the job until its results are fetched or the job ends.
* A delegate's event (`delegate_reported`, the outcome a delegate reported on
  an outbound A2A step) is held to exactly its shape: an allowed A2A step
  with no inputs and no keyed hash, a closed set of facts each of its type,
  and its `records` fact, the one list a row holds (1 to 8 sealed records
  `{kind, id_hmac, version}`, the id as its keyed hash); a delegation that
  reported no outcome keeps only how its card resolved (`facts_state = 'none'`).
* The comment of `resource_groups.run_idle_timeout_seconds` states the
  platform default idle window, 24 hours.

No data is migrated.

Revision ID: a020_run_history
Revises: a019_outcome_basis
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a020_run_history"
down_revision: Union[str, None] = "a019_outcome_basis"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

KINDS = "('requires','forbids_after','at_most','sum_at_most','exclusive','once_per','consumes')"
POLICY_ID = "^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$"

_NOT_A_TAGGED_SCALAR = (
    '@.value.type() == "null" || @.value.type() == "array" || (@.value.type() == "object" && ('
    'exists(@.value.keyvalue() ? (@.key != "t" && @.key != "h")) || '
    '(exists(@.value.t) && exists(@.value.h)) || (!exists(@.value.t) && !exists(@.value.h)) || '
    '(exists(@.value.t) && (@.value.t.type() != "number" || @.value.t != @.value.t.floor())) || '
    '(exists(@.value.h) && (@.value.h.type() != "string" || !(@.value.h like_regex "^[0-9a-f]{64}$")))))'
)


_NOT_A_RECORDS_LIST = (
    '@.value.size() < 1 || @.value.size() > 8 || exists(@.value[*] ? ('
    '@.type() != "object" || '
    'exists(@.keyvalue() ? (@.key != "kind" && @.key != "id_hmac" && @.key != "version")) || '
    '!exists(@.kind) || !exists(@.id_hmac) || !exists(@.version) || '
    '@.kind.type() != "string" || !(@.kind like_regex "^[A-Za-z0-9._-]{1,64}$") || '
    '@.id_hmac.type() != "string" || !(@.id_hmac like_regex "^rid1:[a-z][a-z0-9-]{2,47}:[0-9a-f]{64}$") || '
    '@.version.type() != "string" || !(@.version like_regex "^[A-Za-z0-9._:+-]{1,64}$")))'
)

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


INPUTS_CHECK = _scalar_map_check("inputs", "^/.{0,255}$", 8)
FACTS_CHECK = _scalar_map_check("facts", "^[a-z][a-z0-9_]{0,63}$", 16, _NOT_A_FACT)
FACTS_EXTRACTED_CHECK = (
    "facts IS NULL OR facts_state = 'extracted' OR (provenance = 'delegate_reported' AND facts_state = 'none')"
)
RECORDS_CHECK = (
    "facts IS NULL OR jsonb_typeof(facts->'records') IS DISTINCT FROM 'array' "
    "OR provenance = 'delegate_reported'"
)
DELEGATE_CHECK = (
    "provenance <> 'delegate_reported' OR COALESCE("
    "action ~ '^a2a:.+$' AND decision = 'allowed' AND inputs IS NULL "
    "AND inputs_hmac_kid IS NULL AND facts_hmac_kid IS NULL AND (facts IS NULL OR ("
    "jsonb_typeof(facts->'dependency_id') = 'string' AND length(facts->>'dependency_id') BETWEEN 1 AND 255 "
    "AND jsonb_typeof(facts->'delegate_system_id') = 'string' "
    "AND length(facts->>'delegate_system_id') BETWEEN 1 AND 255 "
    "AND (facts - ARRAY['dependency_id','delegate_system_id','outcome_id','outcome_conformance','basis_conformance',"
    "'records','as_of','ruleset','expires']) = '{}'::jsonb AND CASE "
    "WHEN facts_state = 'none' THEN (facts - ARRAY['dependency_id','delegate_system_id']) = '{}'::jsonb "
    "ELSE jsonb_typeof(facts->'outcome_id') = 'string' AND length(facts->>'outcome_id') BETWEEN 1 AND 128 "
    "AND jsonb_typeof(facts->'outcome_conformance') = 'string' "
    "AND facts->>'outcome_conformance' IN ('declared','undeclared') "
    "AND (facts ? 'basis_conformance') = (facts->>'outcome_conformance' = 'declared') "
    "AND (NOT facts ? 'basis_conformance' OR (jsonb_typeof(facts->'basis_conformance') = 'string' "
    "AND facts->>'basis_conformance' IN ('none','ok','capped','missing','invalid'))) "
    "AND (NOT facts ? 'records' OR (jsonb_typeof(facts->'records') = 'array' "
    "AND facts->>'basis_conformance' IS DISTINCT FROM 'invalid')) "
    "AND (NOT facts ? 'ruleset' OR (jsonb_typeof(facts->'ruleset') = 'string' "
    "AND facts->>'ruleset' ~ '^[A-Za-z0-9._:-]{1,64}@[A-Za-z0-9._:+-]{1,64}$')) "
    "AND (NOT facts ? 'as_of' OR jsonb_typeof(facts->'as_of') = 'object') "
    "AND (NOT facts ? 'expires' OR jsonb_typeof(facts->'expires') = 'object') END)), false)"
)
KEY_ID = "^[a-z][a-z0-9-]{2,47}$"


def _kid_check(column: str, kid: str) -> str:
    return (
        f"({kid} IS NOT NULL) = ({column} IS NOT NULL AND jsonb_path_exists({column}, '$.* ? (exists(@.h))')) "
        f"AND ({kid} IS NULL OR {kid} ~ '{KEY_ID}')"
    )


INPUTS_KID_CHECK = _kid_check("inputs", "inputs_hmac_kid")
FACTS_KID_CHECK = _kid_check("facts", "facts_hmac_kid")

CREATED_BY = (
    "Admin who created this resource. System-set on insert from the acting request; never accepted "
    "from a request body."
)
UPDATED_BY = "Admin who last modified this resource. System-set on update; never accepted from a request body."


def _authorship():
    return [
        sa.Column("created_by", sa.String(length=255), nullable=True, comment=CREATED_BY),
        sa.Column("updated_by", sa.String(length=255), nullable=True, comment=UPDATED_BY),
    ]


def _tenant(comment: str):
    return sa.Column(
        "tenant_id", sa.String(length=255), sa.ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False,
        comment=comment,
    )


def _system(comment: str):
    return sa.Column(
        "group_id", sa.String(length=255), sa.ForeignKey("resource_groups.id", ondelete="CASCADE"),
        nullable=False, comment=comment,
    )


def _stamp(name: str, comment: str):
    return sa.Column(name, sa.DateTime(timezone=True), nullable=False, server_default=sa.text("now()"),
                     comment=comment)


IDLE_COMMENT_BEFORE = (
    "Seconds a run may sit with no new step before the finalizer closes it as abandoned. NULL = platform "
    "default (120s). Per-system because an 'integration' may legitimately pause for minutes between steps "
    "while an 'application' should never take two minutes. Only meaningful on AI System groups."
)
IDLE_COMMENT = (
    "Seconds a run may sit with no new step before the finalizer closes it as abandoned. NULL = platform "
    "default (24 hours, 86400 s). Per-system because an 'integration' may legitimately pause for hours "
    "between steps while an 'application' should close its runs sooner. Only meaningful on AI System groups."
)


def upgrade() -> None:
    op.create_table(
        "run_policies",
        _tenant("Tenant this policy belongs to"),
        _system("The AI System whose runs the policy judges"),
        sa.Column("id", sa.String(length=64), nullable=False,
                  comment="Operator-chosen slug, unique per AI System, immutable"),
        sa.Column("kind", sa.String(length=24), nullable=False,
                  comment="What the rule checks: requires, forbids_after, at_most, ..."),
        sa.Column("definition", postgresql.JSONB(), nullable=False,
                  comment="The rule without its id, kind, effect and mode: applies_to, event, correlate, within, ..."),
        sa.Column("effect", sa.String(length=24), nullable=False,
                  comment="What a failed rule does: deny, approval_required or warn"),
        sa.Column("mode", sa.String(length=8), nullable=False, server_default="audit",
                  comment="audit records the verdict only; enforce acts on it"),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1",
                  comment="Moves by one on every change of definition, effect, mode or enabled"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true"),
                  comment="A disabled policy is kept but never judged"),
        _stamp("created_at", "When the policy was created"),
        _stamp("updated_at", "When the policy last changed"),
        *_authorship(),
        sa.PrimaryKeyConstraint("tenant_id", "group_id", "id", name="pk_run_policies"),
        sa.CheckConstraint(f"id ~ '{POLICY_ID}'", name="ck_run_policies_id"),
        sa.CheckConstraint(f"kind IN {KINDS}", name="ck_run_policies_kind"),
        sa.CheckConstraint("effect IN ('deny','approval_required','warn')", name="ck_run_policies_effect"),
        sa.CheckConstraint("mode IN ('audit','enforce')", name="ck_run_policies_mode"),
        sa.CheckConstraint("version >= 1", name="ck_run_policies_version"),
        sa.CheckConstraint("jsonb_typeof(definition) = 'object'", name="ck_run_policies_definition"),
        comment="Run policies: rules over what happened earlier in the same run of an AI System",
    )
    op.create_index("ix_run_policies_group", "run_policies", ["tenant_id", "group_id"],
                    postgresql_where=sa.text("enabled"))

    op.create_table(
        "run_fact_extractors",
        sa.Column("id", sa.String(length=64), nullable=False, comment="rfx_<ULID>"),
        _tenant("Tenant this extractor belongs to"),
        _system("The AI System whose runs record the facts"),
        sa.Column("action", sa.String(length=512), nullable=False,
                  comment="The canonical action whose result is read (exact)"),
        sa.Column("phase", sa.String(length=16), nullable=False, comment="The outcome read: response or error"),
        sa.Column("facts", postgresql.JSONB(), nullable=False, comment="The facts read: [{name, path, type, sensitive?}]"),
        sa.Column("version", sa.Integer(), nullable=False, server_default="1", comment="Moves by one on every change"),
        _stamp("created_at", "When the extractor was created"),
        _stamp("updated_at", "When the extractor last changed"),
        *_authorship(),
        sa.PrimaryKeyConstraint("id", name="run_fact_extractors_pkey"),
        sa.UniqueConstraint("tenant_id", "group_id", "action", "phase", name="uq_run_fact_extractors_action"),
        sa.CheckConstraint("phase IN ('response','error')", name="ck_run_fact_extractors_phase"),
        sa.CheckConstraint("jsonb_typeof(facts) = 'array' AND jsonb_array_length(facts) BETWEEN 1 AND 16",
                           name="ck_run_fact_extractors_facts"),
        sa.CheckConstraint("action ~ '^(mcp:[^/]+/.+|skill:.+|a2a:.+)$'", name="ck_run_fact_extractors_action"),
        sa.CheckConstraint("version >= 1", name="ck_run_fact_extractors_version"),
        comment="Fact extractors: the values read from a trusted source's result for run policies",
    )

    op.create_table(
        "run_event_facts",
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Tenant of the run"),
        sa.Column("root_task_id", sa.String(length=255), nullable=False, comment="The run"),
        sa.Column("seq", sa.Integer(), nullable=False,
                  comment="The event's place in the run: from 1, dense, in decision order"),
        sa.Column("proxy_log_id", sa.String(length=255), nullable=False,
                  comment="The step's audit row (a model: event: its model call's row); no foreign key"),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False,
                  comment="Gateway clock at the step's decision"),
        sa.Column("durability", sa.String(length=8), nullable=False,
                  comment="sync: written before the step acted (a policy names its action); async: the background writer"),
        sa.Column("ai_system_id", sa.String(length=255), nullable=False,
                  comment="The AI System the step was attributed to"),
        sa.Column("action", sa.String(length=512), nullable=False, comment="The canonical action"),
        sa.Column("decision", sa.String(length=16), nullable=False, comment="allowed, refused or held"),
        sa.Column("phase", sa.String(length=16), nullable=False, comment="The final phase: request, response or error"),
        sa.Column("provenance", sa.String(length=24), nullable=False,
                  comment="Who saw the event: gateway_observed, delegate_reported (the delegate's outcome) or host_reported"),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False,
                  comment="Completion time of a dispatched step's response or error; the decision time otherwise"),
        sa.Column("inputs", postgresql.JSONB(), nullable=True,
                  comment="Argument pointer to scalar, in the tagged form ({\"t\": ms}, {\"h\": hex}); NULL when none"),
        sa.Column("facts", postgresql.JSONB(), nullable=True,
                  comment=("Fact name to scalar, in the tagged form ({\"t\": ms}, {\"h\": hex}); "
                           "a delegate's records: a list of sealed records; NULL when none")),
        sa.Column("facts_state", sa.String(length=16), nullable=False,
                  comment="none, extracted, untrusted, unparseable or oversize"),
        sa.Column("inputs_hmac_kid", sa.String(length=48), nullable=True,
                  comment="The fact-hmac key version the keyed hashes in inputs were made with; NULL when none is keyed"),
        sa.Column("facts_hmac_kid", sa.String(length=48), nullable=True,
                  comment="The fact-hmac key version the keyed hashes in facts were made with; NULL when none is keyed"),
        sa.Column("final_reason", sa.String(length=32), nullable=True,
                  comment="Why the gateway made the event final without its outcome: a2a_pending_timeout, batch_expired; NULL otherwise"),
        sa.PrimaryKeyConstraint("tenant_id", "root_task_id", "seq", name="pk_run_event_facts"),
        sa.CheckConstraint("seq BETWEEN 1 AND 100000", name="ck_run_event_facts_seq"),
        sa.CheckConstraint("durability IN ('sync','async')", name="ck_run_event_facts_durability"),
        sa.CheckConstraint("decision IN ('allowed','refused','held')", name="ck_run_event_facts_decision"),
        sa.CheckConstraint("phase IN ('request','response','error')", name="ck_run_event_facts_phase"),
        sa.CheckConstraint("provenance IN ('gateway_observed','delegate_reported','host_reported')",
                           name="ck_run_event_facts_provenance"),
        sa.CheckConstraint("facts_state IN ('none','extracted','untrusted','unparseable','oversize')",
                           name="ck_run_event_facts_facts_state"),
        sa.CheckConstraint(INPUTS_CHECK, name="ck_run_event_facts_inputs"),
        sa.CheckConstraint(FACTS_CHECK, name="ck_run_event_facts_facts"),
        sa.CheckConstraint(FACTS_EXTRACTED_CHECK, name="ck_run_event_facts_facts_extracted"),
        sa.CheckConstraint(RECORDS_CHECK, name="ck_run_event_facts_records"),
        sa.CheckConstraint(DELEGATE_CHECK, name="ck_run_event_facts_delegate"),
        sa.CheckConstraint(INPUTS_KID_CHECK, name="ck_run_event_facts_inputs_kid"),
        sa.CheckConstraint(FACTS_KID_CHECK, name="ck_run_event_facts_facts_kid"),
        sa.CheckConstraint(
            "final_reason IS NULL OR (final_reason IN ('a2a_pending_timeout', 'batch_expired') AND phase = 'error' "
            "AND decision = 'allowed')",
            name="ck_run_event_facts_final_reason",
        ),
        comment="The durable run history: one row per event of a history-keeping AI System's run",
    )
    op.create_index("ix_run_event_facts_run_action", "run_event_facts",
                    ["tenant_id", "root_task_id", "action", "seq"])
    op.create_index("ix_run_event_facts_log", "run_event_facts", ["tenant_id", "proxy_log_id"])
    op.create_index("ix_run_event_facts_time", "run_event_facts", ["tenant_id", "occurred_at"])
    op.create_index("ix_run_event_facts_inputs_kid", "run_event_facts", ["inputs_hmac_kid"],
                    postgresql_where=sa.text("inputs_hmac_kid IS NOT NULL"))
    op.create_index("ix_run_event_facts_facts_kid", "run_event_facts", ["facts_hmac_kid"],
                    postgresql_where=sa.text("facts_hmac_kid IS NOT NULL"))

    op.create_table(
        "run_policy_decisions",
        sa.Column("tenant_id", sa.String(length=255), nullable=False, comment="Tenant of the run"),
        sa.Column("root_task_id", sa.String(length=255), nullable=False, comment="The run"),
        sa.Column("seq", sa.Integer(), nullable=False, comment="The judged step's event"),
        sa.Column("proxy_log_id", sa.String(length=255), nullable=False, comment="The step's sealed audit row"),
        sa.Column("ai_system_id", sa.String(length=255), nullable=False,
                  comment="The AI System whose policy decided"),
        sa.Column("policy_id", sa.String(length=64), nullable=False, comment="The policy"),
        sa.Column("policy_version", sa.Integer(), nullable=False, comment="The policy's version when it decided"),
        sa.Column("kind", sa.String(length=24), nullable=False, comment="The policy's kind"),
        sa.Column("verdict", sa.String(length=24), nullable=False, comment="pass, deny, approval_required or warn"),
        sa.Column("mode", sa.String(length=8), nullable=False, comment="audit or enforce"),
        sa.Column("reason", sa.String(length=32), nullable=True, comment="Why the rule failed; NULL for a pass"),
        sa.Column("relied_on_seqs", postgresql.ARRAY(sa.Integer()), nullable=False,
                  comment="The events the verdict rested on, ascending, at most 64"),
        sa.Column("correlation_ref", sa.String(length=512), nullable=True,
                  comment="The correlation the verdict was judged under"),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=False, comment="Gateway clock at the decision"),
        sa.PrimaryKeyConstraint("tenant_id", "root_task_id", "seq", "policy_id", name="pk_run_policy_decisions"),
        sa.CheckConstraint("verdict IN ('pass','deny','approval_required','warn')",
                           name="ck_run_policy_decisions_verdict"),
        sa.CheckConstraint("mode IN ('audit','enforce')", name="ck_run_policy_decisions_mode"),
        sa.CheckConstraint(f"kind IN {KINDS}", name="ck_run_policy_decisions_kind"),
        sa.CheckConstraint(
            "cardinality(relied_on_seqs) <= 64 AND 1 <= ALL (relied_on_seqs) AND 100000 >= ALL (relied_on_seqs)",
            name="ck_run_policy_decisions_relied",
        ),
        sa.CheckConstraint("seq BETWEEN 1 AND 100000", name="ck_run_policy_decisions_seq"),
        sa.CheckConstraint("policy_version >= 1", name="ck_run_policy_decisions_policy_version"),
        sa.CheckConstraint(f"policy_id ~ '{POLICY_ID}'", name="ck_run_policy_decisions_policy_id"),
        sa.CheckConstraint("reason IS NULL OR reason ~ '^[a-z_]{1,32}$'", name="ck_run_policy_decisions_reason"),
        comment="Run-policy decisions: each policy's verdict on each judged step, with what it relied on",
    )
    op.create_index("ix_run_policy_decisions_policy", "run_policy_decisions",
                    ["tenant_id", "ai_system_id", "policy_id", "decided_at"])
    op.create_index("ix_run_policy_decisions_log", "run_policy_decisions", ["tenant_id", "proxy_log_id"])

    op.create_table(
        "run_policy_named_actions",
        _tenant("Tenant"),
        _system("The AI System whose policies name the pattern"),
        sa.Column("pattern", sa.String(length=512), nullable=False, comment="A canonical action or an applies_to glob"),
        _stamp("named_at", "When the pattern became referenced (database clock)"),
        sa.PrimaryKeyConstraint("tenant_id", "group_id", "pattern", name="pk_run_policy_named_actions"),
        sa.CheckConstraint("length(pattern) BETWEEN 1 AND 512", name="ck_run_policy_named_actions_pattern"),
        comment="The actions an AI System's run policies name: their steps are written before they act",
    )

    op.create_table(
        "mcp_server_tool_fact_trust",
        _tenant("Tenant"),
        sa.Column("mcp_server_id", sa.String(length=255), sa.ForeignKey("mcp_servers.id", ondelete="CASCADE"),
                  nullable=False, comment="The MCP server"),
        sa.Column("tool_name", sa.String(length=255), nullable=False, comment="The exact MCP tool name (no glob)"),
        sa.Column("trusted", sa.Boolean(), nullable=False,
                  comment="true: the tool's results are facts even on an untrusted server; false: never, even on a trusted one"),
        _stamp("created_at", "When the override was set"),
        _stamp("updated_at", "When the override last changed"),
        *_authorship(),
        sa.PrimaryKeyConstraint("tenant_id", "mcp_server_id", "tool_name", name="pk_mcp_server_tool_fact_trust"),
        sa.CheckConstraint("length(tool_name) BETWEEN 1 AND 255", name="ck_mcp_server_tool_fact_trust_tool"),
        comment="Per-tool overrides of an MCP server's trusted_fact_source",
    )

    for table, comment in (
        ("mcp_servers", "The operator trusts this server's results as facts run policies may rely on"),
        ("agent_skills", "The operator trusts this skill's outputs as facts run policies may rely on"),
        ("agent_cards", "The operator trusts this agent's task results as facts run policies may rely on"),
    ):
        op.add_column(table, sa.Column("trusted_fact_source", sa.Boolean(), nullable=False,
                                       server_default="false", comment=comment))

    for name, comment in (
        ("run_policy_denial_count", "Enforce deny verdicts of run policies that refused a step"),
        ("run_policy_hold_count", "Enforce approval_required verdicts of run policies that held a step"),
        ("run_policy_audit_hit_count", "Audit-mode run-policy verdicts other than pass"),
        ("run_history_events",
         "Events recorded for the run so far (set when it crosses a level, and at finalisation)"),
    ):
        op.add_column("ai_system_runs", sa.Column(name, sa.Integer(), nullable=False, server_default="0",
                                                  comment=comment))
    op.add_column("ai_system_runs", sa.Column(
        "run_history_level", sa.SmallInteger(), nullable=False, server_default="0",
        comment="0; 80 when the run reached 80 % of a published history limit; 100 when it reached one",
    ))
    op.add_column("ai_system_runs", sa.Column(
        "run_history_incomplete", sa.Boolean(), nullable=False, server_default="false",
        comment="A cold read of the run's history found a lost row it could not rule out",
    ))
    op.create_check_constraint(
        "ck_ai_system_runs_run_policy_counts", "ai_system_runs",
        "run_policy_denial_count >= 0 AND run_policy_hold_count >= 0 AND run_policy_audit_hit_count >= 0",
    )
    op.create_check_constraint(
        "ck_ai_system_runs_history_events", "ai_system_runs", "run_history_events BETWEEN 0 AND 100000",
    )
    op.create_check_constraint(
        "ck_ai_system_runs_history_level", "ai_system_runs", "run_history_level IN (0,80,100)",
    )
    op.add_column("resource_groups", sa.Column(
        "a2a_pending_timeout_seconds", sa.Integer(), nullable=True,
        comment=(
            "Seconds a dispatched A2A step of this AI System may wait for its task's terminal state "
            "before its run-history event is final error (reason a2a_pending_timeout). NULL = platform "
            "default (3600 s); 60 to 86400."
        ),
    ))
    op.create_check_constraint(
        "ck_resource_groups_a2a_pending_timeout", "resource_groups",
        "a2a_pending_timeout_seconds IS NULL OR a2a_pending_timeout_seconds BETWEEN 60 AND 86400",
    )
    op.add_column("batch_jobs", sa.Column(
        "run_event_parked", postgresql.JSONB(none_as_null=True), nullable=True,
        comment=(
            "The job's model-call step in its run's history, pending until the job's results are fetched or "
            "the job ends ({parked, due_ms}; NULL once completed, or for a system that keeps no history)"
        ),
    ))
    op.create_check_constraint(
        "ck_batch_jobs_run_event_parked", "batch_jobs",
        "run_event_parked IS NULL OR (jsonb_typeof(run_event_parked) = 'object' "
        "AND jsonb_typeof(run_event_parked->'parked') = 'object' "
        "AND jsonb_typeof(run_event_parked->'due_ms') = 'number')",
    )
    # A run's platform idle window is 24 hours.
    op.alter_column("resource_groups", "run_idle_timeout_seconds", existing_type=sa.Integer(),
                    existing_nullable=True, comment=IDLE_COMMENT, existing_comment=IDLE_COMMENT_BEFORE)


def downgrade() -> None:
    op.drop_constraint("ck_batch_jobs_run_event_parked", "batch_jobs", type_="check")
    op.drop_column("batch_jobs", "run_event_parked")
    op.drop_constraint("ck_resource_groups_a2a_pending_timeout", "resource_groups", type_="check")
    op.drop_column("resource_groups", "a2a_pending_timeout_seconds")
    op.alter_column("resource_groups", "run_idle_timeout_seconds", existing_type=sa.Integer(),
                    existing_nullable=True, comment=IDLE_COMMENT_BEFORE, existing_comment=IDLE_COMMENT)
    op.drop_constraint("ck_ai_system_runs_history_level", "ai_system_runs", type_="check")
    op.drop_constraint("ck_ai_system_runs_history_events", "ai_system_runs", type_="check")
    op.drop_constraint("ck_ai_system_runs_run_policy_counts", "ai_system_runs", type_="check")
    for name in ("run_history_incomplete", "run_history_level", "run_history_events", "run_policy_audit_hit_count",
                 "run_policy_hold_count", "run_policy_denial_count"):
        op.drop_column("ai_system_runs", name)
    for table in ("agent_cards", "agent_skills", "mcp_servers"):
        op.drop_column(table, "trusted_fact_source")
    op.drop_table("mcp_server_tool_fact_trust")
    op.drop_table("run_policy_named_actions")
    op.drop_index("ix_run_policy_decisions_log", table_name="run_policy_decisions")
    op.drop_index("ix_run_policy_decisions_policy", table_name="run_policy_decisions")
    op.drop_table("run_policy_decisions")
    op.drop_index("ix_run_event_facts_facts_kid", table_name="run_event_facts")
    op.drop_index("ix_run_event_facts_inputs_kid", table_name="run_event_facts")
    op.drop_index("ix_run_event_facts_time", table_name="run_event_facts")
    op.drop_index("ix_run_event_facts_log", table_name="run_event_facts")
    op.drop_index("ix_run_event_facts_run_action", table_name="run_event_facts")
    op.drop_table("run_event_facts")
    op.drop_table("run_fact_extractors")
    op.drop_index("ix_run_policies_group", table_name="run_policies")
    op.drop_table("run_policies")
