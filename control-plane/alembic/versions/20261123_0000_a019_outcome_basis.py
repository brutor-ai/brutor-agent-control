# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""The outcome basis: what a delegate says its outcome rests on, sealed; the chain format v6.

* `proxy_logs.outcome_basis` (JSONB, sealed: record ids and the raw text as
  keyed hashes, never in the clear), `outcome_basis_conformance` (sealed)
  and `outcome_basis_clear` (the clear record ids and raw text; outside the
  chain, erasable). CHECKs: the conformance vocabulary, an object, a basis
  only on a row with an outcome, the sealed form (no clear record id or raw
  text can be sealed, whatever the writer does), and a clear basis only
  beside a sealed one. The sealed form names its members: an `id_hmac` is a
  string of the keyed-hash form, and neither the basis nor a record carries
  a member the form does not define. A partial GIN index finds the rows of
  one record.
* `proxy_logs.run_policy_decisions` (JSONB, sealed): the run-policy decisions
  taken on the step. Its CHECK holds the shape: a non-empty array of
  decisions, each with exactly the defined members, a closed vocabulary for
  kind, mode and verdict, and bounded integers.
* The chain-version CHECK becomes `('v6')`.
* `agent_cards.outcome_signing_jwks` (JSONB): the public keys (a JWK Set)
  the agent signs its outcome basis with. The CHECK holds the outer shape
  (an object whose `keys` is an array of objects); the key rules are the
  control plane's validation on every write.
* `ai_system_run_segments.outcome_basis` and `outcome_basis_conformance`
  (the sealed form only), `ai_system_runs.delegate_basis_deviation_count`,
  `resource_groups.delegate_basis_health`, `ai_system_health.delegate_basis_score`.

No data is migrated.

Revision ID: a019_outcome_basis
Revises: a018_identity_detection
Create Date: 2026-11-23
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "a019_outcome_basis"
down_revision: Union[str, None] = "a018_identity_detection"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

CONFORMANCES = "('none','ok','capped','missing','invalid')"

SEALED_FORM = (
    "outcome_basis IS NULL OR (NOT (outcome_basis ? 'raw') AND NOT jsonb_path_exists(outcome_basis, '$.re"
    "cords[*].id') AND NOT jsonb_path_exists(outcome_basis, '$.records[*] ? (!(exists(@.id_hmac)) || @.id"
    '_hmac.type() != "string" || !(@.id_hmac like_regex "^rid1:[a-z][a-z0-9-]{2,47}:[0-9a-f]{64}$"))\') AN'
    "D (NOT (outcome_basis ? 'raw_hmac') OR outcome_basis->>'raw_hmac' ~ '^rraw1:[a-z][a-z0-9-]{2,47}:[0-"
    "9a-f]{64}$') AND (NOT (outcome_basis ? 'basis_signature') OR (jsonb_typeof(outcome_basis->'basis_sig"
    "nature') = 'object' AND NOT jsonb_path_exists(outcome_basis, '$.basis_signature ? (exists(@.keyvalue"
    '() ? (!(@.key == "verdict" || @.key == "kid"))) || !exists(@.verdict) || @.verdict.type() != "string'
    '" || !(@.verdict == "verified" || @.verdict == "invalid" || @.verdict == "absent") || (exists(@.kid)'
    ' && (@.kid.type() != "string" || !(@.kid like_regex "^[A-Za-z0-9._-]{1,64}$") || @.verdict == "absen'
    't")) || (@.verdict == "verified" && !exists(@.kid)))\'))) AND NOT jsonb_path_exists(outcome_basis, \'$'
    '.keyvalue() ? (!(@.key == "carrier" || @.key == "received_at" || @.key == "basis_signature" || @.key'
    ' == "raw_hmac" || @.key == "problem" || @.key == "records" || @.key == "as_of" || @.key == "ruleset"'
    ' || @.key == "expires" || @.key == "expires_effective" || @.key == "missing"))\') AND NOT jsonb_path_'
    'exists(outcome_basis, \'$.records[*] ? (@.type() != "object" || exists(@.keyvalue() ? (!(@.key == "ki'
    'nd" || @.key == "id_hmac" || @.key == "version"))))\'))'
)

OUTCOME_SIGNING_JWKS_SHAPE = (
    "outcome_signing_jwks IS NULL OR (jsonb_typeof(outcome_signing_jwks) = 'object' AND "
    "COALESCE(jsonb_typeof(outcome_signing_jwks->'keys'), 'none') = 'array' AND NOT jsonb_path_exists(outcome_signing_jwks, "
    "'$.keys[*] ? (@.type() != \"object\")'))"
)

RUN_POLICY_DECISIONS = (
    "run_policy_decisions IS NULL OR (jsonb_typeof(run_policy_decisions) = 'array' AND "
    "jsonb_array_length(run_policy_decisions) >= 1 AND NOT jsonb_path_exists(run_policy_decisions, '$[*] "
    "? (@.type() != \"object\" || exists(@.keyvalue() ? (!(@.key == \"seq\" || @.key == \"policy_id\" || @.key "
    "== \"policy_version\" || @.key == \"ai_system_id\" || @.key == \"kind\" || @.key == \"mode\" || @.key == "
    "\"verdict\" || @.key == \"reason\" || @.key == \"relied_on_seqs\" || @.key == \"correlation_ref\" || @.key "
    "== \"decided_at\"))) || !exists(@.seq) || @.seq.type() != \"number\" || @.seq < 1 || @.seq > 100000 || "
    "@.seq != @.seq.floor() || !exists(@.policy_id) || @.policy_id.type() != \"string\" || !(@.policy_id "
    "like_regex \"^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$\") || !exists(@.policy_version) || "
    "@.policy_version.type() != \"number\" || @.policy_version < 1 || @.policy_version > 2147483647 || "
    "@.policy_version != @.policy_version.floor() || !exists(@.ai_system_id) || @.ai_system_id.type() != "
    "\"string\" || !(@.ai_system_id like_regex \"^.{1,255}$\" flag \"s\") || !exists(@.kind) || @.kind.type() "
    "!= \"string\" || !(@.kind == \"requires\" || @.kind == \"forbids_after\" || @.kind == \"at_most\" || @.kind "
    "== \"sum_at_most\" || @.kind == \"exclusive\" || @.kind == \"once_per\" || @.kind == \"consumes\") || "
    "!exists(@.mode) || @.mode.type() != \"string\" || !(@.mode == \"audit\" || @.mode == \"enforce\") || "
    "!exists(@.verdict) || @.verdict.type() != \"string\" || !(@.verdict == \"pass\" || @.verdict == \"deny\" "
    "|| @.verdict == \"approval_required\" || @.verdict == \"warn\") || (exists(@.reason) && (@.reason.type() "
    "!= \"string\" || !(@.reason like_regex \"^[a-z_]{1,32}$\"))) || !exists(@.relied_on_seqs) || "
    "@.relied_on_seqs.type() != \"array\" || @.relied_on_seqs.size() > 64 || exists(@.relied_on_seqs[*] ? "
    "(@.type() != \"number\" || @ < 1 || @ > 100000 || @ != @.floor())) || (exists(@.correlation_ref) && "
    "(@.correlation_ref.type() != \"string\" || !(@.correlation_ref like_regex \"^(.{1,128}){1,4}$\" flag \"s\"))) || "
    "!exists(@.decided_at) || @.decided_at.type() != \"string\" || !(@.decided_at like_regex "
    "\"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{6}Z$\"))'))"
)


def upgrade() -> None:
    op.add_column("proxy_logs", sa.Column(
        "outcome_basis", postgresql.JSONB(), nullable=True,
        comment=(
            "The basis a delegate reported with its outcome on an outbound A2A row, normalised with "
            "record ids and raw text as keyed hashes; sealed"
        ),
    ))
    op.add_column("proxy_logs", sa.Column(
        "outcome_basis_clear", postgresql.JSONB(), nullable=True,
        comment="The clear record ids and raw text of outcome_basis; outside the audit chain, erasable",
    ))
    op.add_column("proxy_logs", sa.Column(
        "outcome_basis_conformance", sa.String(length=16), nullable=True,
        comment="The basis judged against the delegate's active catalogue at call time; sealed",
    ))
    op.add_column("proxy_logs", sa.Column(
        "run_policy_decisions", postgresql.JSONB(), nullable=True,
        comment=(
            "The run-policy decisions taken on this step, one per applicable policy per judged event, "
            "in (seq, policy_id) order; NULL when no run policy applied; sealed"
        ),
    ))
    op.drop_constraint("ck_proxy_logs_chain_version", "proxy_logs", type_="check")
    op.create_check_constraint("ck_proxy_logs_chain_version", "proxy_logs", "chain_version IN ('v6')")
    op.create_check_constraint(
        "ck_proxy_logs_outcome_basis_conformance", "proxy_logs",
        f"outcome_basis_conformance IS NULL OR outcome_basis_conformance IN {CONFORMANCES}",
    )
    op.create_check_constraint(
        "ck_proxy_logs_outcome_basis_object", "proxy_logs",
        "outcome_basis IS NULL OR jsonb_typeof(outcome_basis) = 'object'",
    )
    op.create_check_constraint(
        "ck_proxy_logs_outcome_basis_needs_outcome", "proxy_logs",
        "(outcome_basis IS NULL AND outcome_basis_conformance IS NULL) OR outcome_id IS NOT NULL",
    )
    op.create_check_constraint("ck_proxy_logs_outcome_basis_sealed_form", "proxy_logs", SEALED_FORM)
    op.create_check_constraint(
        "ck_proxy_logs_outcome_basis_clear_object", "proxy_logs",
        "outcome_basis_clear IS NULL OR (jsonb_typeof(outcome_basis_clear) = 'object' "
        "AND outcome_basis IS NOT NULL)",
    )
    op.create_check_constraint(
        "ck_proxy_logs_run_policy_decisions_sealed_form", "proxy_logs", RUN_POLICY_DECISIONS,
    )
    op.create_index(
        "ix_proxy_logs_outcome_basis_records", "proxy_logs", ["outcome_basis"],
        postgresql_using="gin", postgresql_ops={"outcome_basis": "jsonb_path_ops"},
        postgresql_where=sa.text("outcome_basis IS NOT NULL"),
    )

    op.add_column("ai_system_run_segments", sa.Column(
        "outcome_basis", postgresql.JSONB(), nullable=True,
        comment=(
            "The delegate's sealed-form basis on the call that decided the segment, re-judged against "
            "the segment's contract at finalize; never holds a clear record id"
        ),
    ))
    op.add_column("ai_system_run_segments", sa.Column(
        "outcome_basis_conformance", sa.String(length=16), nullable=True, comment="That re-judgement",
    ))
    op.create_check_constraint(
        "ck_ai_system_run_segments_outcome_basis_conformance", "ai_system_run_segments",
        f"outcome_basis_conformance IS NULL OR outcome_basis_conformance IN {CONFORMANCES}",
    )
    op.create_check_constraint(
        "ck_ai_system_run_segments_outcome_basis_object", "ai_system_run_segments",
        "outcome_basis IS NULL OR jsonb_typeof(outcome_basis) = 'object'",
    )
    op.create_check_constraint(
        "ck_ai_system_run_segments_outcome_basis_sealed_form", "ai_system_run_segments", SEALED_FORM,
    )

    op.add_column("ai_system_runs", sa.Column(
        "delegate_basis_deviation_count", sa.Integer(), nullable=False, server_default="0",
        comment="Segments of this run whose basis conformance is missing or invalid",
    ))
    op.create_check_constraint(
        "ck_ai_system_runs_delegate_basis_deviation_count", "ai_system_runs",
        "delegate_basis_deviation_count >= 0",
    )

    op.add_column("resource_groups", sa.Column(
        "delegate_basis_health", sa.Boolean(), nullable=False, server_default=sa.text("false"),
        comment=(
            "Whether this AI System's basis deviations as a delegate count in its health and "
            "served-call baselines"
        ),
    ))

    op.add_column("agent_cards", sa.Column(
        "outcome_signing_jwks", postgresql.JSONB(), nullable=True,
        comment="The public keys (a JWK Set) this agent signs its outcome basis with; NULL = it signs none",
    ))
    op.create_check_constraint(
        "ck_agent_cards_outcome_signing_jwks_shape", "agent_cards", OUTCOME_SIGNING_JWKS_SHAPE,
    )

    op.add_column("ai_system_health", sa.Column(
        "delegate_basis_score", sa.Float(), nullable=True,
        comment="The delegate_basis signal; NULL when off or not measured",
    ))
    op.create_check_constraint(
        "ck_ai_system_health_delegate_basis_score", "ai_system_health",
        "delegate_basis_score IS NULL OR (delegate_basis_score >= 0 AND delegate_basis_score <= 1)",
    )


def downgrade() -> None:
    op.drop_constraint("ck_agent_cards_outcome_signing_jwks_shape", "agent_cards", type_="check")
    op.drop_column("agent_cards", "outcome_signing_jwks")

    op.drop_constraint("ck_ai_system_health_delegate_basis_score", "ai_system_health", type_="check")
    op.drop_column("ai_system_health", "delegate_basis_score")

    op.drop_column("resource_groups", "delegate_basis_health")

    op.drop_constraint("ck_ai_system_runs_delegate_basis_deviation_count", "ai_system_runs", type_="check")
    op.drop_column("ai_system_runs", "delegate_basis_deviation_count")

    op.drop_constraint("ck_ai_system_run_segments_outcome_basis_sealed_form", "ai_system_run_segments", type_="check")
    op.drop_constraint("ck_ai_system_run_segments_outcome_basis_object", "ai_system_run_segments", type_="check")
    op.drop_constraint("ck_ai_system_run_segments_outcome_basis_conformance", "ai_system_run_segments", type_="check")
    op.drop_column("ai_system_run_segments", "outcome_basis_conformance")
    op.drop_column("ai_system_run_segments", "outcome_basis")

    op.drop_index("ix_proxy_logs_outcome_basis_records", table_name="proxy_logs")
    op.drop_constraint("ck_proxy_logs_run_policy_decisions_sealed_form", "proxy_logs", type_="check")
    op.drop_constraint("ck_proxy_logs_outcome_basis_clear_object", "proxy_logs", type_="check")
    op.drop_constraint("ck_proxy_logs_outcome_basis_sealed_form", "proxy_logs", type_="check")
    op.drop_constraint("ck_proxy_logs_outcome_basis_needs_outcome", "proxy_logs", type_="check")
    op.drop_constraint("ck_proxy_logs_outcome_basis_object", "proxy_logs", type_="check")
    op.drop_constraint("ck_proxy_logs_outcome_basis_conformance", "proxy_logs", type_="check")
    op.drop_constraint("ck_proxy_logs_chain_version", "proxy_logs", type_="check")
    op.create_check_constraint("ck_proxy_logs_chain_version", "proxy_logs", "chain_version IN ('v5')")
    op.drop_column("proxy_logs", "run_policy_decisions")
    op.drop_column("proxy_logs", "outcome_basis_conformance")
    op.drop_column("proxy_logs", "outcome_basis_clear")
    op.drop_column("proxy_logs", "outcome_basis")
