# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Declared outcomes — the wire contract

Every value here crosses a repository boundary: the Rust core WRITES
`outcome_conformance`, `error_cause` and the run class at finalize and reads
the header; the control plane validates the catalogue, reads the columns and
grades. The literals are pinned by `tests/test_wire_contract.py` and by the
core's own pin, so neither side can change one alone.

Three questions are answered separately for every finished run:

  1. *Did it complete without errors?* — `terminal_state` (+ `error_cause`),
     the gateway's word;
  2. *Was the outcome one the contract declares?* — `outcome_conformance`,
     the gateway checking the agent's `X-Brutor-Outcome-Id`;
  3. *Does the outcome count toward the operating baseline?* —
     `outcome_counts_toward_baseline`, the contract's word.

How those three answers combine into ONE class is defined once, in
`app/services/ai_system_outcomes.py`.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List

# ---------------------------------------------------------------------------
# Wire names
# ---------------------------------------------------------------------------

#: Request header on the run-closing call; response header on an A2A
#: delegate's response.
OUTCOME_ID_HEADER = "X-Brutor-Outcome-Id"
#: Response header the gateway adds to the response it returns to an A2A caller.
OUTCOME_CONFORMANCE_HEADER = "X-Brutor-Outcome-Conformance"
#: Body field of `POST /v1/runs/{root}/end`.
OUTCOME_ID_BODY_FIELD = "outcome_id"
#: Final A2A `Task` metadata keys (streamed / async delegation).
TASK_METADATA_OUTCOME_ID = "brutor.outcome.id"
TASK_METADATA_OUTCOME_CONFORMANCE = "brutor.outcome.conformance"
#: OTel root-span attribute read by OTel ingest.
OTEL_OUTCOME_ID_ATTR = "brutor.outcome.id"

#: One part of an outcome id: an outcome or a variant.
OUTCOME_PART_PATTERN = r"[a-z0-9_-]{1,48}"
#: `<outcome>` or `<outcome>.<variant>`.
OUTCOME_ID_PATTERN = rf"^{OUTCOME_PART_PATTERN}(\.{OUTCOME_PART_PATTERN})?$"
OUTCOME_ID_RE = re.compile(OUTCOME_ID_PATTERN)
OUTCOME_PART_RE = re.compile(rf"^{OUTCOME_PART_PATTERN}$")
#: A malformed value on a proxy call is stored verbatim, truncated to this.
OUTCOME_ID_MAX_STORED = 128

# ---------------------------------------------------------------------------
# Question 2 — conformance (`outcome_conformance`)
# ---------------------------------------------------------------------------

CONFORMANCE_DECLARED = "declared"
CONFORMANCE_UNDECLARED = "undeclared"
CONFORMANCE_UNREPORTED = "unreported"
OUTCOME_CONFORMANCES = (CONFORMANCE_DECLARED, CONFORMANCE_UNDECLARED, CONFORMANCE_UNREPORTED)

#: How a delegate's reported outcome basis was judged against its catalogue:
#: `none` (the outcome declares no basis requirement), `ok`, `capped` (the
#: reported expiry was capped by the contract), `missing` (required and not
#: reported), `invalid` (reported and refused). NULL = not judged.
BASIS_NONE = "none"
BASIS_OK = "ok"
BASIS_CAPPED = "capped"
BASIS_MISSING = "missing"
BASIS_INVALID = "invalid"
BASIS_CONFORMANCES = (BASIS_NONE, BASIS_OK, BASIS_CAPPED, BASIS_MISSING, BASIS_INVALID)
#: The basis conformances that are deviations: the delegate did not give a
#: basis a caller may rely on although its contract asked for one.
BASIS_DEVIATIONS = (BASIS_MISSING, BASIS_INVALID)

# ---------------------------------------------------------------------------
# The outcome basis — what a delegate says its outcome rests on
# ---------------------------------------------------------------------------
#
# The gateway parses, judges and seals the basis (the control plane ships no
# parser); these are the names and limits both sides agree on.

#: Response header a delegate sends with its outcome; the gateway replaces
#: it with the checked basis on the reply it returns to the caller.
OUTCOME_BASIS_HEADER = "X-Brutor-Outcome-Basis"
#: Response header the gateway adds: how the basis was judged.
OUTCOME_BASIS_CONFORMANCE_HEADER = "X-Brutor-Outcome-Basis-Conformance"
#: Final A2A `Task` metadata keys of the same two values.
TASK_METADATA_OUTCOME_BASIS = "brutor.outcome.basis"
TASK_METADATA_OUTCOME_BASIS_CONFORMANCE = "brutor.outcome.basis_conformance"

BASIS_FIELD_RECORD = "record"
BASIS_FIELD_AS_OF = "as_of"
BASIS_FIELD_RULESET = "ruleset"
BASIS_FIELD_EXPIRES = "expires"
#: The basis fields, in the canonical order every list of them is written in.
BASIS_FIELDS = (BASIS_FIELD_RECORD, BASIS_FIELD_AS_OF, BASIS_FIELD_RULESET, BASIS_FIELD_EXPIRES)

#: The limits of a reported basis (the gateway enforces them; the catalogue
#: and erasure by record use the record grammar).
MAX_BASIS_BYTES = 1024
MAX_BASIS_RECORDS = 8
MAX_RECORD_KIND = 64
MAX_RECORD_ID = 128
MAX_RECORD_VERSION = 64
MAX_RULESET_NAME = 64
MAX_RULESET_VERSION = 64
#: How far ahead of the gateway's clock an `as_of` may be.
AS_OF_FUTURE_SKEW_SECONDS = 60
#: The longest a basis may be relied on: the ceiling of a catalogue's
#: `max_validity_seconds`, and the cap of an outcome that declares no basis.
MAX_VALIDITY_SECONDS = 86400

#: A record kind and a record id, as a delegate names a business record.
RECORD_KIND_PATTERN = rf"^[A-Za-z0-9._-]{{1,{MAX_RECORD_KIND}}}$"
RECORD_ID_PATTERN = rf"^[A-Za-z0-9._:-]{{1,{MAX_RECORD_ID}}}$"
RECORD_KIND_RE = re.compile(RECORD_KIND_PATTERN)
RECORD_ID_RE = re.compile(RECORD_ID_PATTERN)

#: The problem of a basis the gateway could not seal because the tenant's
#: record-id key could not be read: a gateway fault, not the delegate's, so
#: it is left out of the delegate's health and of the Inbox finding.
PROBLEM_RECORD_KEY_UNAVAILABLE = "record_key_unavailable"
#: Every problem code an `invalid` basis carries, in precedence order.
BASIS_PROBLEMS = (
    "multiple_values", "not_a_string", "too_long", "not_ascii",
    "malformed_entry", "unknown_field", "duplicate_field", "too_many_records",
    "bad_record", "duplicate_record", "bad_timestamp", "bad_ruleset",
    "as_of_in_future", "expires_before_as_of",
    "signature_invalid", "signature_required",
    "unreadable", PROBLEM_RECORD_KEY_UNAVAILABLE,
)

# ---------------------------------------------------------------------------
# Record ids sealed as keyed hashes
# ---------------------------------------------------------------------------
#
# The audit chain seals a record id only as HMAC-SHA256 under the tenant's
# record-id key: `rid1:<kid>:<64 lowercase hex>`, where `kid` is the id of the
# keyring version the key was derived from; the raw basis text as
# `rraw1:<kid>:<hex>`. The MAC input is the domain, the tenant id, the kind
# and the id (the raw text), each separated by one zero byte.

RECORD_ID_HMAC_DOMAIN = "brutor-record-id/1"
RAW_HMAC_DOMAIN = "brutor-outcome-basis-raw/1"
RECORD_ID_HMAC_PREFIX = "rid1"
RAW_HMAC_PREFIX = "rraw1"
KEY_PURPOSE_RECORD_ID = "record_id"
#: A sealed record id and a sealed raw text, exactly as the database CHECK
#: on the sealed basis admits them.
#: The key id a sealed value carries: a keyring version id in the keyring's
#: own grammar (3 to 48 characters of a-z, 0-9 and -, starting with a
#: letter; `kr-` and 12 hex digits, or `boot-` and 16 for a bootstrap).
SEALING_KID_PATTERN = r"[a-z][a-z0-9-]{2,47}"
SEALING_KID_RE = re.compile(rf"^{SEALING_KID_PATTERN}$")
SEALED_RECORD_ID_RE = re.compile(rf"^{RECORD_ID_HMAC_PREFIX}:({SEALING_KID_PATTERN}):[0-9a-f]{{64}}$")
SEALED_RAW_RE = re.compile(rf"^{RAW_HMAC_PREFIX}:({SEALING_KID_PATTERN}):[0-9a-f]{{64}}$")

# ---------------------------------------------------------------------------
# The delegate's signature over its basis (a detached JWS)
# ---------------------------------------------------------------------------
#
# A delegate may sign its basis value with a detached JWS (RFC 7515
# Appendix F) under a key registered on its agent card
# (`outcome_signing_jwks`). The chain seals only the verdict,
# `basis_signature`: `verified`, `invalid` or `absent`, and the key id of a
# registered key; never the token.

OUTCOME_BASIS_SIGNATURE_HEADER = "X-Brutor-Outcome-Basis-Signature"
TASK_METADATA_OUTCOME_BASIS_SIGNATURE = "brutor.outcome.basis_signature"
BASIS_SIGNATURE_TYP = "brutor-outcome-basis+jws"
SIGNATURE_VERIFIED = "verified"
SIGNATURE_INVALID = "invalid"
SIGNATURE_ABSENT = "absent"
BASIS_SIGNATURE_VERDICTS = (SIGNATURE_VERIFIED, SIGNATURE_INVALID, SIGNATURE_ABSENT)
BASIS_SIGNATURE_ALGS = ("ES256", "EdDSA")
MAX_BASIS_SIGNATURE_BYTES = 2048
#: At most this many keys in one card's outcome-signing key set.
MAX_OUTCOME_SIGNING_KEYS = 8
#: A registered key's id; the only delegate-chosen text a sealed verdict holds.
SIGNING_KID_PATTERN = r"^[A-Za-z0-9._-]{1,64}$"
SIGNING_KID_RE = re.compile(SIGNING_KID_PATTERN)

# ---------------------------------------------------------------------------
# The opt-in `delegate_basis` health signal of a delegate AI System
# ---------------------------------------------------------------------------

#: Under this many measured served outcomes the signal is "not measured".
DELEGATE_BASIS_MIN_SEGMENTS = 20
#: A deviation share at or under this scores 1.0.
DELEGATE_BASIS_WARN_SHARE = 0.01
#: At or under this 0.5; above it 0.0.
DELEGATE_BASIS_FAIL_SHARE = 0.05

# ---------------------------------------------------------------------------
# Question 1 — why an execution failed (`error_cause`)
# ---------------------------------------------------------------------------
#
# Set iff terminal_state ∈ {errored, exhausted}. In the order of precedence
# the core applies when deriving the cause from the failing call (the last
# unsuccessful action before close).

CAUSE_BLOCKED_BY_POLICY = "blocked_by_policy"
CAUSE_RATE_LIMITED = "rate_limited"
CAUSE_MODEL_UNAVAILABLE = "model_unavailable"
CAUSE_MODEL_REJECTED = "model_rejected"
CAUSE_TOOL_FAILED = "tool_failed"
CAUSE_SKILL_FAILED = "skill_failed"
CAUSE_AGENT_UNREACHABLE = "agent_unreachable"
CAUSE_DELEGATE_DEVIATED = "delegate_deviated"
CAUSE_ITERATION_LIMIT = "iteration_limit"
CAUSE_CLIENT_REPORTED = "client_reported"

ERROR_CAUSES = (
    CAUSE_BLOCKED_BY_POLICY,
    CAUSE_RATE_LIMITED,
    CAUSE_MODEL_UNAVAILABLE,
    CAUSE_MODEL_REJECTED,
    CAUSE_TOOL_FAILED,
    CAUSE_SKILL_FAILED,
    CAUSE_AGENT_UNREACHABLE,
    CAUSE_DELEGATE_DEVIATED,
    CAUSE_ITERATION_LIMIT,
    CAUSE_CLIENT_REPORTED,
)

#: How health reasons and the Errors tab name a cause.
ERROR_CAUSE_LABELS: Dict[str, str] = {
    CAUSE_BLOCKED_BY_POLICY: "blocked by policy",
    CAUSE_RATE_LIMITED: "rate limited",
    CAUSE_MODEL_UNAVAILABLE: "model unavailable",
    CAUSE_MODEL_REJECTED: "model rejected the request",
    CAUSE_TOOL_FAILED: "tool failed",
    CAUSE_SKILL_FAILED: "skill failed",
    CAUSE_AGENT_UNREACHABLE: "delegate agent unreachable",
    CAUSE_DELEGATE_DEVIATED: "delegate answered outside its contract",
    CAUSE_ITERATION_LIMIT: "iteration limit reached",
    CAUSE_CLIENT_REPORTED: "client reported an error",
}

# ---------------------------------------------------------------------------
# The run class — the ONE classification (`ai_system_outcomes.run_class`)
# ---------------------------------------------------------------------------

RUN_SUCCESS = "success"
RUN_NO_WORK = "no_work"
RUN_DEVIATION = "deviation"
RUN_FAILED = "failed"
RUN_NOT_DECISIVE = "not_decisive"
RUN_CLASSES = (RUN_SUCCESS, RUN_NO_WORK, RUN_DEVIATION, RUN_FAILED, RUN_NOT_DECISIVE)

# ---------------------------------------------------------------------------
# The catalogue document (`resource_groups.declared_outcomes`, closure
# section `outcomes`)
# ---------------------------------------------------------------------------

CLOSURE_SECTION_OUTCOMES = "outcomes"
MAX_OUTCOMES = 32
MAX_VARIANTS = 32
LABEL_MAX = 128
DESCRIPTION_MAX = 2000

EXPECT_MAX_ACTIONS = "max_actions"
EXPECT_MAX_MODEL_CALLS = "max_model_calls"
EXPECT_MAX_COST_USD = "max_cost_usd"
EXPECT_REQUIRES_CAPABILITIES = "requires_capabilities"
EXPECT_FORBIDS_CAPABILITIES = "forbids_capabilities"
#: The `expect` vocabulary — anything else is a 422.
EXPECT_KEYS = (
    EXPECT_MAX_ACTIONS,
    EXPECT_MAX_MODEL_CALLS,
    EXPECT_MAX_COST_USD,
    EXPECT_REQUIRES_CAPABILITIES,
    EXPECT_FORBIDS_CAPABILITIES,
)
#: Upper bounds (`max_*`): raising one loosens what the run may do.
EXPECT_MAX_KEYS = (EXPECT_MAX_ACTIONS, EXPECT_MAX_MODEL_CALLS, EXPECT_MAX_COST_USD)
EXPECT_INT_KEYS = (EXPECT_MAX_ACTIONS, EXPECT_MAX_MODEL_CALLS)
EXPECT_LIST_KEYS = (EXPECT_REQUIRES_CAPABILITIES, EXPECT_FORBIDS_CAPABILITIES)

STARTER_TASK_COMPLETED = "task_completed"
STARTER_NOTHING_TO_DO = "nothing_to_do"


def starter_catalogue() -> List[Dict[str, Any]]:
    """The editable draft every new AI System gets: one outcome
    that is the work, one that is "nothing to do" with the no-work evidence.
    A fresh list on every call — callers store it."""
    return [
        {
            "id": STARTER_NOTHING_TO_DO,
            "label": "Nothing to do",
            "counts_toward_baseline": False,
            "expect": {
                EXPECT_MAX_ACTIONS: 2,
                EXPECT_MAX_MODEL_CALLS: 0,
                EXPECT_MAX_COST_USD: 0,
            },
        },
        {
            "id": STARTER_TASK_COMPLETED,
            "label": "Task completed",
            "counts_toward_baseline": True,
        },
    ]


#: The members of a catalogue outcome's `basis`.
BASIS_SPEC_REQUIRE = "require"
BASIS_SPEC_MAX_VALIDITY = "max_validity_seconds"
#: Opt-in: an outcome whose basis must be signed by the delegate.
BASIS_SPEC_REQUIRE_SIGNATURE = "require_signature"
BASIS_SPEC_KEYS = (BASIS_SPEC_REQUIRE, BASIS_SPEC_MAX_VALIDITY, BASIS_SPEC_REQUIRE_SIGNATURE)


__all__ = [
    "AS_OF_FUTURE_SKEW_SECONDS",
    "BASIS_CAPPED",
    "BASIS_DEVIATIONS",
    "BASIS_FIELDS",
    "BASIS_INVALID",
    "BASIS_MISSING",
    "BASIS_NONE",
    "BASIS_OK",
    "BASIS_PROBLEMS",
    "BASIS_SPEC_KEYS",
    "BASIS_SPEC_REQUIRE_SIGNATURE",
    "DELEGATE_BASIS_FAIL_SHARE",
    "DELEGATE_BASIS_MIN_SEGMENTS",
    "DELEGATE_BASIS_WARN_SHARE",
    "KEY_PURPOSE_RECORD_ID",
    "MAX_BASIS_BYTES",
    "MAX_BASIS_RECORDS",
    "MAX_RECORD_ID",
    "MAX_RECORD_KIND",
    "MAX_RECORD_VERSION",
    "MAX_RULESET_NAME",
    "MAX_RULESET_VERSION",
    "MAX_VALIDITY_SECONDS",
    "OUTCOME_BASIS_CONFORMANCE_HEADER",
    "OUTCOME_BASIS_HEADER",
    "PROBLEM_RECORD_KEY_UNAVAILABLE",
    "RAW_HMAC_DOMAIN",
    "RAW_HMAC_PREFIX",
    "RECORD_ID_HMAC_DOMAIN",
    "RECORD_ID_HMAC_PREFIX",
    "TASK_METADATA_OUTCOME_BASIS",
    "TASK_METADATA_OUTCOME_BASIS_CONFORMANCE",
    "CAUSE_AGENT_UNREACHABLE",
    "CAUSE_BLOCKED_BY_POLICY",
    "CAUSE_CLIENT_REPORTED",
    "CAUSE_DELEGATE_DEVIATED",
    "CAUSE_ITERATION_LIMIT",
    "CAUSE_MODEL_REJECTED",
    "CAUSE_MODEL_UNAVAILABLE",
    "CAUSE_RATE_LIMITED",
    "CAUSE_SKILL_FAILED",
    "CAUSE_TOOL_FAILED",
    "CLOSURE_SECTION_OUTCOMES",
    "CONFORMANCE_DECLARED",
    "CONFORMANCE_UNDECLARED",
    "CONFORMANCE_UNREPORTED",
    "ERROR_CAUSES",
    "ERROR_CAUSE_LABELS",
    "EXPECT_KEYS",
    "OUTCOME_CONFORMANCES",
    "BASIS_CONFORMANCES",
    "OUTCOME_CONFORMANCE_HEADER",
    "OUTCOME_ID_HEADER",
    "OUTCOME_ID_PATTERN",
    "OUTCOME_ID_RE",
    "RUN_CLASSES",
    "RUN_DEVIATION",
    "RUN_FAILED",
    "RUN_NOT_DECISIVE",
    "RUN_NO_WORK",
    "RUN_SUCCESS",
    "starter_catalogue",
]
