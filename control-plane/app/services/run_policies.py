# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Run policies: validation, storage and the named actions they keep.

A run policy is a rule over what happened earlier in the same run:

* `requires`: the step needs an earlier event (`event`), optionally
  correlated with the step's arguments, within a window, and not undone by a
  later `invalidated_by` event;
* `forbids_after`: the step is refused once such an event happened;
* `at_most`: the step is refused once `n` such events happened;
* `sum_at_most`: the step is refused once the amounts it carries, added to
  the earlier ones of the run, pass `max`;
* `exclusive`: a step of either of two actions is refused once the run took
  the other;
* `once_per`: a step is allowed once for each earlier enabling event;
* `consumes`: the step needs a fresh, conforming outcome from a delegate the
  system depends on, for the record and version it commits.

Any rule may carry a `condition` (a CEL expression over the pending step:
the rule applies only where it holds), and each of its matchers one over
the candidate event (`run_policy_conditions`). After the grammar, a save
compiles every condition in the core and runs the save-time checks against
the system's other rules (`assess`, `run_policy_checks`): a compile error is
a problem, a check that proves an `enforce` rule can never pass refuses it
(`422 run_policy_check_failed`), and every other check comes back with the
saved rule.

`effect` (`deny`, `approval_required`, `warn`) is what a failed rule does and
`mode` whether it acts (`enforce`) or is only recorded (`audit`, the
default). The core judges; this module refuses at save every rule the core
could not judge as written, and reports every problem at once, sorted by path
then problem (`422 run_policy_invalid`, `{path, problem}` each). Advice that
does not stop a save comes back as warnings, `{path, warning}` each.

Every write keeps `run_policy_named_actions` equal to the action patterns the
system's policies reference (enabled or not, either mode) in the same
transaction: a step of a named action is written to the database before it
acts, from the moment the pattern is named. The write then tells the core
(`run_policy` invalidation), which applies it within 30 seconds.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from decimal import Decimal
from types import MappingProxyType
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from sqlalchemy import case, func
from sqlalchemy.orm import Session

from app.constants.run_policies import (
    RUN_POLICY_EFFECTS,
    RUN_POLICY_KINDS,
    RUN_POLICY_MODES,
)
from app.database.models.run_fact_extractor import RunFactExtractor
from app.database.models.run_policy import RunPolicy
from app.database.models.run_policy_decision import RunPolicyDecision
from app.database.models.run_policy_named_action import RunPolicyNamedAction
from app.services.run_policy_conditions import text_ok as condition_text_ok
from app.services.run_policy_grammar import (
    ACTION_PREFIXES,
    GLOB_MAX,
    as_list,
    byte_order,
    glob_match,
    has_control_characters,
    has_wildcard,
    is_action_glob,
    is_canonical_action,
    is_model_action,
    is_plain_scalar,
    is_pointer,
    operand_has_type,
    within_seconds,
)
POLICIES_PER_SYSTEM = 50
WHERE_COUNT = (1, 8)
IN_COUNT = (1, 32)
PAIRS_MAX = 3
N_RANGE = (1, 10_000)
MESSAGE_LEN = (1, 500)
APPLIES_WITHIN_SECONDS = 30
HITS_DAYS = 7
DEFAULT_PROVENANCE = ("gateway_observed",)

#: `sum_at_most`: amounts count in integer micro-units, rounded up, and
#: `max` is above 0 and at most this.
MICRO_SCALE = 6
MAX_BOUND = Decimal(10) ** 12
AMOUNT_PATTERN = re.compile(r"-?[0-9]{1,13}(\.[0-9]{1,18})?")
#: `max_age.seconds` and `consumes.max_age_seconds`.
MAX_AGE_RANGE = (1, 86_400)
#: `consumes.match.ruleset`: how many patterns.
RULESET_PATTERNS = (1, 16)
#: What a `consumes` record kind and a record id may be (the delegate's basis).
RECORD_KIND_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,64}")
RECORD_ID_PATTERN = re.compile(r"[A-Za-z0-9._:-]{1,128}")

_POLICY_ID = re.compile(r"[a-z0-9][a-z0-9-]{1,62}[a-z0-9]")
#: Operators only the compiler of `consumes` writes: authored, they are refused.
COMPILE_ONLY_OPERATORS = ("correlate_record", "pending_any")

CODE_INVALID = "run_policy_invalid"
CODE_CHECK_FAILED = "run_policy_check_failed"
CODE_EXISTS = "run_policy_exists"
CODE_NOT_FOUND = "run_policy_not_found"

#: The operator-facing sentence of every problem, keyed by its name.
PROBLEMS: Dict[str, str] = {
    "unknown_member": "unknown member",
    "required": "required",
    "object": "must be an object",
    "string": "must be a string",
    "boolean": "must be a boolean",
    "id": "must be 3 to 64 lower-case letters, digits and '-', starting and ending with a letter or digit",
    "id_path": "must equal the policy id in the path",
    "kind": "must be requires, forbids_after, at_most, sum_at_most, exclusive, once_per, consumes or confines",
    "during": "must be an object with skill (a skill name or a glob of one) and an optional content_hash",
    "skill_glob": "must be 1 to 128 characters of a-z, 0-9, '-', '*' and '?'",
    "content_hash": "must be the 64 lower-case hex characters of a skill version's content hash",
    "during_required": "a confines policy applies only while a skill is active: during is required",
    "allow_count": "must hold 1 to 64 action patterns",
    "capped_phase": "must be request or response",
    "ruleset_count": "must hold 1 to 16 patterns",
    "number_or_string": "must be a decimal string or a JSON number",
    "effect": "must be deny, approval_required or warn",
    "mode": "must be audit or enforce",
    "message": "must be 1 to 500 characters with no control characters",
    "action": (
        "must be a canonical action: mcp:<server>/<tool>, system:<tool>, skill:<name>, a2a:<card>, "
        "llm:<model> or model:<function>"
    ),
    "action_glob": (
        "must be a canonical action or a glob of one: the prefix written out, then * and ? as wildcards, "
        "at most 256 characters"
    ),
    "action_exact": "must be an exact action (no * or ?)",
    "model_effect": (
        "a model-emitted tool call can only be refused or warned at the inference surface; "
        "place the hold where the tool runs"
    ),
    "phase": "must be request, response or error",
    "model_phase": "a model-emitted tool call is final when the model emits it; only phase request can match it",
    "provenance_list": "must list 1 or more distinct provenances",
    "provenance": "unknown provenance",
    "where_count": "must hold 1 to 8 conditions",
    "cond_operator": "must name exactly one of eq, ne, in, glob",
    "fact_undeclared": "no fact extractor of this AI System declares this fact for this action and phase",
    "operand_type": "must have the declared type of the fact",
    "scalar": "must be a string, number or boolean",
    "in_count": "must hold 1 to 32 values",
    "glob_type": "glob applies only to string facts",
    "glob_sensitive": "glob cannot be used on a sensitive fact",
    "glob_length": "must be at most 256 characters",
    "correlate_count": "must hold 1 to 3 pairs",
    "pair_side": "must name exactly one of event_fact, event_input",
    "pointer": "must be a JSON Pointer: starting with /, at most 256 characters and 16 tokens, no - token",
    "timestamp_correlate": "a timestamp fact cannot be correlated",
    "invalidated_correlate": (
        "must correlate on the same action arguments, in the same order and with the same sensitivity, "
        "as the rule's correlate"
    ),
    "within": "must be an ISO 8601 duration from PT1S to PT24H in hours, minutes and seconds",
    "n": "must be an integer from 1 to 10000",
    "policy_limit": "an AI System has at most 50 run policies",
    "condition": "must be a condition of 1 to 4096 bytes",
}

_COMMON = ("id", "kind", "applies_to", "effect", "mode", "message", "condition", "during")
_KIND_MEMBERS = {
    "requires": ("event", "correlate", "within", "invalidated_by"),
    "forbids_after": ("event", "correlate", "within"),
    "at_most": ("event", "n", "correlate", "within"),
    "sum_at_most": ("event", "sum", "max", "correlate", "within"),
    "exclusive": ("sides", "correlate"),
    "once_per": ("per", "correlate", "within"),
    "consumes": ("outcome", "match", "max_age_seconds"),
    "confines": ("allow",),
}
_REQUIRED = {
    "requires": ("applies_to", "event"),
    "forbids_after": ("applies_to", "event"),
    "at_most": ("applies_to", "event", "n"),
    "sum_at_most": ("applies_to", "event", "sum", "max"),
    "exclusive": ("sides",),
    "once_per": ("applies_to", "per"),
    "consumes": ("applies_to", "outcome", "match"),
    "confines": ("applies_to", "allow"),
}
_ANY_KIND_MEMBERS = tuple(sorted({m for members in _KIND_MEMBERS.values() for m in members}))
#: The members each kind requires: what the contract closure needs of a stored
#: rule to cover it.
REQUIRED_MEMBERS: Mapping[str, Tuple[str, ...]] = MappingProxyType(_REQUIRED)
_PHASES = ("request", "response", "error")
_OPERATORS = ("eq", "ne", "in", "glob")

#: The problems the contract names; each reads as its name (`PROBLEMS` has no
#: sentence for them), and two carry what they are about after a colon.
PROBLEM_NAMES = (
    "sum_action_mismatch", "sum_sensitive", "max_invalid", "sides_count", "sides_same_action",
    "applies_to_not_allowed", "per_same_action", "fresh_until_not_timestamp", "max_age_not_timestamp",
    "max_age_invalid", "operator_invalid", "warn_not_allowed", "self_consumption",
    "dependency_not_shared_service", "outcome_not_expected", "outcome_not_declared", "record_kind_invalid",
    "pointer_invalid", "basis_not_required:<field>", "argument_not_in_schema:<pointer>",
)


class RunPolicyRefusal(Exception):
    """A refused write: the HTTP status, a code, every problem and any
    further members of the refusal (`checks`).

    A problem is `(path, problem)`, or `(path, problem, code)` for one with
    a code of its own (a condition's compile, the limits across rules): it
    then also carries `code` and `field` (the path in dotted form)."""

    def __init__(self, status: int, code: str, message: str, problems: Iterable[Tuple[str, ...]] = (),
                 **extra: Any):
        self.status = status
        self.code = code
        self.message = message
        self.problems = [_problem(*p) for p in sorted(set(problems))]
        self.extra = extra
        super().__init__(message)

    def detail(self) -> Dict[str, Any]:
        out = {"code": self.code, "message": self.message, "problems": self.problems}
        out.update(self.extra)
        return out


def _problem(path: str, problem: str, code: Optional[str] = None) -> Dict[str, str]:
    out = {"path": path, "problem": problem}
    if code is not None:
        out["code"] = code
        out["field"] = path.lstrip("/").replace("/", ".")
    return out


@dataclass
class ValidationContext:
    """What a rule is validated against: the system's extractors (for the
    facts a rule may read), how many other policies it has, the provenances
    and action prefixes this edition knows, and the id in the request path."""

    extractors: Sequence[Dict[str, Any]] = ()
    policy_count: int = 0
    provenances: Sequence[str] = ("gateway_observed", "delegate_reported")
    action_prefixes: Sequence[str] = ACTION_PREFIXES
    path_id: Optional[str] = None
    #: `consumes`: the system's dependency edges `{id, type, card,
    #: expected_outcomes}`, the delegates' active catalogues by card name,
    #: the input property names of a tool or skill by action (`None`: no
    #: schema is known) and the pointers other policies keep sensitive, by
    #: action.
    dependencies: Sequence[Dict[str, Any]] = ()
    catalogues: Dict[str, Any] = field(default_factory=dict)
    schemas: Dict[str, Any] = field(default_factory=dict)
    sensitive_inputs: Dict[str, Sequence[str]] = field(default_factory=dict)

    def declared_fact(self, action: Any, phase: Any, name: Any) -> Optional[Dict[str, Any]]:
        if not isinstance(name, str):
            return None
        for extractor in self.extractors:
            if extractor.get("action") == action and extractor.get("phase") == phase:
                for fact in extractor.get("facts") or ():
                    if fact.get("name") == name:
                        return fact
        return None


@dataclass
class _Problems:
    found: List[Tuple[str, str]] = field(default_factory=list)

    def add(self, path: str, key: str) -> None:
        self.found.append((path, PROBLEMS.get(key, key)))

    def __bool__(self) -> bool:
        return bool(self.found)


def _matcher_valid(m: Any, ctx: ValidationContext) -> bool:
    return (
        isinstance(m, dict)
        and isinstance(m.get("action"), str)
        and is_canonical_action(m["action"], ctx.action_prefixes)
        and m.get("phase") in _PHASES
    )


def canonical_max(value: Any) -> Optional[str]:
    """`max` as its canonical decimal string (no exponent, no trailing
    fractional zeros); None when it is not a decimal string or number in
    `0 < max <= 10^12`, or is finer than a micro-unit (it could not be
    compared exactly)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        if not AMOUNT_PATTERN.fullmatch(value):
            return None
        amount = Decimal(value)
    elif isinstance(value, (int, float)):
        if isinstance(value, float) and (value != value or value in (float("inf"), float("-inf"))):
            return None
        amount = Decimal(repr(value))
    else:
        return None
    if not 0 < amount <= MAX_BOUND:
        return None
    micro = amount * 10**MICRO_SCALE
    if micro != micro.to_integral_value():
        return None
    whole, frac = divmod(int(micro), 10**MICRO_SCALE)
    text = str(whole)
    if frac:
        text += "." + f"{frac:0{MICRO_SCALE}d}".rstrip("0")
    return text


def validate_rule(rule: Any, ctx: ValidationContext) -> Dict[str, Any]:
    """The rule as stored (with `mode` defaulted to `audit`), or a refusal."""
    return validate_rule_with_warnings(rule, ctx)[0]


def validate_rule_with_warnings(rule: Any, ctx: ValidationContext) -> Tuple[Dict[str, Any], List[Dict[str, str]]]:
    """`(the rule as stored, warnings)`, or a refusal. A warning is advice
    that does not stop the save: `{path, warning}`, sorted."""
    if not isinstance(rule, dict):
        raise RunPolicyRefusal(422, CODE_INVALID, "The run policy is not valid.", [("", PROBLEMS["object"])])
    kind = rule.get("kind")
    p = _Problems()
    warnings: List[Dict[str, str]] = []
    known_kind = kind in RUN_POLICY_KINDS
    # An unknown kind is reported once, not as an unknown member of every kind.
    allowed = _COMMON + (_KIND_MEMBERS[kind] if known_kind else _ANY_KIND_MEMBERS)
    if kind == "confines":
        # Judged on the step alone: no condition (the gateway's `scoped`).
        allowed = tuple(m for m in allowed if m != "condition")
    for key in rule:
        if key not in allowed:
            p.add(f"/{key}", "unknown_member")
    for key in ("id", "kind", "effect") + (_REQUIRED[kind] if known_kind else ()):
        if key not in rule:
            p.add(f"/{key}", "required")

    if "id" in rule:
        rid = rule["id"]
        if not isinstance(rid, str) or not _POLICY_ID.fullmatch(rid):
            p.add("/id", "id")
        elif ctx.path_id is not None and rid != ctx.path_id:
            p.add("/id", "id_path")
    if "kind" in rule and not known_kind:
        p.add("/kind", "kind")
    effect = rule.get("effect")
    if "effect" in rule:
        if kind == "consumes" and effect == "warn":
            p.add("/effect", "warn_not_allowed")
        elif effect not in RUN_POLICY_EFFECTS:
            p.add("/effect", "effect")
    if "mode" in rule and rule["mode"] not in RUN_POLICY_MODES:
        p.add("/mode", "mode")
    if "condition" in rule and not condition_text_ok(rule["condition"]):
        p.add("/condition", "condition")
    if "message" in rule:
        message = rule["message"]
        if (
            not isinstance(message, str)
            or not MESSAGE_LEN[0] <= len(message) <= MESSAGE_LEN[1]
            or has_control_characters(message)
        ):
            p.add("/message", "message")

    provenances = set(ctx.provenances)
    applies_action = None
    _validate_during(rule, kind, p)
    if kind == "confines":
        _validate_confines(rule, p)
    elif kind == "exclusive":
        # The policy applies to both sides' actions: it names none of its own.
        if "applies_to" in rule:
            p.add("/applies_to", "applies_to_not_allowed")
    elif "applies_to" in rule:
        applies_action = _validate_applies_to(rule["applies_to"], kind in ("requires", "forbids_after", "at_most"),
                                              ctx, p)
        if applies_action and is_model_action(applies_action) and effect == "approval_required":
            p.add("/effect", "model_effect")

    if kind in ("requires", "forbids_after", "at_most"):
        rule_pairs = None
        if "correlate" in rule:
            rule_pairs = _validate_correlate(rule["correlate"], "/correlate", rule.get("event"), ctx, p)
        if "event" in rule:
            _validate_any_matcher(rule["event"], "/event", ctx, provenances, p)
        if kind == "requires" and "invalidated_by" in rule:
            inv = rule["invalidated_by"]
            _validate_any_matcher(inv, "/invalidated_by", ctx, provenances, p, allow_correlate=True)
            if isinstance(inv, dict) and "correlate" in inv:
                inv_pairs = _validate_correlate(inv["correlate"], "/invalidated_by/correlate", inv, ctx, p)
                # One correlation key space per rule: an invalidation correlates on
                # the rule's own action arguments, or it is uncorrelated.
                if inv_pairs is not None and (
                    "correlate" not in rule or (rule_pairs is not None and inv_pairs != rule_pairs)
                ):
                    p.add("/invalidated_by/correlate", "invalidated_correlate")
        if kind == "at_most" and "n" in rule:
            n = rule["n"]
            if not isinstance(n, int) or isinstance(n, bool) or not N_RANGE[0] <= n <= N_RANGE[1]:
                p.add("/n", "n")
    elif kind == "sum_at_most":
        _validate_sum_at_most(rule, applies_action, ctx, provenances, p)
    elif kind == "exclusive":
        _validate_exclusive(rule, ctx, provenances, p)
    elif kind == "once_per":
        per = rule.get("per")
        if "per" in rule:
            _validate_any_matcher(per, "/per", ctx, provenances, p)
            if applies_action and isinstance(per, dict) and per.get("action") == applies_action:
                p.add("/per/action", "per_same_action")
        if "correlate" in rule:
            _validate_correlate(rule["correlate"], "/correlate", per, ctx, p)
    elif kind == "consumes":
        _validate_consumes(rule, applies_action, ctx, p, warnings)
    if known_kind and kind != "exclusive" and kind != "consumes" and "within" in rule \
            and within_seconds(rule["within"]) is None:
        p.add("/within", "within")
    if ctx.policy_count + 1 > POLICIES_PER_SYSTEM:
        p.add("", "policy_limit")
    if p:
        raise RunPolicyRefusal(422, CODE_INVALID, "The run policy is not valid.", p.found)
    ordered = sorted(warnings, key=lambda w: (byte_order(w["path"]), byte_order(w["warning"])))
    stored = {**rule, "mode": rule.get("mode", "audit")}
    if kind == "sum_at_most":
        stored["max"] = canonical_max(rule["max"])  # stored as its canonical decimal string
    return stored, ordered


#: A skill name or a glob of one, and a version's content hash (manifest v2).
SKILL_GLOB_PATTERN = re.compile(r"[a-z0-9*?-]{1,128}")
CONTENT_HASH_PATTERN = re.compile(r"[0-9a-f]{64}")
#: The most `allow` patterns a `confines` holds.
CONFINES_ALLOW_MAX = 64


def _validate_during(rule: Dict[str, Any], kind: Any, p: _Problems) -> None:
    """The skill selector every kind takes (`during`); required for `confines`."""
    if "during" not in rule:
        if kind == "confines":
            p.add("/during", "during_required")
        return
    during = rule["during"]
    if not isinstance(during, dict):
        p.add("/during", "during")
        return
    for key in during:
        if key not in ("skill", "content_hash"):
            p.add(f"/during/{key}", "unknown_member")
    if "skill" not in during:
        p.add("/during/skill", "required")
    elif not isinstance(during["skill"], str) or not SKILL_GLOB_PATTERN.fullmatch(during["skill"]):
        p.add("/during/skill", "skill_glob")
    if "content_hash" in during and (
        not isinstance(during["content_hash"], str) or not CONTENT_HASH_PATTERN.fullmatch(during["content_hash"])
    ):
        p.add("/during/content_hash", "content_hash")


def _validate_confines(rule: Dict[str, Any], p: _Problems) -> None:
    """A `confines`: what it applies to (any action, `*`, or a glob of one)
    and its allow-list of canonical actions or globs, each once."""
    applies = rule.get("applies_to")
    if "applies_to" in rule:
        if not isinstance(applies, dict):
            p.add("/applies_to", "object")
        else:
            for key in applies:
                if key != "action":
                    p.add(f"/applies_to/{key}", "unknown_member")
            if "action" not in applies:
                p.add("/applies_to/action", "required")
            elif not isinstance(applies["action"], str):
                p.add("/applies_to/action", "string")
            elif applies["action"] != "*" and not is_action_glob(applies["action"]):
                p.add("/applies_to/action", "action_glob")
    if "allow" in rule:
        allow = rule["allow"]
        if not isinstance(allow, list) or not 1 <= len(allow) <= CONFINES_ALLOW_MAX:
            p.add("/allow", "allow_count")
        else:
            seen: Set[str] = set()
            for i, a in enumerate(allow):
                if not isinstance(a, str):
                    p.add(f"/allow/{i}", "string")
                elif not is_action_glob(a) or a in seen:
                    p.add(f"/allow/{i}", "action_glob")
                else:
                    seen.add(a)


def _validate_applies_to(applies: Any, glob_allowed: bool, ctx: ValidationContext, p: _Problems) -> Optional[str]:
    """The action a rule applies to when it is valid: a glob for the kinds that allow one,
    an exact action for the others."""
    if not isinstance(applies, dict):
        p.add("/applies_to", "object")
        return None
    for key in applies:
        if key != "action":
            p.add(f"/applies_to/{key}", "unknown_member")
    if "action" not in applies:
        p.add("/applies_to/action", "required")
        return None
    action = applies["action"]
    if not isinstance(action, str):
        p.add("/applies_to/action", "string")
    elif glob_allowed:
        if is_action_glob(action, ctx.action_prefixes):
            return action
        p.add("/applies_to/action", "action_glob")
    elif has_wildcard(action):
        p.add("/applies_to/action", "action_exact")
    elif not is_canonical_action(action, ctx.action_prefixes):
        p.add("/applies_to/action", "action")
    else:
        return action
    return None


def _strip_matcher(m: Any, base: str, p: _Problems) -> Any:
    """A copy of a matcher without the freshness members (validated apart)
    and without the compile-only operators, each refused as
    `operator_invalid`."""
    if not isinstance(m, dict):
        return m
    out: Dict[str, Any] = {}
    for key, value in m.items():
        if key in ("fresh_until", "max_age"):
            continue
        if key in COMPILE_ONLY_OPERATORS:
            p.add(f"{base}/{key}", "operator_invalid")
            continue
        if key == "where":
            conds = value if isinstance(value, list) else [value]
            keep = []
            for i, cond in enumerate(conds):
                if isinstance(cond, dict) and "glob_any" in cond:
                    p.add(f"{base}/where/{i}" if isinstance(value, list) else f"{base}/where", "operator_invalid")
                    continue
                keep.append(cond)
            if isinstance(value, list):
                if keep or not conds:
                    out[key] = keep
            elif keep:
                out[key] = keep[0]
            continue
        out[key] = value
    return out


def _validate_fresh(m: Any, base: str, ctx: ValidationContext, p: _Problems) -> None:
    """`fresh_until` and `max_age` of a matcher: each reads a timestamp fact
    the matcher's action and phase declare."""
    if not _matcher_valid(m, ctx):
        return
    action, phase = m["action"], m["phase"]
    if "fresh_until" in m:
        fresh = m["fresh_until"]
        if not isinstance(fresh, dict):
            p.add(f"{base}/fresh_until", "object")
        else:
            for key in fresh:
                if key != "fact":
                    p.add(f"{base}/fresh_until/{key}", "unknown_member")
            if "fact" not in fresh:
                p.add(f"{base}/fresh_until/fact", "required")
            else:
                fact = ctx.declared_fact(action, phase, fresh["fact"])
                if fact is None:
                    p.add(f"{base}/fresh_until/fact", "fact_undeclared")
                elif fact["type"] != "timestamp":
                    p.add(f"{base}/fresh_until/fact", "fresh_until_not_timestamp")
    if "max_age" in m:
        age = m["max_age"]
        if not isinstance(age, dict):
            p.add(f"{base}/max_age", "object")
            return
        for key in age:
            if key not in ("from_fact", "seconds"):
                p.add(f"{base}/max_age/{key}", "unknown_member")
        for key in ("from_fact", "seconds"):
            if key not in age:
                p.add(f"{base}/max_age/{key}", "required")
        if "seconds" in age:
            seconds = age["seconds"]
            if isinstance(seconds, bool) or not isinstance(seconds, int) or not MAX_AGE_RANGE[0] <= seconds <= MAX_AGE_RANGE[1]:
                p.add(f"{base}/max_age/seconds", "max_age_invalid")
        if "from_fact" in age:
            fact = ctx.declared_fact(action, phase, age["from_fact"])
            if fact is None:
                p.add(f"{base}/max_age/from_fact", "fact_undeclared")
            elif fact["type"] != "timestamp":
                p.add(f"{base}/max_age/from_fact", "max_age_not_timestamp")


def _validate_any_matcher(m: Any, base: str, ctx: ValidationContext, provenances: Set[str], p: _Problems, *,
                          allow_correlate: bool = False, capped_phase: bool = False) -> None:
    """An event matcher: the grammar, then its freshness members."""
    _validate_matcher(_strip_matcher(m, base, p), base, ctx, provenances, p, allow_correlate=allow_correlate)
    _validate_fresh(m, base, ctx, p)
    if capped_phase and isinstance(m, dict) and m.get("phase") in _PHASES and m["phase"] not in ("request", "response"):
        p.add(f"{base}/phase", "capped_phase")


def _validate_sum_at_most(rule: Dict[str, Any], applies_action: Optional[str], ctx: ValidationContext,
                          provenances: Set[str], p: _Problems) -> None:
    event = rule.get("event")
    if "event" in rule:
        _validate_any_matcher(event, "/event", ctx, provenances, p, capped_phase=True)
        if applies_action and isinstance(event, dict) and isinstance(event.get("action"), str) \
                and event["action"] != applies_action:
            p.add("/event/action", "sum_action_mismatch")
    if "correlate" in rule:
        _validate_correlate(rule["correlate"], "/correlate", event, ctx, p)
    if "sum" in rule:
        pointer = rule["sum"]
        if not is_pointer(pointer):
            p.add("/sum", "pointer")
        else:
            own = [pair for pair in as_list(rule.get("correlate", [])) if isinstance(pair, dict)
                   and pair.get("event_input") == pointer and pair.get("sensitive") is True]
            # An HMAC cannot be added: a pointer another policy keeps sensitive is not summable.
            if own or pointer in (ctx.sensitive_inputs.get(applies_action or "") or ()):
                p.add("/sum", "sum_sensitive")
    if "max" in rule and canonical_max(rule["max"]) is None:
        p.add("/max", "max_invalid")


def _validate_exclusive(rule: Dict[str, Any], ctx: ValidationContext, provenances: Set[str], p: _Problems) -> None:
    if "sides" not in rule:
        return
    sides = rule["sides"]
    if not isinstance(sides, list) or len(sides) != 2:
        p.add("/sides", "sides_count")
        return
    for i, side in enumerate(sides):
        _validate_any_matcher(side, f"/sides/{i}", ctx, provenances, p, capped_phase=True)
    if all(isinstance(side, dict) for side in sides) and sides[0].get("action") == sides[1].get("action"):
        p.add("/sides/1/action", "sides_same_action")
    if "correlate" in rule:
        for side in sides:
            _validate_correlate(rule["correlate"], "/correlate", side, ctx, p)


def _expected(outcome_id: str, expected: Sequence[str]) -> bool:
    """Whether the dependency's `expected_outcomes` cover `outcome_id`: a
    variant id by itself or by its outcome; an outcome-level id by the
    outcome or any of its variants."""
    if "." in outcome_id:
        return outcome_id in expected or outcome_id.split(".", 1)[0] in expected
    return any(x == outcome_id or x.startswith(outcome_id + ".") for x in expected)


def _catalogue_outcome(outcome_id: str, catalogue: Sequence[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    name, _, variant = outcome_id.partition(".")
    for outcome in catalogue:
        if outcome["id"] == name and (not variant or variant in [
            v if isinstance(v, str) else v.get("id") for v in outcome.get("variants") or ()
        ]):
            return outcome
    return None


def _validate_consumes(rule: Dict[str, Any], applies_action: Optional[str], ctx: ValidationContext, p: _Problems,
                       warnings: List[Dict[str, str]]) -> None:
    deps = {d["id"]: d for d in ctx.dependencies}
    outcome = rule.get("outcome")
    dep: Optional[Dict[str, Any]] = None
    outcome_id: Optional[str] = None
    if "outcome" in rule:
        if not isinstance(outcome, dict):
            p.add("/outcome", "object")
        else:
            for key in outcome:
                if key not in ("dependency", "id"):
                    p.add(f"/outcome/{key}", "unknown_member")
            for key in ("dependency", "id"):
                if key not in outcome:
                    p.add(f"/outcome/{key}", "required")
            if "dependency" in outcome:
                edge = deps.get(outcome["dependency"]) if isinstance(outcome["dependency"], str) else None
                if edge is None or edge.get("type") != "shared_service":
                    p.add("/outcome/dependency", "dependency_not_shared_service")
                else:
                    dep = edge
            if "id" in outcome:
                if not isinstance(outcome["id"], str) or not outcome["id"]:
                    p.add("/outcome/id", "string")
                else:
                    outcome_id = outcome["id"]
    if dep and applies_action == "a2a:" + str(dep.get("card")):
        p.add("/applies_to/action", "self_consumption")
    match = rule.get("match")
    record: Optional[Dict[str, Any]] = None
    if "match" in rule:
        if not isinstance(match, dict):
            p.add("/match", "object")
            match = None
        else:
            for key in match:
                if key not in ("record", "ruleset"):
                    p.add(f"/match/{key}", "unknown_member")
            if "record" not in match:
                p.add("/match/record", "required")
            elif not isinstance(match["record"], dict):
                p.add("/match/record", "object")
            else:
                record = match["record"]
                for key in record:
                    if key not in ("kind", "action_arg", "version_arg"):
                        p.add(f"/match/record/{key}", "unknown_member")
                for key in ("kind", "action_arg"):
                    if key not in record:
                        p.add(f"/match/record/{key}", "required")
                if "kind" in record and not (
                    isinstance(record["kind"], str) and RECORD_KIND_PATTERN.fullmatch(record["kind"])
                ):
                    p.add("/match/record/kind", "record_kind_invalid")
                for key in ("action_arg", "version_arg"):
                    if key in record and not is_pointer(record[key]):
                        p.add(f"/match/record/{key}", "pointer_invalid")
            if "ruleset" in match:
                ruleset = match["ruleset"]
                if not isinstance(ruleset, list) or not RULESET_PATTERNS[0] <= len(ruleset) <= RULESET_PATTERNS[1]:
                    p.add("/match/ruleset", "ruleset_count")
                else:
                    for i, pattern in enumerate(ruleset):
                        if not isinstance(pattern, str) or not pattern:
                            p.add(f"/match/ruleset/{i}", "string")
                        elif len(pattern) > GLOB_MAX:
                            p.add(f"/match/ruleset/{i}", "glob_length")
    if "max_age_seconds" in rule:
        seconds = rule["max_age_seconds"]
        if isinstance(seconds, bool) or not isinstance(seconds, int) or not MAX_AGE_RANGE[0] <= seconds <= MAX_AGE_RANGE[1]:
            p.add("/max_age_seconds", "max_age_invalid")
    if dep and outcome_id:
        if not _expected(outcome_id, dep.get("expected_outcomes") or ()):
            p.add("/outcome/id", "outcome_not_expected")
        declared = _catalogue_outcome(outcome_id, ctx.catalogues.get(dep.get("card")) or [])
        if declared is None:
            p.add("/outcome/id", "outcome_not_declared")
        else:
            required = set((declared.get("basis") or {}).get("require") or ())
            needed = ["record"] + (["ruleset"] if isinstance(match, dict) and "ruleset" in match else []) + (
                ["as_of"] if "max_age_seconds" in rule else [])
            for field_name in needed:
                if field_name not in required:
                    p.add("/outcome/id", f"basis_not_required:{field_name}")
            if "max_age_seconds" not in rule and "as_of" not in required:
                # Without as_of the catalogue's ceiling counts from receipt, not from the data.
                warnings.append({"path": "/max_age_seconds", "warning": "freshness_from_expires_only"})
    if applies_action and record is not None:
        properties = ctx.schemas.get(applies_action)
        for key in ("action_arg", "version_arg"):
            if key in record and is_pointer(record[key]):
                first = record[key].split("/")[1].replace("~1", "/").replace("~0", "~")
                if properties is None:
                    warnings.append({"path": f"/match/record/{key}",
                                     "warning": f"argument_not_in_schema:{record[key]}"})
                elif first not in properties:
                    p.add(f"/match/record/{key}", f"argument_not_in_schema:{record[key]}")


def _validate_matcher(m: Any, base: str, ctx: ValidationContext, provenances: Set[str], p: _Problems,
                      *, allow_correlate: bool) -> None:
    if not isinstance(m, dict):
        p.add(base, "object")
        return
    allowed = ("action", "phase", "provenance", "where", "condition") + (("correlate",) if allow_correlate else ())
    for key in m:
        if key not in allowed:
            p.add(f"{base}/{key}", "unknown_member")
    if "condition" in m and not condition_text_ok(m["condition"]):
        p.add(f"{base}/condition", "condition")
    for key in ("action", "phase"):
        if key not in m:
            p.add(f"{base}/{key}", "required")
    action, phase = m.get("action"), m.get("phase")
    action_valid = False
    if "action" in m:
        if not isinstance(action, str):
            p.add(f"{base}/action", "string")
        elif has_wildcard(action):
            p.add(f"{base}/action", "action_exact")
        elif not is_canonical_action(action, ctx.action_prefixes):
            p.add(f"{base}/action", "action")
        else:
            action_valid = True
    if "phase" in m:
        if phase not in _PHASES:
            p.add(f"{base}/phase", "phase")
        elif action_valid and is_model_action(action) and phase != "request":
            p.add(f"{base}/phase", "model_phase")
    if "provenance" in m:
        prov = m["provenance"]
        if (
            not isinstance(prov, list)
            or not prov
            or not all(isinstance(x, str) for x in prov)
            or len(set(prov)) != len(prov)
        ):
            p.add(f"{base}/provenance", "provenance_list")
        else:
            for i, value in enumerate(prov):
                if value not in provenances:
                    p.add(f"{base}/provenance/{i}", "provenance")
    if "where" in m:
        where = m["where"]
        if isinstance(where, list) and not WHERE_COUNT[0] <= len(where) <= WHERE_COUNT[1]:
            p.add(f"{base}/where", "where_count")
        else:
            known = _matcher_valid(m, ctx)
            for i, cond in enumerate(as_list(where)):
                path = f"{base}/where/{i}" if isinstance(where, list) else f"{base}/where"
                _validate_cond(cond, path, ctx, action, phase, p, known)


def _validate_cond(cond: Any, path: str, ctx: ValidationContext, action: Any, phase: Any, p: _Problems,
                   known: bool) -> None:
    if not isinstance(cond, dict):
        p.add(path, "object")
        return
    for key in cond:
        if key not in ("fact",) + _OPERATORS:
            p.add(f"{path}/{key}", "unknown_member")
    if "fact" not in cond:
        p.add(f"{path}/fact", "required")
    operators = [k for k in cond if k in _OPERATORS]
    if len(operators) != 1:
        p.add(path, "cond_operator")
        return
    op = operators[0]
    fact = ctx.declared_fact(action, phase, cond.get("fact"))
    if "fact" in cond and fact is None and known:
        p.add(f"{path}/fact", "fact_undeclared")
    operand = cond[op]
    if op in ("eq", "ne"):
        if not is_plain_scalar(operand):
            p.add(f"{path}/{op}", "scalar")
        elif fact is not None and not operand_has_type(fact["type"], operand):
            p.add(f"{path}/{op}", "operand_type")
    elif op == "in":
        if not isinstance(operand, list) or not IN_COUNT[0] <= len(operand) <= IN_COUNT[1]:
            p.add(f"{path}/in", "in_count")
        else:
            for j, value in enumerate(operand):
                if not is_plain_scalar(value):
                    p.add(f"{path}/in/{j}", "scalar")
                elif fact is not None and not operand_has_type(fact["type"], value):
                    p.add(f"{path}/in/{j}", "operand_type")
    else:
        if not isinstance(operand, str):
            p.add(f"{path}/glob", "string")
        elif len(operand) > GLOB_MAX:
            p.add(f"{path}/glob", "glob_length")
        if fact is not None and fact.get("sensitive"):
            p.add(f"{path}/glob", "glob_sensitive")
        elif fact is not None and fact["type"] != "string":
            p.add(f"{path}/glob", "glob_type")


def _validate_correlate(cor: Any, base: str, matcher: Any, ctx: ValidationContext,
                        p: _Problems) -> Optional[List[Tuple[str, bool]]]:
    """The action sides `[(pointer, sensitive)]` when every pair is valid."""
    if isinstance(cor, list) and not 1 <= len(cor) <= PAIRS_MAX:
        p.add(base, "correlate_count")
        return None
    action = matcher.get("action") if isinstance(matcher, dict) else None
    phase = matcher.get("phase") if isinstance(matcher, dict) else None
    sides: List[Tuple[str, bool]] = []
    ok = True
    for i, pair in enumerate(as_list(cor)):
        path = f"{base}/{i}" if isinstance(cor, list) else base
        if not isinstance(pair, dict):
            p.add(path, "object")
            ok = False
            continue
        for key in pair:
            if key not in ("event_fact", "event_input", "action_arg", "sensitive"):
                p.add(f"{path}/{key}", "unknown_member")
                ok = False
        named = [k for k in ("event_fact", "event_input") if k in pair]
        if len(named) != 1:
            p.add(path, "pair_side")
            ok = False
            continue
        if "action_arg" not in pair:
            p.add(f"{path}/action_arg", "required")
            ok = False
        elif not is_pointer(pair["action_arg"]):
            p.add(f"{path}/action_arg", "pointer")
            ok = False
        if "sensitive" in pair and not isinstance(pair["sensitive"], bool):
            p.add(f"{path}/sensitive", "boolean")
            ok = False
        sensitive = bool(pair.get("sensitive", False))
        if named[0] == "event_fact":
            if not _matcher_valid(matcher, ctx):
                ok = False
            else:
                fact = ctx.declared_fact(action, phase, pair["event_fact"])
                if fact is None:
                    p.add(f"{path}/event_fact", "fact_undeclared")
                    ok = False
                elif fact["type"] == "timestamp":
                    p.add(f"{path}/event_fact", "timestamp_correlate")
                    ok = False
                else:
                    # A pair over a sensitive fact is sensitive, whatever it says.
                    sensitive = sensitive or bool(fact.get("sensitive"))
        elif not is_pointer(pair["event_input"]):
            p.add(f"{path}/event_input", "pointer")
            ok = False
        if ok:
            sides.append((pair["action_arg"], sensitive))
    return sides if ok else None


def split_rule(rule: Dict[str, Any]) -> Tuple[str, str, str, str, Dict[str, Any]]:
    """`(id, kind, effect, mode, definition)`: the stored form of a validated rule."""
    definition = {k: v for k, v in rule.items() if k not in ("id", "kind", "effect", "mode")}
    return rule["id"], rule["kind"], rule["effect"], rule["mode"], definition


def rule_of(row: RunPolicy) -> Dict[str, Any]:
    """The rule a stored policy holds, as the request wrote it."""
    return {"id": row.id, "kind": row.kind, **(row.definition or {}), "effect": row.effect, "mode": row.mode}


# --- named actions ----------------------------------------------------------


def referenced_patterns(rules: Iterable[Dict[str, Any]]) -> List[str]:
    """Every action pattern the rules reference, in byte order: each rule's
    `applies_to`, its `event` action, its `invalidated_by` action, an
    `exclusive` rule's two sides and a `once_per` rule's `per` action."""
    patterns: Set[str] = set()
    for rule in rules:
        if rule.get("applies_to"):
            patterns.add(rule["applies_to"]["action"])
        for matcher in (rule.get("event"), rule.get("invalidated_by"), rule.get("per"), *(rule.get("sides") or ())):
            if matcher:
                patterns.add(matcher["action"])
    return sorted(patterns, key=byte_order)


def is_named(patterns: Iterable[str], action: str) -> bool:
    """Whether a step of `action` is written durably before it acts."""
    return any(glob_match(pattern, action) for pattern in patterns)


def reconcile_named_actions(db: Session, tenant_id: str, system_id: str) -> Dict[str, List[str]]:
    """Make the system's named patterns equal to what its policies reference,
    in the caller's transaction. A new pattern is timed by the database
    (`now()`); a pattern no policy references any more is removed, so naming
    it again later gives it a new time. Returns what was inserted and deleted."""
    rows = db.query(RunPolicy).filter(RunPolicy.tenant_id == tenant_id, RunPolicy.group_id == system_id).all()
    wanted = referenced_patterns(rule_of(r) for r in rows)
    existing = {
        r.pattern: r
        for r in db.query(RunPolicyNamedAction)
        .filter(RunPolicyNamedAction.tenant_id == tenant_id, RunPolicyNamedAction.group_id == system_id)
        .with_for_update()
        .all()
    }
    inserted = [p for p in wanted if p not in existing]
    deleted = sorted((p for p in existing if p not in set(wanted)), key=byte_order)
    for pattern in deleted:
        db.delete(existing[pattern])
    for pattern in inserted:
        db.add(RunPolicyNamedAction(tenant_id=tenant_id, group_id=system_id, pattern=pattern, named_at=func.now()))
    db.flush()
    return {"inserted": inserted, "deleted": deleted}


def named_actions(db: Session, tenant_id: str, system_id: str) -> List[Dict[str, Any]]:
    rows = (
        db.query(RunPolicyNamedAction)
        .filter(RunPolicyNamedAction.tenant_id == tenant_id, RunPolicyNamedAction.group_id == system_id)
        .all()
    )
    return [r.to_dict() for r in sorted(rows, key=lambda r: byte_order(r.pattern))]


# --- the plan of the tenant ---------------------------------------------------


def _enterprise_parts(rule: Any) -> List[Tuple[str, str]]:
    """`(feature, what)` for each action and provenance of a rule, as
    written, that belongs to an Enterprise feature."""
    from app.composition.edition import enterprise_values, feature_of_action

    provenances = {
        value: feature for subject, feature, values in enterprise_values()
        if subject == "run_event_facts.provenance" for value in values
    }
    found: List[Tuple[str, str]] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                for one in as_list(value) if key in ("action", "provenance") else ():
                    if not isinstance(one, str):
                        continue
                    feature = feature_of_action(one) if key == "action" else provenances.get(one)
                    if feature is not None:
                        found.append((feature, f"the {key} {one}"))
                walk(value)
        elif isinstance(node, list):
            for item in node:
                walk(item)

    walk(rule)
    return found


def require_in_plan(db: Session, tenant_id: str, rule: Any, *, reads: bool = False, request: Any = None,
                    admin: Any = None, admin_type: Any = None) -> None:
    """Refuse (403 `not_in_plan`) a rule on an action of an Enterprise
    feature the tenant's plan does not have on. `reads`: nothing is stored."""
    from app.services.tenant import plan as tenant_plan

    for feature, what in _enterprise_parts(rule):
        tenant_plan.require(db, tenant_id, feature, what=what, reads=reads, request=request, admin=admin,
                            admin_type=admin_type)


# --- storage ----------------------------------------------------------------


def _context(db: Session, tenant_id: str, system_id: Optional[str], *, path_id: Optional[str],
             excluding: Optional[str], rule: Any = None,
             extractors: Optional[Sequence[Dict[str, Any]]] = None) -> ValidationContext:
    """What a rule of `system_id` is validated against. `extractors` (stored
    form) stands in for the system's stored extractors; a `system_id` of
    None is a system not created yet: no stored rows at all. Every rule that
    is judged, saved or not, passes here."""
    require_in_plan(db, tenant_id, rule, reads=True)
    from app.composition.hooks import RUN_POLICY_PROVENANCES, run_policy_action_prefixes, vocabulary

    if extractors is not None:
        extractors = [dict(e) for e in extractors]
    elif system_id is None:
        extractors = []
    else:
        extractors = [
            e.to_dict()
            for e in db.query(RunFactExtractor)
            .filter(RunFactExtractor.tenant_id == tenant_id, RunFactExtractor.group_id == system_id)
            .all()
        ]
    others = [] if system_id is None else db.query(RunPolicy).filter(
        RunPolicy.tenant_id == tenant_id, RunPolicy.group_id == system_id,
        *(() if excluding is None else (RunPolicy.id != excluding,)),
    ).all()
    registered_prefixes = tuple(run_policy_action_prefixes().values())
    ctx = ValidationContext(
        extractors=extractors,
        policy_count=len(others),
        provenances=vocabulary(RUN_POLICY_PROVENANCES).all,
        action_prefixes=ACTION_PREFIXES + registered_prefixes,
        path_id=path_id,
    )
    if isinstance(rule, dict) and rule.get("kind") == "sum_at_most":
        ctx.sensitive_inputs = _sensitive_inputs(others, extractors)
    if isinstance(rule, dict) and rule.get("kind") == "consumes" and system_id is not None:
        from app.services import run_policy_context

        run_policy_context.fill_consumes_context(db, tenant_id, system_id, rule, ctx)
    return ctx


def _sensitive_inputs(others: Iterable[RunPolicy], extractors: Sequence[Dict[str, Any]]) -> Dict[str, List[str]]:
    """The argument pointers the system's other policies keep sensitive (their
    value is recorded as a keyed hash, so it cannot be added), by the action
    whose steps record them: a correlation pair marked `sensitive`, or one
    that reads a sensitive fact."""
    probe = ValidationContext(extractors=extractors)
    found: Dict[str, Set[str]] = {}
    for row in others:
        rule = rule_of(row)
        action = (rule.get("applies_to") or {}).get("action")
        if not action:
            continue
        holders = [rule.get("event"), rule.get("per")]
        for pair in as_list(rule.get("correlate") or []):
            if not isinstance(pair, dict) or "action_arg" not in pair:
                continue
            sensitive = pair.get("sensitive") is True
            if not sensitive and "event_fact" in pair:
                sensitive = any(
                    isinstance(m, dict)
                    and bool((probe.declared_fact(m.get("action"), m.get("phase"), pair["event_fact"]) or {}).get("sensitive"))
                    for m in holders
                )
            if sensitive:
                found.setdefault(action, set()).add(pair["action_arg"])
    return {action: sorted(pointers) for action, pointers in found.items()}


def _conditions_of(rule: Dict[str, Any]) -> Dict[str, Optional[str]]:
    from app.services.run_policy_conditions import sites, source_of

    return {site.path: source_of(rule, site) for site in sites(rule)}


def assess(db: Session, tenant_id: str, system_id: str, rule: Dict[str, Any], *, enabled: bool,
           stored: Optional[RunPolicy] = None,
           extractors: Optional[Sequence[Dict[str, Any]]] = None) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """`(checks, references)`: the save-time verdict on a validated rule: its conditions compiled by
    the core and the limits across rules (a refusal `422 run_policy_invalid`
    on a compile error, `503 condition_evaluator_unavailable` when a rule
    with a condition cannot be compiled), then its checks against the
    system's other rules at the system's stage. A blocking check refuses the
    save while the rule would be enabled in `enforce` (`422
    run_policy_check_failed`, with every check); otherwise the checks are
    returned with the saved rule. Disabling a rule, or moving it to
    `audit`, is never refused by a check. `references` is what each of the
    rule's conditions reads, by path (a refusal carries it as `.references`)."""
    from app.database.models.resource_group import ResourceGroup
    from app.services import run_policy_checks as checks
    from app.services import run_policy_conditions as conditions

    system = db.query(ResourceGroup).filter(ResourceGroup.id == system_id, ResourceGroup.tenant_id == tenant_id).one()
    others = [p for p in list_policies(db, tenant_id, system_id) if p.id != rule["id"]]
    stage = checks.stage_of(system)
    world = checks.load_world(db, system, stages=[stage], extractors=extractors)
    rows = [checks.policy_row(p) for p in others]
    mine = checks.draft_row(rule, enabled=enabled)
    compiled = checks.compile_all(tenant_id, world, rows)
    references: Dict[str, Any] = {}
    if conditions.sites(rule):
        cctx = checks.compile_context(world, rows + [mine])
        unchanged = stored is not None and _conditions_of(rule_of(stored)) == _conditions_of(rule)
        try:
            own = conditions.compile_rule(tenant_id, rule, cctx)
            limits = conditions.profile_schema(tenant_id)["limits"]
        except conditions.ConditionEvaluatorUnavailable:
            if not (unchanged and not enabled):
                raise RunPolicyRefusal(
                    503, conditions.CODE_UNAVAILABLE,
                    "The condition evaluator could not be reached: a run policy with a condition cannot be saved "
                    "until it is; try again.") from None
            # Disabling a rule whose conditions were compiled at its save is
            # never refused.
            own = conditions.compile_rule_or_mark(tenant_id, rule, cctx)
            limits = None
        found = [(path, message, code) for path, code, message in conditions.problems_of(own)]
        if limits is not None:
            pairs = [(checks.rule_of_row(r), compiled.get(r["id"], {})) for r in rows]
            found += [(path, message, code) for path, code, message in
                      conditions.limit_problems(rule, own, pairs, limits)]
        references = conditions.references_of(own)
        if found:
            refusal = RunPolicyRefusal(422, CODE_INVALID, "The run policy is not valid.", found)
            refusal.references = references
            raise refusal
        compiled[mine["id"]] = own
    _, found_checks, save = checks.evaluate(world, rows + [mine], mine, stage, compiled)
    if save == checks.SAVE_CHECK_FAILED and enabled:
        refusal = RunPolicyRefusal(
            422, CODE_CHECK_FAILED,
            "The run policy cannot be enforced: a check proves it can never pass. Save it in audit, or fix what "
            "the checks name.", checks=found_checks)
        refusal.references = references
        raise refusal
    return found_checks, references


def refusal_of(refusal: RunPolicyRefusal) -> Any:
    """The admin API's refusal of a refused run-policy or fact-extractor write."""
    from app.core.refusal import Refusal

    return Refusal(refusal.status, refusal.code, refusal.message, problems=refusal.problems, **refusal.extra)


def check_rule(db: Session, tenant_id: str, system_id: Optional[str], rule: Any, *, enabled: bool,
               extractors: Optional[Sequence[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """The save-time checks of `rule` as `create_policy` / `update_policy`
    run them (an `id` a stored rule of the system has is checked as that
    rule's replacement), writing nothing. `extractors` (stored form, each
    `{action, phase, facts}`) stands in for the system's stored fact
    extractors: what a plan will have applied before its run policies.
    `system_id` None is an AI System not created yet: the rule is validated
    against no stored rows, and the checks against the system's world
    (`assess`) wait for the write, which runs them.

    Answers `{rule, warnings, checks, references}` (`rule`: the stored
    form, `split_rule` of it is what a row holds); raises `RunPolicyRefusal`
    as the write would (422 `run_policy_invalid` with `.problems`, 422
    `run_policy_check_failed` with `.extra["checks"]`, 503 when a condition
    cannot be compiled)."""
    rid = rule.get("id") if isinstance(rule, dict) else None
    stored = (get_policy(db, tenant_id, system_id, rid)
              if system_id is not None and isinstance(rid, str) else None)
    excluding = stored.id if stored is not None else None
    valid, warnings = validate_rule_with_warnings(
        rule, _context(db, tenant_id, system_id, path_id=None, excluding=excluding, rule=rule,
                       extractors=extractors))
    found_checks: List[Dict[str, Any]] = []
    references: Dict[str, Any] = {}
    if system_id is not None:
        found_checks, references = assess(db, tenant_id, system_id, valid, enabled=bool(enabled), stored=stored,
                                          extractors=extractors)
    return {"rule": valid, "warnings": warnings, "checks": found_checks, "references": references}


def dry_run(db: Session, tenant_id: str, system_id: str, rule: Any, *, enabled: bool = True) -> Dict[str, Any]:
    """What saving `rule` would do, saving nothing: `{problems, checks,
    save}`. A rule whose `id` is a stored rule's is checked as its edit
    (compared against the others, not itself). Only an unreachable core is
    a refusal (`503`): a rule with a condition cannot be checked without it."""
    from app.services import run_policy_checks as checks

    rid = rule.get("id") if isinstance(rule, dict) else None
    stored = get_policy(db, tenant_id, system_id, rid) if isinstance(rid, str) else None
    try:
        valid, _ = validate_rule_with_warnings(
            rule, _context(db, tenant_id, system_id, path_id=None,
                           excluding=stored.id if stored is not None else None, rule=rule))
        found, references = assess(db, tenant_id, system_id, valid, enabled=enabled, stored=stored)
    except RunPolicyRefusal as refusal:
        refs = getattr(refusal, "references", {})
        if refusal.code == CODE_INVALID:
            return {"problems": refusal.problems, "checks": [], "references": refs, "save": checks.SAVE_INVALID}
        if refusal.code == CODE_CHECK_FAILED:
            return {"problems": [], "checks": refusal.extra["checks"], "references": refs,
                    "save": checks.SAVE_CHECK_FAILED}
        raise
    return {"problems": [], "checks": found, "references": references, "save": checks.SAVE_SAVED}


def condition_schema(db: Session, system: Any) -> Dict[str, Any]:
    """The core's condition profiles, and the AI System's bound actions with
    the facts their extractors declare (by phase) and their known argument
    schemas: what the editor's pickers offer."""
    from app.services import run_policy_checks as checks
    from app.services import run_policy_conditions as conditions

    try:
        schema = dict(conditions.profile_schema(system.tenant_id))
    except conditions.ConditionEvaluatorUnavailable:
        raise RunPolicyRefusal(503, conditions.CODE_UNAVAILABLE,
                               "The condition evaluator could not be reached; try again.") from None
    world = checks.load_world(db, system, stages=[checks.stage_of(system)])
    cctx = checks.compile_context(world, [])
    bound = []
    for action in sorted(set(world.known_actions()) | {e["action"] for e in world.extractors
                                                       if world.bound(e["action"])}):
        facts: Dict[str, List[Dict[str, Any]]] = {}
        for e in world.extractors:
            if e.get("action") == action:
                facts[e["phase"]] = cctx.facts(action, e["phase"])
        bound.append({"action": action, "facts": facts, "arg_schema": cctx.schema_of(action)})
    schema["bound_actions"] = bound
    return schema


def get_policy(db: Session, tenant_id: str, system_id: str, policy_id: str) -> Optional[RunPolicy]:
    return (
        db.query(RunPolicy)
        .filter(RunPolicy.tenant_id == tenant_id, RunPolicy.group_id == system_id, RunPolicy.id == policy_id)
        .first()
    )


def list_policies(db: Session, tenant_id: str, system_id: str) -> List[RunPolicy]:
    rows = db.query(RunPolicy).filter(RunPolicy.tenant_id == tenant_id, RunPolicy.group_id == system_id).all()
    return sorted(rows, key=lambda r: byte_order(r.id))


def create_policy(db: Session, tenant_id: str, system_id: str, rule: Any, *,
                  enabled: bool = True) -> RunPolicy:
    """Validate and store a new policy, and name its actions. Caller commits."""
    if isinstance(rule, dict) and isinstance(rule.get("id"), str) and get_policy(db, tenant_id, system_id, rule["id"]):
        raise RunPolicyRefusal(409, CODE_EXISTS, f"A run policy {rule['id']!r} already exists on this AI System.")
    valid, warnings = validate_rule_with_warnings(
        rule, _context(db, tenant_id, system_id, path_id=None, excluding=None, rule=rule))
    found_checks, references = assess(db, tenant_id, system_id, valid, enabled=bool(enabled))
    policy_id, kind, effect, mode, definition = split_rule(valid)
    now = datetime.now(timezone.utc)
    row = RunPolicy(tenant_id=tenant_id, group_id=system_id, id=policy_id, kind=kind, definition=definition,
                    effect=effect, mode=mode, version=1, enabled=bool(enabled), created_at=now, updated_at=now)
    db.add(row)
    db.flush()
    reconcile_named_actions(db, tenant_id, system_id)
    row.warnings = warnings
    row.checks = found_checks
    row.references = references
    return row


def update_policy(db: Session, tenant_id: str, system_id: str, policy_id: str, rule: Any, *,
                  enabled: bool) -> RunPolicy:
    """Replace a policy whole (its id never changes). `version` moves by one
    when what it decides changed: definition, effect, mode or enabled."""
    row = get_policy(db, tenant_id, system_id, policy_id)
    if row is None:
        raise RunPolicyRefusal(404, CODE_NOT_FOUND, f"Run policy {policy_id!r} not found.")
    valid, warnings = validate_rule_with_warnings(
        rule, _context(db, tenant_id, system_id, path_id=policy_id, excluding=policy_id, rule=rule))
    found_checks, references = assess(db, tenant_id, system_id, valid, enabled=bool(enabled), stored=row)
    _, kind, effect, mode, definition = split_rule(valid)
    changed = (row.kind, row.definition, row.effect, row.mode, bool(row.enabled)) != (
        kind, definition, effect, mode, bool(enabled))
    if changed:
        row.kind, row.definition, row.effect, row.mode, row.enabled = kind, definition, effect, mode, bool(enabled)
        row.version = (row.version or 0) + 1
        row.updated_at = datetime.now(timezone.utc)
    db.flush()
    reconcile_named_actions(db, tenant_id, system_id)
    row.warnings = warnings
    row.checks = found_checks
    row.references = references
    return row


def delete_policy(db: Session, tenant_id: str, system_id: str, policy_id: str) -> RunPolicy:
    row = get_policy(db, tenant_id, system_id, policy_id)
    if row is None:
        raise RunPolicyRefusal(404, CODE_NOT_FOUND, f"Run policy {policy_id!r} not found.")
    db.delete(row)
    db.flush()
    reconcile_named_actions(db, tenant_id, system_id)
    return row


def hits_7d(db: Session, tenant_id: str, system_id: str,
            now: Optional[datetime] = None) -> Dict[str, Dict[str, int]]:
    """Per policy, its non-pass decisions over the last seven days: enforce
    `deny`, `approval_required` and `warn`, and every audit-mode hit."""
    since = (now or datetime.now(timezone.utc)) - timedelta(days=HITS_DAYS)
    audit = RunPolicyDecision.mode == "audit"
    rows = (
        db.query(
            RunPolicyDecision.policy_id,
            func.count(case((~audit & (RunPolicyDecision.verdict == "deny"), 1))),
            func.count(case((~audit & (RunPolicyDecision.verdict == "approval_required"), 1))),
            func.count(case((~audit & (RunPolicyDecision.verdict == "warn"), 1))),
            func.count(case((audit & (RunPolicyDecision.verdict != "pass"), 1))),
        )
        .filter(
            RunPolicyDecision.tenant_id == tenant_id,
            RunPolicyDecision.ai_system_id == system_id,
            RunPolicyDecision.decided_at >= since,
        )
        .group_by(RunPolicyDecision.policy_id)
        .all()
    )
    return {
        pid: {"deny": int(d), "approval_required": int(h), "warn": int(w), "audit": int(a)}
        for pid, d, h, w, a in rows
    }


EMPTY_HITS: Dict[str, int] = {"deny": 0, "approval_required": 0, "warn": 0, "audit": 0}


def run_history_keeping(db: Session, tenant_id: str, system_id: str) -> bool:
    """Whether the system records its runs' history: it has a run policy
    (enabled or not) or a fact extractor."""
    has_policy = db.query(RunPolicy.id).filter(
        RunPolicy.tenant_id == tenant_id, RunPolicy.group_id == system_id).first() is not None
    return has_policy or db.query(RunFactExtractor.id).filter(
        RunFactExtractor.tenant_id == tenant_id, RunFactExtractor.group_id == system_id).first() is not None


__all__ = [
    "APPLIES_WITHIN_SECONDS", "CODE_CHECK_FAILED", "CODE_EXISTS", "assess", "condition_schema", "dry_run", "CODE_INVALID", "CODE_NOT_FOUND",
    "EMPTY_HITS", "POLICIES_PER_SYSTEM", "PROBLEMS", "REQUIRED_MEMBERS", "RunPolicyRefusal", "ValidationContext", "create_policy",
    "delete_policy", "get_policy", "hits_7d", "is_named", "list_policies", "named_actions", "reconcile_named_actions",
    "referenced_patterns", "rule_of", "run_history_keeping", "split_rule", "update_policy", "validate_rule",
    "validate_rule_with_warnings", "canonical_max", "PROBLEM_NAMES",
]
