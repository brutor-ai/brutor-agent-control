# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Run-policy conditions: compile, limits, widening

A run policy can carry a **rule condition** (`condition` on the rule: it
applies to a step only where the expression holds) and an **event
condition** on each of its matchers (`event`, `invalidated_by`, `per`, each
side of `exclusive`: an earlier event matches only where it holds). Both
are expressions of the gateway's bounded CEL profile, and only the core
compiles and evaluates them: this module sends each condition to the core's
compile route (`POST /v1/assurance/conditions/compile`) with everything the
compile needs (the facts the matcher's action declares, the argument
pointers kept sensitive, the tool's input schema) and maps the answer:

* a compile **error** is a problem of the save (`422 run_policy_invalid`,
  `{path, problem, code}`);
* a compile **warning** is a check of severity `warning`, shown on the rule.

**Fail closed.** A rule that carries a condition cannot be saved while the
core cannot be reached (`503 condition_evaluator_unavailable`): a condition
the core never compiled must not reach the runtime. A rule without one saves
without the core.

**Limits across rules.** The core publishes its limits with the profile
(`GET /v1/assurance/conditions/schema`): how many rules of an AI System may
carry an event condition (`condition_rule_limit`), and what its rule
conditions may cost together, in the core's cost units
(`condition_cost_limit`). Both are checked here, where every rule of the
system is known.

**Widening.** A condition changed in any way is a widening (implication
between two expressions is not decided); added or removed, it depends on
where it is: added to a rule, it narrows where the rule applies (a
widening), added to an event a rule relies on (`requires.event`, the
enabling event of `once_per`) it makes that event harder to find (a
tightening), added to an event a rule counts or forbids it makes the rule
miss events (a widening).
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from app.services.assurance_checks import core_client
from app.services.run_policy_grammar import as_list, glob_match, has_wildcard

PROFILE_RULE = "run_policy_rule"
PROFILE_EVENT = "run_policy_event"
CODE_UNAVAILABLE = "condition_evaluator_unavailable"
CODE_RULE_LIMIT = "condition_rule_limit"
CODE_COST_LIMIT = "condition_cost_limit"
#: The condition source cap (the profile's; the grammar checks it before
#: the core is asked).
MAX_EXPRESSION_BYTES = 4096

#: How long a compile or the schema is reused. A compile is a pure function
#: of its request and the core's profile; the bound keeps a core upgrade's
#: profile change visible within minutes.
CACHE_SECONDS = 300
CACHE_ENTRIES = 4096


class ConditionEvaluatorUnavailable(Exception):
    """The core could not compile a condition: a rule that carries one
    cannot be saved."""


# ---------------------------------------------------------------------------
# Where conditions are
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Site:
    """One condition of a rule: its JSON path, its profile, and for an
    event condition the matcher (its role and when it is judged)."""

    path: str
    profile: str
    role: Optional[str] = None
    timing: Optional[str] = None
    #: The matcher's member path (`/event`), None for the rule condition.
    matcher_path: Optional[str] = None
    #: `enabling` (an event the rule relies on), `rule`, or `other`.
    widening: str = "rule"


#: Per kind: `(matcher path, role, timing)` of every authored matcher that
#: takes an event condition. `consumes` takes the rule condition only.
_MATCHERS: Dict[str, Tuple[Tuple[str, str, str], ...]] = {
    "requires": (("/event", "requires", "decision"), ("/invalidated_by", "invalidated_by", "decision")),
    "forbids_after": (("/event", "forbids_after", "decision"),),
    "at_most": (("/event", "at_most", "charge"),),
    "sum_at_most": (("/event", "sum_at_most", "charge"),),
    "once_per": (("/per", "once_per_enabling", "decision"),),
    "exclusive": (),  # one per side, below
    "consumes": (),
}
_ENABLING_ROLES = ("requires", "once_per_enabling")


def _member(rule: Mapping[str, Any], path: str) -> Any:
    node: Any = rule
    for token in path.strip("/").split("/"):
        if isinstance(node, list) and token.isdigit():
            node = node[int(token)] if int(token) < len(node) else None
        elif isinstance(node, dict):
            node = node.get(token)
        else:
            return None
    return node


def matcher_sites(rule: Mapping[str, Any]) -> List[Site]:
    """Every place of `rule` (authoring form) an event condition may be,
    present or not."""
    kind = rule.get("kind")
    out = [Site(f"{p}/condition", PROFILE_EVENT, role, timing, p,
                "enabling" if role in _ENABLING_ROLES else "other")
           for p, role, timing in _MATCHERS.get(kind, ())]
    if kind == "exclusive":
        for i, _ in enumerate(as_list(rule.get("sides"))):
            out.append(Site(f"/sides/{i}/condition", PROFILE_EVENT, "exclusive", "decision", f"/sides/{i}", "other"))
    return out


def sites(rule: Mapping[str, Any]) -> List[Site]:
    """The conditions `rule` (authoring form) carries, rule condition first."""
    out: List[Site] = []
    if isinstance(rule.get("condition"), str):
        out.append(Site("/condition", PROFILE_RULE))
    for site in matcher_sites(rule):
        matcher = _member(rule, site.matcher_path or "")
        if isinstance(matcher, dict) and isinstance(matcher.get("condition"), str):
            out.append(site)
    return out


def source_of(rule: Mapping[str, Any], site: Site) -> Optional[str]:
    holder = rule if site.matcher_path is None else _member(rule, site.matcher_path)
    value = holder.get("condition") if isinstance(holder, dict) else None
    return value if isinstance(value, str) else None


#: Unicode White_Space, what the core's `char::is_whitespace` takes: a condition
#: of these alone is blank. Not `str.isspace`, which also takes U+001C to
#: U+001F, so the two would disagree on a rule (OWNER-QUEUE 44).
WHITE_SPACE = (
    "\t\n\x0b\x0c\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006"
    "\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
)


def text_ok(value: Any) -> bool:
    """The grammar of a condition: a non-blank string of at most 4096 bytes."""
    return (
        isinstance(value, str)
        and bool(value.strip(WHITE_SPACE))
        and len(value.encode("utf-8")) <= MAX_EXPRESSION_BYTES
    )


# ---------------------------------------------------------------------------
# What a compile is sent
# ---------------------------------------------------------------------------


@dataclass
class CompileContext:
    """What the compile of a system's conditions reads: the extractors (the
    facts a matcher's action declares), the argument pointers kept sensitive
    by action, and the input schema of an exact action (None: unknown)."""

    extractors: Sequence[Mapping[str, Any]] = ()
    sensitive_by_action: Mapping[str, Sequence[str]] = field(default_factory=dict)
    schema_of: Callable[[str], Optional[Dict[str, Any]]] = lambda action: None

    def facts(self, action: Any, phase: Any) -> List[Dict[str, Any]]:
        out = []
        for e in self.extractors:
            if e.get("action") == action and e.get("phase") == phase:
                for f in e.get("facts") or ():
                    out.append({"name": f.get("name"), "type": f.get("type"),
                                "sensitive": bool(f.get("sensitive", False))})
        return out

    def sensitive(self, pattern: Optional[str]) -> List[str]:
        """The pointers kept sensitive on any action `pattern` may name."""
        if not pattern:
            return []
        found = set()
        for action, pointers in self.sensitive_by_action.items():
            if action == pattern or glob_match(pattern, action) or (has_wildcard(action) and glob_match(action, pattern)):
                found.update(pointers)
        return sorted(found)


def surface_of(action: Optional[str]) -> Optional[str]:
    if not isinstance(action, str) or ":" not in action:
        return None
    return action.split(":", 1)[0]


def compile_request(rule: Mapping[str, Any], site: Site, cctx: CompileContext) -> Dict[str, Any]:
    """The compile route's request for one condition of `rule`."""
    applies = (rule.get("applies_to") or {}).get("action") if isinstance(rule.get("applies_to"), dict) else None
    actions = [applies] if applies else [s.get("action") for s in as_list(rule.get("sides")) if isinstance(s, dict)]
    body: Dict[str, Any] = {
        "profile": site.profile,
        "expression": source_of(rule, site),
        "applies_to_surface": surface_of(actions[0] if actions else None),
        "matcher": None,
        "facts": None,
        "sensitive_args": [],
        "arg_schema": None,
    }
    step_readable = site.timing != "charge"
    sensitive: set = set()
    if step_readable:
        for a in actions:
            sensitive.update(cctx.sensitive(a))
        if len(actions) == 1 and actions[0] and not has_wildcard(actions[0]):
            body["arg_schema"] = cctx.schema_of(actions[0])
    if site.matcher_path is not None:
        matcher = _member(rule, site.matcher_path) or {}
        body["matcher"] = {"role": site.role, "timing": site.timing}
        body["facts"] = cctx.facts(matcher.get("action"), matcher.get("phase"))
        sensitive.update(cctx.sensitive(matcher.get("action")))
    body["sensitive_args"] = sorted(sensitive)
    return body


# ---------------------------------------------------------------------------
# The core's answer
# ---------------------------------------------------------------------------


_cache: "OrderedDict[str, Tuple[float, Dict[str, Any]]]" = OrderedDict()
_lock = threading.Lock()


def _cached(key: str) -> Optional[Dict[str, Any]]:
    with _lock:
        hit = _cache.get(key)
        if hit is None:
            return None
        if time.monotonic() - hit[0] > CACHE_SECONDS:
            del _cache[key]
            return None
        _cache.move_to_end(key)
        return hit[1]


def _store(key: str, value: Dict[str, Any]) -> None:
    with _lock:
        _cache[key] = (time.monotonic(), value)
        _cache.move_to_end(key)
        while len(_cache) > CACHE_ENTRIES:
            _cache.popitem(last=False)


def clear_cache() -> None:
    with _lock:
        _cache.clear()


def _strings(value: Any) -> bool:
    return isinstance(value, list) and all(isinstance(x, str) for x in value)


def _coded(value: Any) -> bool:
    return isinstance(value, list) and all(
        isinstance(x, dict) and isinstance(x.get("code"), str) and isinstance(x.get("message", ""), str)
        for x in value)


def read_compile(answer: Mapping[str, Any]) -> Dict[str, Any]:
    """The compile answer as this module relies on it, or
    `ConditionEvaluatorUnavailable` when it is not one: a malformed answer is
    no compile."""
    ok = answer.get("ok")
    refs = answer.get("references")
    valid = (
        isinstance(ok, bool)
        and _coded(answer.get("errors"))
        and _coded(answer.get("warnings"))
        and isinstance(answer.get("profile_version"), int)
        and (refs is None or (isinstance(refs, dict) and all(
            _strings(refs.get(k)) for k in ("variables", "arg_paths", "event_input_paths", "event_facts"))))
        and (not ok or refs is not None)
        and (answer.get("cost") is None or (isinstance(answer.get("cost"), int) and answer["cost"] >= 0))
    )
    if not valid:
        raise ConditionEvaluatorUnavailable("the condition evaluator's answer is not a compile")
    return {
        "ok": ok,
        "errors": [{"code": e["code"], "message": e.get("message") or e["code"]} for e in answer["errors"]],
        "warnings": [{k: w[k] for k in ("code", "message", "reason") if k in w} for w in answer["warnings"]],
        "references": refs,
        "cost": answer.get("cost"),
        "source_sha256": answer.get("source_sha256"),
        "profile_version": answer["profile_version"],
    }


def compile_one(tenant_id: str, body: Dict[str, Any]) -> Dict[str, Any]:
    """The core's compile of one condition, cached by its request."""
    key = hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    hit = _cached(key)
    if hit is not None:
        return hit
    try:
        answer = core_client.compile_condition(tenant_id, body)
    except core_client.CoreUnavailable as exc:
        raise ConditionEvaluatorUnavailable(str(exc)) from None
    # A refusal of the request itself (the core's 422, `{ok, error}`) is no
    # compile either: `read_compile` refuses it.
    result = read_compile(answer)
    _store(key, result)
    return result


def compile_rule(tenant_id: str, rule: Mapping[str, Any], cctx: CompileContext) -> Dict[str, Dict[str, Any]]:
    """`{condition path: compile}` for every condition `rule` carries; raises
    `ConditionEvaluatorUnavailable` when any one cannot be compiled."""
    return {site.path: compile_one(tenant_id, compile_request(rule, site, cctx)) for site in sites(rule)}


def compile_rule_or_mark(tenant_id: str, rule: Mapping[str, Any], cctx: CompileContext) -> Dict[str, Dict[str, Any]]:
    """As `compile_rule`, for a read: a condition the core could not compile
    is `{unavailable: true}` (its checks are then incomplete), never an error."""
    out: Dict[str, Dict[str, Any]] = {}
    for site in sites(rule):
        try:
            out[site.path] = compile_one(tenant_id, compile_request(rule, site, cctx))
        except ConditionEvaluatorUnavailable:
            out[site.path] = {"unavailable": True, "ok": True, "errors": [], "warnings": [], "references": None}
    return out


def references_of(compiled: Mapping[str, Mapping[str, Any]]) -> Dict[str, Optional[Dict[str, List[str]]]]:
    """`{condition path: what it reads}` (`variables`, `arg_paths`,
    `event_input_paths`, `event_facts`, each sorted by the core), `None` for
    a condition the core could not compile or did not accept."""
    return {path: (None if comp.get("unavailable") or comp.get("references") is None
                   else {k: list(comp["references"][k])
                         for k in ("variables", "arg_paths", "event_input_paths", "event_facts")})
            for path, comp in sorted(compiled.items())}


def problems_of(compiled: Mapping[str, Mapping[str, Any]]) -> List[Tuple[str, str, str]]:
    """`(path, code, message)` of every compile error."""
    return [(path, e["code"], e["message"]) for path, comp in sorted(compiled.items())
            for e in comp.get("errors") or ()]


# ---------------------------------------------------------------------------
# The profile schema and the limits across rules
# ---------------------------------------------------------------------------


def read_schema(answer: Mapping[str, Any]) -> Dict[str, Any]:
    limits = answer.get("limits")
    profiles = answer.get("profiles")
    valid = (
        isinstance(answer.get("profile_version"), int)
        and isinstance(profiles, list) and all(isinstance(p, dict) and isinstance(p.get("name"), str) for p in profiles)
        and _strings(answer.get("functions"))
        and isinstance(limits, dict)
        and all(isinstance(limits.get(k), int) for k in ("max_event_condition_rules", "max_rule_condition_cost_per_system"))
    )
    if not valid:
        raise ConditionEvaluatorUnavailable("the condition evaluator's schema is not a profile schema")
    return dict(answer)


def profile_schema(tenant_id: str) -> Dict[str, Any]:
    """The core's condition profiles (variables, members, functions,
    limits), cached; `ConditionEvaluatorUnavailable` when it cannot be read."""
    hit = _cached("schema")
    if hit is not None:
        return hit
    try:
        answer = core_client.condition_schema(tenant_id)
    except core_client.CoreUnavailable as exc:
        raise ConditionEvaluatorUnavailable(str(exc)) from None
    schema = read_schema(answer)
    _store("schema", schema)
    return schema


def has_event_condition(rule: Mapping[str, Any]) -> bool:
    return any(s.profile == PROFILE_EVENT for s in sites(rule))


def limit_problems(rule: Mapping[str, Any], compiled: Mapping[str, Mapping[str, Any]],
                   others: Iterable[Tuple[Mapping[str, Any], Mapping[str, Mapping[str, Any]]]],
                   limits: Mapping[str, Any]) -> List[Tuple[str, str, str]]:
    """The limits that count across the system's rules, for `rule` with its
    compile among `others` (`(rule, compile)` each, every stored rule of the
    system, enabled or not: enabling one is a save like any other)."""
    others = list(others)
    out: List[Tuple[str, str, str]] = []
    max_rules = int(limits["max_event_condition_rules"])
    if has_event_condition(rule):
        count = 1 + sum(1 for other, _ in others if has_event_condition(other))
        if count > max_rules:
            path = next(s.path for s in sites(rule) if s.profile == PROFILE_EVENT)
            out.append((path, CODE_RULE_LIMIT,
                        f"an AI System has at most {max_rules} run policies with an event condition"))
    own = (compiled.get("/condition") or {}).get("cost")
    if own is not None:
        budget = int(limits["max_rule_condition_cost_per_system"])
        total = own + sum(int((comp.get("/condition") or {}).get("cost") or 0) for _, comp in others)
        if total > budget:
            out.append(("/condition", CODE_COST_LIMIT,
                        f"the rule conditions of an AI System may cost {budget} units together; with this one "
                        f"they cost {total}"))
    return out


# ---------------------------------------------------------------------------
# Widening
# ---------------------------------------------------------------------------


def condition_change(widening_site: str, before: Optional[str], after: Optional[str]) -> str:
    """`widening`, `tightening` or `none` for a condition at a site
    (`rule`, `enabling`, `other`) going from `before` to `after` (None:
    absent). Compared byte for byte."""
    if before == after:
        return "none"
    if before is not None and after is not None:
        return "widening"
    added = after is not None
    if widening_site == "enabling":
        return "tightening" if added else "widening"
    return "widening" if added else "tightening"


def diff_conditions(before: Mapping[str, Any], after: Mapping[str, Any]) -> Tuple[List[str], List[str]]:
    """`(widened, narrowed)` change names of the conditions of one rule (same
    kind on both sides): `condition_added`, `event.condition_removed`,
    `sides/1.condition_changed`, ..."""
    widened: List[str] = []
    narrowed: List[str] = []
    candidates = [Site("/condition", PROFILE_RULE)]
    seen = set()
    for site in matcher_sites(before) + matcher_sites(after):
        if site.path not in seen:
            seen.add(site.path)
            candidates.append(site)
    for site in candidates:
        verdict = condition_change(site.widening, source_of(before, site), source_of(after, site))
        if verdict == "none":
            continue
        old, new = source_of(before, site), source_of(after, site)
        what = "changed" if old is not None and new is not None else ("added" if new is not None else "removed")
        prefix = "" if site.matcher_path is None else site.matcher_path.strip("/") + "."
        (widened if verdict == "widening" else narrowed).append(f"{prefix}condition_{what}")
    return widened, narrowed


__all__ = [
    "CODE_COST_LIMIT", "CODE_RULE_LIMIT", "CODE_UNAVAILABLE", "CompileContext", "ConditionEvaluatorUnavailable",
    "PROFILE_EVENT", "PROFILE_RULE", "Site", "clear_cache", "compile_one", "compile_request", "compile_rule",
    "compile_rule_or_mark", "condition_change", "diff_conditions", "has_event_condition", "limit_problems",
    "matcher_sites", "problems_of", "profile_schema", "read_compile", "read_schema", "sites", "source_of",
    "text_ok",
]
