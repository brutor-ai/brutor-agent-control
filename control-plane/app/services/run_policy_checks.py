# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Save-time checks of run policies

A run policy can be valid and still never do what its author meant: its
prerequisite can never be recorded, it applies to nothing the system can
call, or another rule makes its action impossible. These checks find that
from the AI System's configuration alone, when a rule is saved, whenever it
is read (a grant or an extractor removed after the save can make it
unreachable), and at the lifecycle gate into `active`.

Each check is `{code, severity, reason, message, field, related_policy_ids,
docs_url}`. The severities:

* `blocking_in_enforce`: the rule cannot be saved in `enforce`
  (`422 run_policy_check_failed`); it saves in `audit` with the check shown.
  Two codes: `unreachable_prerequisite` (its prerequisite can never be
  recorded in a run that reaches its action) and `contradiction` (another
  rule makes its action impossible). Both are **certain**: proved from
  configuration, with no assumption about arguments, facts, times or
  approvals. Anything that depends on those is a warning.
* `warning`: shown, never blocking.

## Who can call

A run belongs to one principal, so a prerequisite `X` of a rule on `B` can
only be met in a run that reaches `B` when one principal can do both. The
principals are the system's agent members (what their grants allow) and
the caller paths that need no grant: an API key while the identity policy
at the stage admits one, and a human session where a registered
session-path provider says the system serves one. A prerequisite no agent
granted `B` is also granted, with no caller path, is unreachable; with a
caller path it is a warning (`prerequisite_not_granted`), and becomes
unreachable when the last path closes (the production identity floor
closes the key path when the system goes live).

## Pure

`evaluate` is a pure function of a `World` (the resolved closure, the
agents and their grants, the identity policy per stage, the session-path
providers' answers, the extractors, the registered provenances), the
system's rules, the rule being checked, the stage and the condition
compiles. `check_policies` reads the `World` from the database.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from app.constants.system_server import system_tool_servers
from app.services import mcp_targets
from app.services.run_policy_grammar import as_list, glob_match, has_wildcard, within_seconds

DOCS_URL = "https://docs.brutor.ai/governance/run-policies/#"
#: How many offending rules the lifecycle requirement names.
GATE_OFFENDING_MAX = 20
GATE_STAGE = "active"
BLOCKING = "blocking_in_enforce"
WARNING = "warning"
#: The id the envelope's per-action call cap carries in a decision.
ENVELOPE_PER_ACTION_ID = "envelope:max_calls_per_action_per_run"
#: The static tools of the gateway's system server (search and skills).
SYSTEM_TOOLS: Tuple[str, ...] = (
    "search__extract", "search__images", "search__news", "search__web", "skills__close",
    "skills__list", "skills__load", "skills__read_resource", "skills__render_template", "skills__run_script",
)
#: The facts of a `delegate_reported` event, written by the gateway from the
#: delegate's judged basis.
DELEGATE_FACTS: Tuple[str, ...] = (
    "as_of", "basis_conformance", "delegate_system_id", "dependency_id", "expires",
    "outcome_conformance", "outcome_id", "records", "ruleset",
)
#: Identity-policy levels at which an API key is admitted.
KEY_LEVELS = ("key", "bound_key")
GRANT_TYPE = {"mcp:": "mcp_tool", "system:": "mcp_tool", "skill:": "skill_exec", "a2a:": "a2a_call",
              "llm:": "llm_call"}
_PREFIXES = ("mcp:", "system:", "skill:", "a2a:", "llm:", "model:")

SEVERITY: Dict[str, str] = {
    "unreachable_prerequisite": BLOCKING,
    "contradiction": BLOCKING,
    "prerequisite_not_granted": WARNING,
    "never_applies": WARNING,
    "dead_correlation": WARNING,
    "possible_contradiction": WARNING,
    "invalidation_unreachable": WARNING,
    "duplicate_rule": WARNING,
    "shadowed_cap": WARNING,
    "reads_unrecorded_history": WARNING,
    "condition_evaluator_unavailable": WARNING,
}

#: Every code with the reasons it can carry (None: no reason).
REASONS: Dict[str, Tuple[Optional[str], ...]] = {
    "unreachable_prerequisite": ("action_not_bound", "facts_not_recorded", "provenance_unavailable",
                                 "self_dependent", "no_common_caller"),
    "prerequisite_not_granted": ("no_agent_grant",),
    "never_applies": ("action_not_bound", "no_agent_grant", "condition_false", "no_caller"),
    "dead_correlation": ("fact_not_recorded", "argument_not_in_schema"),
    "contradiction": ("exclusive_requires", "forbids_requires"),
    "possible_contradiction": ("exclusive_requires", "forbids_requires"),
    "invalidation_unreachable": ("action_not_bound", "facts_not_recorded"),
    "duplicate_rule": (None,),
    "shadowed_cap": ("at_most", "sum_at_most", "envelope"),
    "reads_unrecorded_history": (None,),
    "condition_evaluator_unavailable": (None,),
}

SAVE_SAVED = "saved"
SAVE_CHECK_FAILED = "run_policy_check_failed"
SAVE_INVALID = "run_policy_invalid"


# ---------------------------------------------------------------------------
# The world a rule is checked against
# ---------------------------------------------------------------------------


@dataclass
class World:
    """What the checks read, in one shape for the database and the tests.

    `closure` holds `mcp_servers` (`{name, id, trusted_fact_source,
    tool_fact_trust: {tool: bool}, snapshot: {tool: [property]} | None,
    gated_tools: [tool], schemas?: {tool: input schema}}`), `skills` and
    `agent_cards` (`{name, id, trusted_fact_source, input_properties}`),
    `a2a_call_targets` (the card ids the a2a_call grants name),
    `system_tool_servers` (`{system tool: the tenant's system server id}`,
    the server an `mcp_tool` grant on a `system:` action names),
    `dependencies` (`{id, type, card}`: the card by name), `llm_models`,
    `envelope` (`{max_calls_per_action_per_run: {action: n}}`), `agents`
    (`{id, default_deny, grants: [{action_type, target, effect, enabled,
    expires_at}]}`), `effective_identity_policy` (`{stage: {mode,
    min_assurance}}`) and `session_path_providers` (`{name?,
    serves_system}`)."""

    closure: Mapping[str, Any]
    extractors: Sequence[Mapping[str, Any]] = ()
    provenances: Sequence[str] = ("gateway_observed", "delegate_reported")
    #: Action prefixes a registered provenance binds (`host:` in Enterprise).
    bound_prefixes: Sequence[str] = ()
    now: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # -- the closure ----------------------------------------------------------

    def server(self, name: str) -> Optional[Mapping[str, Any]]:
        return next((s for s in self.closure.get("mcp_servers", ()) if s["name"] == name), None)

    def _named(self, key: str, name: str) -> Optional[Mapping[str, Any]]:
        return next((x for x in self.closure.get(key, ()) if x["name"] == name), None)

    def card_reachable(self, card: str) -> bool:
        if any(d.get("card") == card for d in self.closure.get("dependencies", ())):
            return True
        # An a2a_call grant names the card by its id, as the gateway decides it.
        entry = self._named("agent_cards", card)
        card_id = entry.get("id") if entry else None
        return bool(card_id) and any(glob_match(t, card_id) for t in self.closure.get("a2a_call_targets", ()))

    def grant_subject(self, action: str) -> Optional[Tuple[str, str]]:
        """`(grant action type, the target a grant must match)` for an exact
        action: a tool or model by name, a skill or an agent card by its id
        (what an `a2a_call` / `skill_exec` grant names, and the gateway
        matches; a `skill_exec` grant may name the skill by its name too,
        [`granted`] reads that). None when the skill or card is not in the
        closure."""
        gtype, target = grant_target(action)
        if gtype in ("a2a_call", "skill_exec"):
            entry = self._named("agent_cards" if gtype == "a2a_call" else "skills", target)
            if entry is None or not entry.get("id"):
                return None
            return gtype, entry["id"]
        if gtype == mcp_targets.MCP_TOOL:
            # An `mcp_tool` grant names the server by its id, the action by
            # its name: the server's id, or None when it is not known (a
            # virtual server's tools are granted on their backends).
            if prefix(action) == "mcp:":
                server = self.server(split_mcp(action)[0])
                server_id = server.get("id") if server else None
            else:
                server_id = (self.closure.get("system_tool_servers") or {}).get(target)
            if not server_id:
                return None
            return gtype, mcp_targets.mcp_target(server_id, target)
        return gtype, target

    def bound(self, action: str) -> bool:
        """Whether the closure can route `action` (an exact action)."""
        p = prefix(action)
        rest = action[len(p):] if p else ""
        if p == "mcp:":
            server, tool = split_mcp(action)
            s = self.server(server)
            if s is None:
                return False
            if s.get("snapshot") is None:
                return True  # unknown tools are not guessed unreachable
            return tool in s["snapshot"] and tool not in s.get("gated_tools", ())
        if p == "system:":
            return rest in SYSTEM_TOOLS
        if p == "skill:":
            return self._named("skills", rest) is not None
        if p == "a2a:":
            return self._named("agent_cards", rest) is not None and self.card_reachable(rest)
        if p == "llm:":
            return rest in self.closure.get("llm_models", ())
        if p == "model:":
            return True  # no registry of model-emitted functions
        return any(action.startswith(bp) for bp in self.bound_prefixes)

    def known_actions(self) -> List[str]:
        """Every exact action the closure is known to route."""
        out: List[str] = []
        for s in self.closure.get("mcp_servers", ()):
            if s.get("snapshot") is not None:
                out += [f"mcp:{s['name']}/{t}" for t in sorted(s["snapshot"]) if t not in s.get("gated_tools", ())]
        out += [f"system:{t}" for t in SYSTEM_TOOLS]
        out += [f"skill:{k['name']}" for k in self.closure.get("skills", ())]
        out += [f"a2a:{c['name']}" for c in self.closure.get("agent_cards", ()) if self.card_reachable(c["name"])]
        out += [f"llm:{m}" for m in self.closure.get("llm_models", ())]
        return out

    def open_prefixes(self) -> List[str]:
        """Prefixes of actions the closure may route without listing them:
        the tools of a server without a capability snapshot, every
        model-emitted function, every action a registered provenance binds."""
        out = [f"mcp:{s['name']}/" for s in self.closure.get("mcp_servers", ()) if s.get("snapshot") is None]
        return out + ["model:"] + list(self.bound_prefixes)

    def pattern_bound(self, pattern: str) -> bool:
        """Whether an action or a glob of one matches a bound action."""
        if not has_wildcard(pattern):
            return self.bound(pattern)
        if any(glob_match(pattern, a) for a in self.known_actions()):
            return True
        return any(glob_can_extend(pattern, p) for p in self.open_prefixes())

    def pattern_has_unlisted(self, pattern: str) -> bool:
        """Whether `pattern` may match an action whose grants cannot be
        enumerated: one without a grant type, or one the closure does not
        list (a glob over a server without a snapshot, over `model:`)."""
        if not has_wildcard(pattern):
            return not grant_target_known(pattern)
        return any(glob_can_extend(pattern, p) for p in self.open_prefixes())

    # -- agents, grants and callers --------------------------------------------

    def granted(self, action: str) -> Optional[Set[str]]:
        """The agent members that may perform `action` (an exact action or a
        glob of one), or None when that cannot be known from configuration
        (an action without a grant type, a glob over unlisted actions)."""
        if has_wildcard(action):
            if self.pattern_has_unlisted(action):
                return None
            out: Set[str] = set()
            for a in self.known_actions():
                if glob_match(action, a):
                    sub = self.granted(a)
                    if sub is None:
                        return None
                    out |= sub
            return out
        if not grant_target_known(action):
            return None
        subject = self.grant_subject(action)
        if subject is None:
            return None
        gtype, target = subject
        # A skill_exec grant naming the skill by its exact name covers every
        # version of it (`agent_authz::with_skill_versions`; a pattern is
        # matched against the version's id only).
        name = grant_target(action)[1] if gtype == "skill_exec" else None
        # An llm_call grant covers a model by its name or the provider's
        # model name it calls (`agent_authz::with_model_names`): either
        # names the model the action reaches.
        aliases = ({n for pair in self.closure.get("llm_model_pairs", ()) if target in pair for n in pair}
                   if gtype == "llm_call" else set())
        out = set()
        for agent in self.closure.get("agents", ()):
            decision = None
            for g in agent.get("grants", ()):
                if not self._live(g) or g.get("action_type") != gtype:
                    continue
                covers, effect = _grant_reading(gtype, g.get("target") or "", g.get("effect"))
                if not (covers(target) or (name is not None and g.get("target") == name)
                        or any(covers(a) for a in aliases)):
                    continue
                # Strictest matching grant wins, as the gateway decides.
                if decision is None or _EFFECT_RANK.get(effect, 3) > _EFFECT_RANK.get(decision, 3):
                    decision = effect
            if decision is None:
                if not agent.get("default_deny", True):
                    out.add(agent["id"])
            elif decision in ("allow", "approval_required"):
                out.add(agent["id"])
        return out

    def _live(self, grant: Mapping[str, Any]) -> bool:
        if not grant.get("enabled", True):
            return False
        expires = grant.get("expires_at")
        return expires is None or parse_ts(expires) > self.now

    def caller_paths(self, stage: str) -> List[str]:
        paths = []
        pol = (self.closure.get("effective_identity_policy") or {}).get(stage) or {}
        if pol.get("mode") == "audit" or pol.get("min_assurance") in KEY_LEVELS:
            paths.append("api_key")
        if any(p.get("serves_system") for p in self.closure.get("session_path_providers", ())):
            paths.append("session")
        return paths

    # -- facts ---------------------------------------------------------------

    def trusted(self, action: str) -> bool:
        p = prefix(action)
        if p == "mcp:":
            server, tool = split_mcp(action)
            s = self.server(server)
            if s is None:
                return False
            return bool((s.get("tool_fact_trust") or {}).get(tool, s.get("trusted_fact_source", False)))
        name = action[len(p):] if p else ""
        if p == "skill:":
            k = self._named("skills", name)
            return bool(k and k.get("trusted_fact_source"))
        if p == "a2a:":
            c = self._named("agent_cards", name)
            return bool(c and c.get("trusted_fact_source"))
        return False

    def delegate_card(self, action: str) -> bool:
        return action.startswith("a2a:") and any(
            d.get("type") == "shared_service" and d.get("card") == action[4:]
            for d in self.closure.get("dependencies", ()))

    def provenance_possible(self, value: str, action: str) -> bool:
        if value == "gateway_observed":
            return True
        if value == "delegate_reported":
            return self.delegate_card(action)
        return value in self.provenances

    def fact_recorded(self, matcher: Mapping[str, Any], fact: str) -> bool:
        """Whether a fact `matcher` reads can ever be on one of its events:
        recorded by a provenance the matcher accepts."""
        action = matcher["action"]
        for prov in matcher.get("provenance") or ["gateway_observed"]:
            if not self.provenance_possible(prov, action):
                continue
            if prov == "delegate_reported":
                if fact in DELEGATE_FACTS:
                    return True
                continue
            ex = next((e for e in self.extractors
                       if e.get("action") == action and e.get("phase") == matcher.get("phase")), None)
            if ex is not None and any(f.get("name") == fact for f in ex.get("facts") or ()) and self.trusted(action):
                return True
        return False

    def arg_properties(self, action: str) -> Optional[List[str]]:
        """The first-level properties of an action's input schema, or None
        when no schema is known."""
        if has_wildcard(action):
            return None
        p = prefix(action)
        if p == "mcp:":
            server, tool = split_mcp(action)
            s = self.server(server)
            if s is None or s.get("snapshot") is None or tool not in s["snapshot"]:
                return None
            return list(s["snapshot"][tool])
        key = {"skill:": "skills", "a2a:": "agent_cards"}.get(p or "")
        if key is None:
            return None
        entry = self._named(key, action[len(p):])
        props = None if entry is None else entry.get("input_properties")
        return None if props is None else list(props)


_EFFECT_RANK = {"allow": 1, "approval_required": 2, "deny": 3}


def _grant_reading(gtype: str, pattern: str, effect: Any) -> Tuple[Any, Any]:
    """`(covers(target), effect)` of a grant as the gateway reads it. An
    `mcp_tool` grant's parts are matched each against its own part of
    `<server id>/<tool>`; one that names no server denies what it states on
    every server (`mcp_targets.unreadable_reading`)."""
    if gtype != mcp_targets.MCP_TOOL:
        return (lambda target: glob_match(pattern, target)), effect
    if mcp_targets.grant_target_problem(gtype, pattern):
        pattern, effect = mcp_targets.unreadable_reading(pattern), "deny"

    def covers(target: str) -> bool:
        parts = mcp_targets.mcp_parts(target)
        return parts is not None and mcp_targets.grant_covers(pattern, parts[0], parts[1])

    return covers, effect


def prefix(action: str) -> Optional[str]:
    for p in _PREFIXES:
        if action.startswith(p):
            return p
    return None


def split_mcp(action: str) -> Tuple[str, str]:
    server, _, tool = action[4:].partition("/")
    return server, tool


def grant_target_known(action: str) -> bool:
    return prefix(action) in GRANT_TYPE


def grant_target(action: str) -> Tuple[str, str]:
    """`(grant action type, target)`: MCP and system tools by tool name,
    skills, cards and models by name."""
    p = prefix(action) or ""
    target = split_mcp(action)[1] if p == "mcp:" else action[len(p):]
    return GRANT_TYPE[p], target


def parse_ts(text: str) -> datetime:
    value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def glob_can_extend(pattern: str, start: str) -> bool:
    """Whether `pattern` matches some text that starts with `start` (the
    run-policy glob: `*` any run, `?` one character that is not `/`)."""
    states = {0}
    for ch in start:
        nxt: Set[int] = set()
        for i in _closure(pattern, states):
            if i < len(pattern):
                c = pattern[i]
                if c == "*":
                    nxt.add(i)
                elif (c == "?" and ch != "/") or c == ch:
                    nxt.add(i + 1)
        states = nxt
        if not states:
            return False
    return bool(_closure(pattern, states))


def _closure(pattern: str, states: Iterable[int]) -> Set[int]:
    out = set(states)
    for i in sorted(out):
        j = i
        while j < len(pattern) and pattern[j] == "*":
            j += 1
            out.add(j)
    return out


# ---------------------------------------------------------------------------
# Rule shape
# ---------------------------------------------------------------------------


def consumes_event(world: World, d: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """The event a `consumes` rule relies on: the delegate's reported outcome."""
    outcome = d.get("outcome") or {}
    dep = next((x for x in world.closure.get("dependencies", ()) if x.get("id") == outcome.get("dependency")), None)
    if dep is None or not dep.get("card"):
        return None
    return {"action": f"a2a:{dep['card']}", "phase": "response", "provenance": ["delegate_reported"],
            "where": [{"fact": "outcome_id", "eq": outcome.get("id")}]}


def prerequisites(world: World, p: Mapping[str, Any]) -> List[Tuple[str, Mapping[str, Any], List[Any]]]:
    """`(json path, matcher, rule-level correlate pairs)` of each event that
    must have happened."""
    d, k = p["definition"], p["kind"]
    if k == "requires":
        return [("/event", d["event"], as_list(d.get("correlate")))]
    if k == "once_per":
        return [("/per", d["per"], as_list(d.get("correlate")))]
    if k == "consumes":
        event = consumes_event(world, d)
        return [("/outcome", event, [])] if event else []
    return []


def matchers(p: Mapping[str, Any]) -> List[Tuple[str, Mapping[str, Any], List[Any]]]:
    """`(json path, matcher, correlate pairs that read it)` of every authored
    matcher of the rule."""
    d, k = p["definition"], p["kind"]
    out: List[Tuple[str, Mapping[str, Any], List[Any]]] = []
    if k in ("requires", "forbids_after", "at_most", "sum_at_most"):
        out.append(("/event", d["event"], as_list(d.get("correlate"))))
    if k == "requires" and "invalidated_by" in d:
        out.append(("/invalidated_by", d["invalidated_by"], as_list(d["invalidated_by"].get("correlate"))))
    if k == "once_per":
        out.append(("/per", d["per"], as_list(d.get("correlate"))))
    if k == "exclusive":
        for i, s in enumerate(d["sides"]):
            out.append((f"/sides/{i}", s, as_list(d.get("correlate"))))
    return out


def applies_actions(p: Mapping[str, Any]) -> List[str]:
    if p["kind"] == "exclusive":
        return [s["action"] for s in p["definition"]["sides"]]
    return [p["definition"]["applies_to"]["action"]]


def facts_read(p: Mapping[str, Any], path: str, matcher: Mapping[str, Any], pairs: Sequence[Any],
               compiled: Mapping[str, Any]) -> List[str]:
    out = [c["fact"] for c in as_list(matcher.get("where")) if isinstance(c, dict) and "fact" in c]
    out += [x["event_fact"] for x in pairs if isinstance(x, dict) and "event_fact" in x]
    comp = compiled.get(p["id"], {}).get(path + "/condition")
    if comp and comp.get("references"):
        out += comp["references"].get("event_facts") or []
    for key in ("fresh_until", "max_age"):
        member = matcher.get(key)
        if isinstance(member, dict):
            fact = member.get("fact") or member.get("from_fact")
            if fact:
                out.append(fact)
    return out


def norm_matcher(m: Mapping[str, Any]) -> Dict[str, Any]:
    """Normal form: `where` and `correlate` as lists, the default provenance
    written out and sorted."""
    out = dict(m)
    for k in ("where", "correlate"):
        if k in out:
            out[k] = as_list(out[k])
    if "action" in out and "phase" in out:
        out["provenance"] = sorted(out.get("provenance") or ["gateway_observed"])
    return {k: (norm_matcher(v) if isinstance(v, dict) and k in ("event", "invalidated_by", "per") else v)
            for k, v in sorted(out.items())}


def canonical(p: Mapping[str, Any]) -> Tuple[str, str, str]:
    """What `duplicate_rule` compares: the kind, the definition in normal
    form without its message, the effect."""
    d = {k: v for k, v in p["definition"].items() if k != "message"}
    if "sides" in d:
        d["sides"] = [norm_matcher(x) for x in d["sides"]]
    return p["kind"], repr(norm_matcher(d)), p["effect"]


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------


def _check(code: str, reason: Optional[str], message: str, field_path: str,
           related: Iterable[str] = ()) -> Dict[str, Any]:
    return {
        "code": code,
        "severity": SEVERITY.get(code, WARNING),
        "reason": reason,
        "message": message,
        "field": field_path,
        "related_policy_ids": sorted(set(related)),
        "docs_url": DOCS_URL + code,
    }


def contradiction_between(a: Mapping[str, Any], c: Mapping[str, Any]) -> Optional[Tuple[str, str]]:
    """Rule A (`requires`) against rule C (`forbids_after` or `exclusive`):
    None, or `("certain" | "possible", reason)`."""
    if a["kind"] != "requires" or c["kind"] not in ("forbids_after", "exclusive"):
        return None
    if not (a.get("enabled", True) and c.get("enabled", True)):
        return None
    da, dc = a["definition"], c["definition"]
    x, b = da["event"]["action"], da["applies_to"]["action"]
    if c["kind"] == "forbids_after":
        if dc["applies_to"]["action"] != b or dc["event"]["action"] != x:
            return None
        cm, reason = dc["event"], "forbids_requires"
    else:
        acts = [s["action"] for s in dc["sides"]]
        if sorted(acts) != sorted([x, b]) or x == b:
            return None
        cm, reason = dc["sides"][acts.index(x)], "exclusive_requires"
    if any(e not in ("deny", "approval_required") for e in (a["effect"], c["effect"])):
        return None
    a_prov = set(da["event"].get("provenance") or ["gateway_observed"])
    c_prov = set(cm.get("provenance") or ["gateway_observed"])
    aw = within_seconds(da["within"]) if "within" in da else None
    cw = within_seconds(dc["within"]) if "within" in dc else None
    certain = (
        a.get("mode") == "enforce" and c.get("mode") == "enforce"
        and a["effect"] == "deny" and c["effect"] == "deny"
        and "condition" not in da and "condition" not in dc
        and "where" not in cm and "correlate" not in dc and "condition" not in cm
        and a_prov <= c_prov
        # A request-phase matcher also matches a call's final response or error.
        and cm["phase"] in ("request", da["event"]["phase"])
        and (cw is None or (aw is not None and aw <= cw))
    )
    return ("certain" if certain else "possible"), reason


def evaluate(world: World, policies: Sequence[Mapping[str, Any]], draft: Mapping[str, Any], stage: str,
             compiled: Optional[Mapping[str, Mapping[str, Any]]] = None) -> Tuple[List[Dict[str, Any]],
                                                                                    List[Dict[str, Any]], str]:
    """`(problems, checks, save outcome)` of `draft` against the system's
    other rules at `stage`.

    A rule is `{id, kind, effect, mode, enabled, definition}`, `definition`
    the stored rule without id, kind, effect and mode. `compiled` is the
    core's compile per rule id and condition path (`{"/event/condition":
    {ok, errors, warnings, references}}`). The checks are sorted by code,
    reason, related ids; a compile error is a problem, `{field, code,
    message}`."""
    compiled = compiled or {}
    others = [p for p in policies if p["id"] != draft["id"]]
    d = draft["definition"]
    problems: List[Dict[str, Any]] = []
    for path, comp in sorted((compiled.get(draft["id"]) or {}).items()):
        for e in comp.get("errors") or ():
            problems.append({"field": path.lstrip("/").replace("/", "."), "code": e["code"],
                             "message": e.get("message") or e["code"]})
    out: List[Dict[str, Any]] = []
    paths = world.caller_paths(stage)
    no_caller = not world.closure.get("agents") and not paths
    applies = applies_actions(draft)

    for path, m, pairs in prerequisites(world, draft):
        out += _prerequisite_checks(world, draft, path, m, pairs, compiled, paths, no_caller, stage)
    if draft["kind"] == "consumes" and not prerequisites(world, draft):
        out.append(_check("unreachable_prerequisite", "action_not_bound",
                          "The dependency this rule consumes from is not an edge of the AI System with an agent "
                          "card, so its outcome can never be reported.", "/outcome/dependency"))

    if draft["kind"] == "requires" and "invalidated_by" in d:
        m = d["invalidated_by"]
        if not world.bound(m["action"]):
            out.append(_check("invalidation_unreachable", "action_not_bound",
                              f"The AI System cannot call {m['action']}, so the prerequisite is never invalidated "
                              "and the rule is looser than written.", "/invalidated_by/action"))
        elif any(not world.fact_recorded(m, f)
                 for f in facts_read(draft, "/invalidated_by", m, as_list(m.get("correlate")), compiled)):
            out.append(_check("invalidation_unreachable", "facts_not_recorded",
                              f"The invalidating event of {m['action']} reads facts that are never recorded, so it "
                              "never fires and the rule is looser than written.", "/invalidated_by"))

    out += _never_applies(world, draft, compiled, paths, no_caller)
    out += _dead_correlations(world, draft, applies)

    for o in others:
        for a, c in ((draft, o), (o, draft)):
            r = contradiction_between(a, c)
            if r:
                out.append(_contradiction(r, a, c, o["id"], draft))

    for o in others:
        if canonical(o) == canonical(draft):
            out.append(_check("duplicate_rule", None,
                              f"Rule '{o['id']}' has the same definition; one of the two is redundant.", "",
                              [o["id"]]))

    out += _shadowed_caps(world, draft, others)

    for path, comp in sorted((compiled.get(draft["id"]) or {}).items()):
        for w in comp.get("warnings") or ():
            out.append({"code": w["code"], "severity": WARNING, "reason": w.get("reason"),
                        "message": w.get("message") or w["code"], "field": path,
                        "related_policy_ids": [], "docs_url": DOCS_URL + "conditions"})
        if comp.get("unavailable"):
            out.append(_check("condition_evaluator_unavailable", None,
                              "The condition evaluator could not be reached: the checks that read this "
                              "condition are not complete.", path))

    out += _unrecorded_history(draft, others, compiled)

    out.sort(key=lambda c: (c["code"], c["reason"] or "", c["related_policy_ids"], c["field"]))
    if problems:
        save = SAVE_INVALID
    elif draft.get("mode") == "enforce" and any(c["severity"] == BLOCKING for c in out):
        save = SAVE_CHECK_FAILED
    else:
        save = SAVE_SAVED
    return problems, out, save


def _prerequisite_checks(world: World, draft: Mapping[str, Any], path: str, m: Mapping[str, Any],
                         pairs: Sequence[Any], compiled: Mapping[str, Any], paths: Sequence[str],
                         no_caller: bool, stage: str) -> List[Dict[str, Any]]:
    out = []
    d = draft["definition"]
    x = m["action"]
    x_bound = world.bound(x)
    if not x_bound:
        out.append(_check("unreachable_prerequisite", "action_not_bound",
                          f"The AI System cannot call {x}: the prerequisite can never be recorded.",
                          f"{path}/action" if path != "/outcome" else "/outcome/dependency"))
    elif any(not world.fact_recorded(m, f) for f in facts_read(draft, path, m, pairs, compiled)):
        out.append(_check("unreachable_prerequisite", "facts_not_recorded",
                          f"The prerequisite reads facts of {x} that are never recorded: no extractor declares "
                          "them for that action and phase, or the source is not a trusted fact source.", path))
    prov = m.get("provenance") or ["gateway_observed"]
    if not any(world.provenance_possible(v, x) for v in prov):
        out.append(_check("unreachable_prerequisite", "provenance_unavailable",
                          f"No provenance the prerequisite accepts can occur on {x}.", f"{path}/provenance"))
    if draft["kind"] == "requires" and x == d["applies_to"]["action"] and m["phase"] == "request":
        out.append(_check("unreachable_prerequisite", "self_dependent",
                          f"The rule requires a request of {x} before {x} itself: the first call can never pass.",
                          f"{path}/action"))
    target = d["applies_to"]["action"]
    if x_bound and world.pattern_bound(target) and not no_caller:
        gx, gb = world.granted(x), world.granted(target)
        if gx is not None and gb is not None and not (gx & gb):
            if paths:
                reach = " and ".join({"api_key": "API keys while the identity policy admits keys",
                                      "session": "Portal sessions"}[p] for p in paths)
                out.append(_check("prerequisite_not_granted", "no_agent_grant",
                                  f"No agent that may call {target} may also call {x}: the prerequisite is "
                                  f"reachable only by {reach}.", f"{path}/action"))
            else:
                out.append(_check("unreachable_prerequisite", "no_common_caller",
                                  f"No caller of the AI System at {stage} can both call {x} and reach {target}: "
                                  "no agent is granted both, and no API key or session can act.",
                                  f"{path}/action"))
    return out


def _never_applies(world: World, draft: Mapping[str, Any], compiled: Mapping[str, Any], paths: Sequence[str],
                   no_caller: bool) -> List[Dict[str, Any]]:
    out = []
    if draft["kind"] != "exclusive":
        target = draft["definition"]["applies_to"]["action"]
        if not world.pattern_bound(target):
            out.append(_check("never_applies", "action_not_bound",
                              f"The AI System cannot call {target}: the rule applies to nothing.",
                              "/applies_to/action"))
        elif no_caller:
            out.append(_check("never_applies", "no_caller",
                              "The AI System has no agent members and no API key or session can act in it: "
                              "nothing runs, so the rule applies to nothing.", "/applies_to/action"))
        elif not paths and world.granted(target) == set():
            out.append(_check("never_applies", "no_agent_grant",
                              f"No agent member is granted {target} and no API key or session can act: the rule "
                              "applies to nothing.", "/applies_to/action"))
    rc = (compiled.get(draft["id"]) or {}).get("/condition")
    if rc and any(w.get("code") == "condition_constant" and w.get("reason") == "always_false"
                  for w in rc.get("warnings") or ()):
        out.append(_check("never_applies", "condition_false",
                          "The rule condition is always false: the rule applies to no step.", "/condition"))
    return out


def _first_token(pointer: str) -> str:
    return pointer.split("/")[1].replace("~1", "/").replace("~0", "~")


def _dead_correlations(world: World, draft: Mapping[str, Any], applies: Sequence[str]) -> List[Dict[str, Any]]:
    out = []
    d = draft["definition"]
    prereq_paths = {path for path, _, _ in prerequisites(world, draft)}
    for path, m, pairs in matchers(draft):
        for i, pr in enumerate(pairs):
            if not isinstance(pr, dict):
                continue
            # A prerequisite's never-recorded fact is already unreachable.
            if "event_fact" in pr and path not in prereq_paths and not world.fact_recorded(m, pr["event_fact"]):
                out.append(_check("dead_correlation", "fact_not_recorded",
                                  f"The correlation reads the fact '{pr['event_fact']}' of {m['action']}, which is "
                                  "never recorded: the pair can never match.", f"{path}/correlate"))
            if "event_input" in pr:
                props = world.arg_properties(m["action"])
                if props is not None and _first_token(pr["event_input"]) not in props:
                    out.append(_check("dead_correlation", "argument_not_in_schema",
                                      f"{m['action']} declares no argument {pr['event_input']}: the pair can never "
                                      "match.", f"{path}/correlate"))
    inv = d.get("invalidated_by") if isinstance(d.get("invalidated_by"), dict) else {}
    for base, pr in [("/correlate", x) for x in as_list(d.get("correlate"))] + \
            [("/invalidated_by/correlate", x) for x in as_list(inv.get("correlate"))]:
        if not isinstance(pr, dict) or "action_arg" not in pr:
            continue
        for act in applies:
            props = world.arg_properties(act)
            if props is not None and _first_token(pr["action_arg"]) not in props:
                out.append(_check("dead_correlation", "argument_not_in_schema",
                                  f"{act} declares no argument {pr['action_arg']}: the pair can never match.", base))
    return out


def _contradiction(r: Tuple[str, str], a: Mapping[str, Any], c: Mapping[str, Any], other_id: str,
                   draft: Mapping[str, Any]) -> Dict[str, Any]:
    level, reason = r
    b = a["definition"]["applies_to"]["action"]
    x = a["definition"]["event"]["action"]
    how = "forbids it after" if reason == "forbids_requires" else "makes the two exclusive with"
    if level == "certain":
        return _check("contradiction", reason,
                      f"Rule '{a['id']}' requires {x} before {b}, and rule '{c['id']}' {how} {x}: {b} can never "
                      "run.", "", [other_id])
    blocked_if_enforced = (
        a["effect"] == "deny" and c["effect"] == "deny"
        and contradiction_between({**a, "mode": "enforce"}, {**c, "mode": "enforce"}) == ("certain", reason)
    )
    tail = (" Switching both to enforce will be refused." if blocked_if_enforced
            else " Something can still separate them (a condition, a correlation, a window, a provenance or "
                 "an approval).")
    return _check("possible_contradiction", reason,
                  f"Rule '{a['id']}' requires {x} before {b}, and rule '{c['id']}' {how} {x}.{tail}", "",
                  [other_id])


def _cap_limit(p: Mapping[str, Any]) -> Any:
    d = p["definition"]
    return d["n"] if p["kind"] == "at_most" else d["max"]


def _cap_key(p: Mapping[str, Any]) -> Tuple[Any, ...]:
    d = p["definition"]
    return (p["kind"], d["applies_to"]["action"], repr(norm_matcher(d["event"])),
            repr(as_list(d.get("correlate"))), d.get("within"), d.get("sum"))


def _shadowed_caps(world: World, draft: Mapping[str, Any], others: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    if draft["kind"] not in ("at_most", "sum_at_most"):
        return out
    d = draft["definition"]
    mine = float(_cap_limit(draft))
    for o in others:
        if o["kind"] != draft["kind"] or _cap_key(o) != _cap_key(draft) or not o.get("enabled", True):
            continue
        theirs = float(_cap_limit(o))
        # The larger of two caps never binds: it carries the check.
        if mine > theirs:
            out.append(_check("shadowed_cap", draft["kind"],
                              f"Rule '{o['id']}' caps the same events at {_cap_limit(o)}, below this rule's "
                              f"{_cap_limit(draft)}: this cap never binds.",
                              "/n" if draft["kind"] == "at_most" else "/max", [o["id"]]))
    env = (world.closure.get("envelope") or {}).get("max_calls_per_action_per_run") or {}
    ev = d["event"]
    target = d["applies_to"]["action"]
    if (draft["kind"] == "at_most" and target in env and ev["action"] == target and ev["phase"] == "request"
            and "correlate" not in d and "within" not in d and "where" not in ev and "condition" not in ev
            and "condition" not in d and env[target] != d["n"]):
        if d["n"] > env[target]:
            message = (f"The envelope caps {target} at {env[target]} calls per run, below this rule's {d['n']}: "
                       "this cap never binds.")
        else:
            message = (f"This rule caps {target} at {d['n']} calls per run, below the envelope's {env[target]}: "
                       "the envelope's cap for it never binds.")
        out.append(_check("shadowed_cap", "envelope", message, "/n", [ENVELOPE_PER_ACTION_ID]))
    return out


def named_inputs(others: Sequence[Mapping[str, Any]], compiled: Mapping[str, Any]) -> Set[Tuple[str, str]]:
    """`(action, pointer)` the gateway already records on steps of `action`
    for the system's other enabled rules: a correlation's `event_input`, what
    an event condition reads of its event's step, and what a rule condition
    reads of a step it applies to."""
    named: Set[Tuple[str, str]] = set()
    for o in others:
        if not o.get("enabled", True):
            continue
        comp = compiled.get(o["id"]) or {}
        for path, m, pairs in matchers(o):
            for pr in pairs:
                if isinstance(pr, dict) and "event_input" in pr:
                    named.add((m["action"], pr["event_input"]))
            refs = (comp.get(path + "/condition") or {}).get("references") or {}
            for ptr in refs.get("event_input_paths") or ():
                named.add((m["action"], ptr))
        rule_refs = (comp.get("/condition") or {}).get("references") or {}
        for act in applies_actions(o):
            for ptr in rule_refs.get("arg_paths") or ():
                named.add((act, ptr))
    return named


def _unrecorded_history(draft: Mapping[str, Any], others: Sequence[Mapping[str, Any]],
                        compiled: Mapping[str, Any]) -> List[Dict[str, Any]]:
    out = []
    named = named_inputs(others, compiled)
    comp = compiled.get(draft["id"]) or {}
    for path, m, pairs in matchers(draft):
        reads = [pr["event_input"] for pr in pairs if isinstance(pr, dict) and "event_input" in pr]
        reads += ((comp.get(path + "/condition") or {}).get("references") or {}).get("event_input_paths") or []
        for ptr in sorted(set(reads)):
            if (m["action"], ptr) not in named:
                out.append(_check("reads_unrecorded_history", None,
                                  f"Steps of {m['action']} recorded before this save do not carry the argument "
                                  f"{ptr}: runs in progress (up to one run lifetime) cannot satisfy it.", path))
    return out


# ---------------------------------------------------------------------------
# The lifecycle gate
# ---------------------------------------------------------------------------


def gate(world: World, policies: Sequence[Mapping[str, Any]],
         compiled: Optional[Mapping[str, Mapping[str, Any]]] = None, stage: str = GATE_STAGE) -> Dict[str, Any]:
    """Whether every enabled `enforce` rule is free of blocking checks at
    `stage`: `{satisfied, offending_policies, offending_count}`. An `enforce`
    rule whose conditions could not be compiled offends too (its checks are
    not known)."""
    offending: List[Dict[str, Any]] = []
    for p in policies:
        if not (p.get("enabled", True) and p.get("mode") == "enforce"):
            continue
        _, checks, _ = evaluate(world, policies, p, stage, compiled)
        for c in checks:
            if c["severity"] == BLOCKING or c["code"] == "condition_evaluator_unavailable":
                offending.append({"policy_id": p["id"], "code": c["code"], "reason": c["reason"],
                                  "message": c["message"]})
    return {"satisfied": not offending, "offending_policies": offending[:GATE_OFFENDING_MAX],
            "offending_count": len(offending)}


# ---------------------------------------------------------------------------
# From the database
# ---------------------------------------------------------------------------


def policy_row(policy: Any) -> Dict[str, Any]:
    """A stored run policy (a `RunPolicy`) as the checks read it."""
    return {"id": policy.id, "kind": policy.kind, "effect": policy.effect, "mode": policy.mode,
            "enabled": bool(policy.enabled), "definition": dict(policy.definition or {})}


def draft_row(rule: Mapping[str, Any], *, enabled: bool = True) -> Dict[str, Any]:
    """A validated rule (authoring form) as the checks read it."""
    definition = {k: v for k, v in rule.items() if k not in ("id", "kind", "effect", "mode")}
    return {"id": rule["id"], "kind": rule["kind"], "effect": rule["effect"], "mode": rule.get("mode", "audit"),
            "enabled": bool(enabled), "definition": definition}


def rule_of_row(row: Mapping[str, Any]) -> Dict[str, Any]:
    """The authoring form of a checks row."""
    return {"id": row["id"], "kind": row["kind"], **row["definition"], "effect": row["effect"], "mode": row["mode"]}


def _snapshot(db: Any, server: Any) -> Tuple[Optional[Dict[str, List[str]]], Dict[str, Any]]:
    """`(tool -> input property names, tool -> input schema)` of the latest
    capability discovery of `server`; `(None, {})` when none is known."""
    from app.database.models.mcp_capability_snapshot import MCPCapabilitySnapshot

    latest = (
        db.query(MCPCapabilitySnapshot)
        .filter(MCPCapabilitySnapshot.tenant_id == server.tenant_id,
                MCPCapabilitySnapshot.mcp_server_id == server.id)
        .order_by(MCPCapabilitySnapshot.snapshot_at.desc())
        .first()
    )
    capabilities = latest.capabilities if latest is not None else server.capabilities
    tools = capabilities.get("tools") if isinstance(capabilities, dict) else None
    if not isinstance(tools, list):
        return None, {}
    snapshot: Dict[str, List[str]] = {}
    schemas: Dict[str, Any] = {}
    for tool in tools:
        if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
            continue
        schema = tool.get("inputSchema")
        props = schema.get("properties") if isinstance(schema, dict) else None
        snapshot[tool["name"]] = sorted(props) if isinstance(props, dict) else []
        if isinstance(schema, dict):
            schemas[tool["name"]] = schema
    return snapshot, schemas


def _refused_tools(db: Any, system: Any) -> Dict[str, Set[str]]:
    """`server config id -> tools` a group of the system's walk disables."""
    from app.database.models.resource_group import resource_group_mcp_capabilities as caps

    groups = [system.id, *(g.id for g in system.get_ancestors())]
    rows = db.query(caps).filter(caps.c.resource_group_id.in_(groups), caps.c.capability_type == "tool",
                                 caps.c.access == "disabled").all()
    out: Dict[str, Set[str]] = {}
    for r in rows:
        out.setdefault(r.server_config_id, set()).add(r.capability_name)
    return out


def _mcp_servers(db: Any, system: Any, entries: Sequence[Mapping[str, Any]]) -> List[Dict[str, Any]]:
    from app.database.models.mcp_server import MCPServer
    from app.database.models.mcp_server_tool_fact_trust import MCPServerToolFactTrust
    from app.database.models.virtual_server import VirtualServer

    refused = _refused_tools(db, system)
    by_name: Dict[str, Dict[str, Any]] = {}
    for entry in entries:
        gated = refused.get(entry.get("id"), set())
        if entry.get("mcp_server_id"):
            server = db.query(MCPServer).filter(MCPServer.id == entry["mcp_server_id"]).first()
            if server is None:
                continue
            trust = {
                r.tool_name: bool(r.trusted)
                for r in db.query(MCPServerToolFactTrust).filter(MCPServerToolFactTrust.mcp_server_id == server.id)
            }
            snapshot, schemas = _snapshot(db, server)
            item = {"name": server.name, "id": server.id, "trusted_fact_source": bool(server.trusted_fact_source),
                    "tool_fact_trust": trust, "snapshot": snapshot, "schemas": schemas, "gated_tools": gated}
        elif entry.get("virtual_server_id"):
            vs = db.query(VirtualServer).filter(VirtualServer.id == entry["virtual_server_id"]).first()
            if vs is None:
                continue
            # Its tools come from its backends: not listed here, so bound.
            item = {"name": vs.name, "trusted_fact_source": False, "tool_fact_trust": {}, "snapshot": None,
                    "schemas": {}, "gated_tools": gated}
        else:
            continue
        present = by_name.get(item["name"])
        if present is None:
            by_name[item["name"]] = item
        else:
            # The same server bound twice: a tool is refused only where every
            # binding refuses it.
            present["gated_tools"] = set(present["gated_tools"]) & set(item["gated_tools"])
    for item in by_name.values():
        item["gated_tools"] = sorted(item["gated_tools"])
    return list(by_name.values())


def session_path_answers(db: Any, system: Any) -> List[Dict[str, Any]]:
    """Each registered session-path provider's answer for `system`. A
    provider that fails answers that it serves the system: a path nobody can
    rule out is a path."""
    import logging

    from app.composition.hooks import HOOKS, RUN_POLICY_SESSION_PATHS

    out = []
    for spec in HOOKS.specs():
        if spec.point != RUN_POLICY_SESSION_PATHS:
            continue
        try:
            serves = spec.call(db=db, tenant_id=system.tenant_id, system=system)
            if not isinstance(serves, bool):
                raise ValueError(f"a session-path provider returned {serves!r}, not a boolean")
        except Exception:  # noqa: BLE001 — a provider cannot rule a path out by failing
            logging.getLogger(__name__).exception("run policy checks: session-path provider %s failed", spec.name)
            serves = True
        out.append({"name": spec.name, "serves_system": serves})
    return out


def load_world(db: Any, system: Any, *, stages: Sequence[str], now: Optional[datetime] = None,
               extractors: Optional[Sequence[Mapping[str, Any]]] = None) -> World:
    """The `World` of `system` read from the database: its resolved closure,
    its agents and their grants, the identity policy at each of `stages`,
    the session-path providers' answers, its extractors and the registered
    provenances. `extractors` (stored form, `to_dict()`) stands in for the
    stored ones: a plan checks a rule against the extractors it applies."""
    from app.composition.hooks import RUN_POLICY_PROVENANCES, run_policy_action_prefixes, vocabulary
    from app.database.models.agent_card import AgentCard
    from app.database.models.agent_identity import AGENT_STATUS_DELETED, AgentIdentity
    from app.database.models.agent_skill import AgentSkill
    from app.database.models.run_fact_extractor import RunFactExtractor
    from app.services import identity_policy
    from app.services.ai_system_closure import resolve_closure
    from app.services.run_policy_context import dependency_edges

    closure = resolve_closure(db, system)
    composition = closure.get("composition") or {}
    grants = closure.get("agent_grants") or []
    member_ids = [a["id"] for a in composition.get("agent_identities") or ()]
    identities = {a.id: a for a in db.query(AgentIdentity).filter(AgentIdentity.id.in_(member_ids))} if member_ids else {}
    agents = []
    for entry in composition.get("agent_identities") or ():
        identity = identities.get(entry["id"])
        # A revoked or deleted identity never acts again; a suspended or
        # disabled one may be resumed, so it still counts as a caller.
        if identity is None or identity.revoked_at is not None or identity.status == AGENT_STATUS_DELETED:
            continue
        agents.append({"id": entry["id"], "default_deny": bool(entry.get("default_deny", True)),
                       "grants": [g for g in grants if g.get("agent_id") == entry["id"]]})
    skill_names = [k.get("name") for k in composition.get("skills") or () if k.get("name")]
    skills = [
        {"name": k.name, "id": k.id, "trusted_fact_source": bool(k.trusted_fact_source), "input_properties": None}
        for k in db.query(AgentSkill).filter(AgentSkill.tenant_id == system.tenant_id,
                                             AgentSkill.name.in_(skill_names))
    ] if skill_names else []
    cards = [
        {"name": c.name, "id": c.id, "trusted_fact_source": bool(c.trusted_fact_source), "input_properties": None}
        for c in db.query(AgentCard).filter(AgentCard.tenant_id == system.tenant_id)
    ]
    models = sorted({n for m in composition.get("llm_models") or () for n in (m.get("name"), m.get("model_name")) if n})
    envelope = closure.get("operating_envelope") or {}
    policies = {}
    for stage in stages:
        effective = identity_policy.resolve_group(db, system, to_stage=stage)["effective"]
        policies[stage] = {"mode": effective.get("mode"), "min_assurance": effective.get("min_assurance")}
    world_closure = {
        "mcp_servers": _mcp_servers(db, system, composition.get("mcp_servers") or ()),
        "skills": skills,
        "agent_cards": cards,
        "system_tool_servers": system_tool_servers(system.tenant_id),
        "a2a_call_targets": sorted({g["target"] for g in grants if g.get("action_type") == "a2a_call"
                                    and g.get("effect") != "deny" and g.get("target")}),
        "dependencies": [{"id": e["id"], "type": e["type"], "card": e["card"]}
                         for e in dependency_edges(db, system.tenant_id, system.id)],
        "llm_models": models,
        "llm_model_pairs": sorted([m.get("name"), m.get("model_name")] for m in composition.get("llm_models") or ()
                                  if m.get("name") and m.get("model_name")),
        "envelope": {"max_calls_per_action_per_run": dict(envelope.get("max_calls_per_action_per_run") or {})},
        "agents": agents,
        "effective_identity_policy": policies,
        "session_path_providers": session_path_answers(db, system),
    }
    extractors = [dict(e) for e in extractors] if extractors is not None else [
        e.to_dict() for e in db.query(RunFactExtractor)
        .filter(RunFactExtractor.tenant_id == system.tenant_id, RunFactExtractor.group_id == system.id)
    ]
    return World(
        closure=world_closure,
        extractors=extractors,
        provenances=tuple(vocabulary(RUN_POLICY_PROVENANCES).all),
        bound_prefixes=tuple(run_policy_action_prefixes().values()),
        now=now or datetime.now(timezone.utc),
    )


def compile_context(world: World, rows: Sequence[Mapping[str, Any]]) -> Any:
    """What the compile of the system's conditions reads, from its world and
    rules: the facts, the pointers kept sensitive, the tools' input schemas."""
    from types import SimpleNamespace

    from app.services.run_policies import _sensitive_inputs
    from app.services.run_policy_conditions import CompileContext

    holders = [SimpleNamespace(id=r["id"], kind=r["kind"], definition=r["definition"], effect=r["effect"],
                               mode=r["mode"]) for r in rows]

    def schema_of(action: str) -> Optional[Dict[str, Any]]:
        if not action.startswith("mcp:"):
            return None
        server, tool = split_mcp(action)
        s = world.server(server)
        return None if s is None else (s.get("schemas") or {}).get(tool)

    return CompileContext(extractors=world.extractors, sensitive_by_action=_sensitive_inputs(holders, world.extractors),
                          schema_of=schema_of)


def compile_all(tenant_id: str, world: World, rows: Sequence[Mapping[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """The core's compile of every condition of `rows`, for a read: one the
    core could not compile is marked `unavailable`."""
    from app.services.run_policy_conditions import compile_rule_or_mark, sites

    cctx = compile_context(world, rows)
    out = {}
    for row in rows:
        rule = rule_of_row(row)
        if sites(rule):
            out[row["id"]] = compile_rule_or_mark(tenant_id, rule, cctx)
    return out


def stage_of(system: Any) -> str:
    from app.database.models.ai_asset import LIFECYCLE_PROPOSED

    return system.lifecycle_stage or LIFECYCLE_PROPOSED


def checks_by_policy(db: Any, system: Any, policies: Sequence[Any], *, stage: Optional[str] = None,
                     world: Optional[World] = None) -> Dict[str, List[Dict[str, Any]]]:
    """Every stored rule's current checks (a read: the list and the detail),
    at the system's stage unless `stage` says otherwise."""
    return reads_by_policy(db, system, policies, stage=stage, world=world)[0]


def reads_by_policy(db: Any, system: Any, policies: Sequence[Any], *, stage: Optional[str] = None,
                    world: Optional[World] = None
                    ) -> Tuple[Dict[str, List[Dict[str, Any]]], Dict[str, Dict[str, Any]]]:
    """`(checks, references)` of every stored rule, one compile for both:
    `references[rule id]` is `{condition path: what it reads}` (empty for a
    rule without a condition)."""
    from app.services.run_policy_conditions import references_of

    stage = stage or stage_of(system)
    rows = [policy_row(p) for p in policies]
    if not rows:
        return {}, {}
    world = world or load_world(db, system, stages=[stage])
    compiled = compile_all(system.tenant_id, world, rows)
    return ({row["id"]: evaluate(world, rows, row, stage, compiled)[1] for row in rows},
            {row["id"]: references_of(compiled.get(row["id"]) or {}) for row in rows})


def check_policies(db: Any, system: Any, policies: Sequence[Any], draft: Optional[Mapping[str, Any]] = None, *,
                   stage: Optional[str] = None, enabled: bool = True,
                   compiled_draft: Optional[Mapping[str, Any]] = None) -> Tuple[List[Dict[str, Any]],
                                                                               List[Dict[str, Any]], str]:
    """`(problems, checks, save outcome)` of `draft` (a validated rule in
    authoring form, compared against the system's stored `policies` other
    than itself) at `stage` (the system's own by default). `compiled_draft`
    is the core's compile of the draft's conditions when the caller has it;
    the other rules' are read here."""
    stage = stage or stage_of(system)
    world = load_world(db, system, stages=[stage])
    rows = [policy_row(p) for p in policies if p.id != draft["id"]]
    mine = draft_row(draft, enabled=enabled)
    compiled = compile_all(system.tenant_id, world, rows)
    if compiled_draft is not None:
        compiled[mine["id"]] = dict(compiled_draft)
    return evaluate(world, rows + [mine], mine, stage, compiled)


def gate_policies(db: Any, system: Any, *, stage: str = GATE_STAGE) -> Dict[str, Any]:
    """The lifecycle requirement over the system's stored rules at `stage`."""
    from app.database.models.run_policy import RunPolicy

    policies = db.query(RunPolicy).filter(RunPolicy.tenant_id == system.tenant_id,
                                          RunPolicy.group_id == system.id).all()
    rows = [policy_row(p) for p in policies]
    if not any(r["enabled"] and r["mode"] == "enforce" for r in rows):
        return {"satisfied": True, "offending_policies": [], "offending_count": 0}
    world = load_world(db, system, stages=[stage])
    return gate(world, rows, compile_all(system.tenant_id, world, rows), stage)


__all__ = [
    "BLOCKING", "DOCS_URL", "ENVELOPE_PER_ACTION_ID", "GATE_OFFENDING_MAX", "GATE_STAGE", "REASONS",
    "SAVE_CHECK_FAILED", "SAVE_INVALID", "SAVE_SAVED", "SEVERITY", "SYSTEM_TOOLS", "WARNING", "World",
    "canonical", "check_policies", "checks_by_policy", "compile_all", "compile_context", "contradiction_between",
    "draft_row", "evaluate", "gate", "gate_policies", "glob_can_extend", "load_world", "named_inputs",
    "policy_row", "reads_by_policy", "rule_of_row", "session_path_answers", "stage_of",
]
