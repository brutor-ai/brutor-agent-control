# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a change to an AI System's run policies, fact extractors and fact
sources does to its contract: widened, narrowed or merely changed.

A **widening** is a change that can let through a step the old terms would
have refused, so an approver has to read it:

* a policy removed or disabled; `enforce` to `audit`; the effect relaxed
  (`deny` to `approval_required` to `warn`);
* on `requires`: `within` raised or removed, a `where` condition or a
  `correlate` pair removed, `invalidated_by` removed, `provenance` gaining a
  value, `invalidated_by` gaining a condition or a pair, or its action,
  phase or provenance changed;
* on `forbids_after` and `at_most`: `within` lowered or added, a `where`
  condition or a `correlate` pair added, a `provenance` value removed, and
  `n` raised on `at_most`;
* `applies_to` narrowed (an exact action out of a glob, or a longer prefix
  glob), or changed in a way that is neither narrower nor broader;
* on `sum_at_most`: `max` raised, `within` shortened or added (a window
  counts fewer transfers), the phase `request` to `response`, the `sum`
  pointer changed, a `correlate` pair added; on `exclusive`: a side replaced
  or given a `where` condition, a `correlate` pair added; on `once_per`:
  `within` raised or removed, a `per.where` condition removed, `per` action
  changed; on `consumes`: `max_age_seconds` raised or removed, a ruleset
  pattern added or the ruleset removed, `version_arg` removed, the outcome id
  from a variant to its outcome, the dependency changed; on every matcher:
  `fresh_until` or `max_age` removed or changed, `max_age.seconds` raised;
* per-run call-count maps of the envelope (`envelope:<term>[<key>]`): a key
  removed or a value raised;
* the kind changed, or the event's action or phase changed: each can loosen
  a rule, so each is a widening;
* a condition (compared byte for byte): changed anywhere, a widening; added
  to the rule or to an event it counts, forbids or is invalidated by, a
  widening; added to the event a `requires` or a `once_per` relies on, a
  narrowing (and the opposite when removed);
* an extractor or a fact removed, a fact made non-sensitive, or a fact's
  path or type changed;
* a fact source gaining trust: a server, skill or agent card flag set, a
  tool override to trusted where the tool was not trusted, an override to
  untrusted removed from a trusted server.

Every opposite move is a narrowing; a new message is a change. A tool
override that does not change what the tool's results are (an override to
trusted on a trusted server) is a change, never a widening. Each item names
its subject (`policy:<id>`, `extractor:<action>#<phase>[/<fact>]`,
`source:<kind>:<name>`, `source:mcp_tool:<server>/<tool>`) and its change;
the lists are sorted in byte order of subject, then change.

The input of each side is
`{run_policies: [rule], fact_extractors: [extractor], sources: [source]}`:
a rule is the policy as an operator writes it (its definition with `id`,
`kind`, `effect`, `mode` and `enabled` beside it), an extractor
`{action, phase, facts}`, a source
`{kind: mcp | skill | a2a, name, trusted_fact_source, tool_fact_trust?: {tool: bool}}`.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any, Dict, Iterable, List, Mapping, Optional, Set, Tuple

from app.services.run_policy_conditions import diff_conditions
from app.services.run_policy_grammar import as_list, byte_order, glob_match, has_wildcard, jcs, within_seconds

#: Strictness of an effect: a move down is a relaxation.
EFFECT_STRICTNESS = {"warn": 0, "approval_required": 1, "deny": 2}
DEFAULT_PROVENANCE = ("gateway_observed",)

Item = Dict[str, str]


class _Buckets:
    def __init__(self) -> None:
        self.widened: List[Item] = []
        self.narrowed: List[Item] = []
        self.changed: List[Item] = []

    def put(self, bucket: List[Item], subject: str, changes: Iterable[str]) -> None:
        bucket.extend({"subject": subject, "change": change} for change in changes)

    def result(self) -> Dict[str, List[Item]]:
        def key(item: Item) -> Tuple[bytes, bytes]:
            return byte_order(item["subject"]), byte_order(item["change"])

        return {
            "widened": sorted(self.widened, key=key),
            "narrowed": sorted(self.narrowed, key=key),
            "changed": sorted(self.changed, key=key),
        }


def _conditions(matcher: Optional[Mapping[str, Any]]) -> Set[str]:
    if not matcher or "where" not in matcher:
        return set()
    return {jcs(c) for c in as_list(matcher["where"])}


def _pairs(holder: Optional[Mapping[str, Any]]) -> Set[str]:
    if not holder or "correlate" not in holder:
        return set()
    return {jcs(p) for p in as_list(holder["correlate"])}


def _provenance(matcher: Mapping[str, Any]) -> Set[str]:
    return set(matcher.get("provenance") or DEFAULT_PROVENANCE)


def _is_plain_prefix_glob(pattern: str) -> bool:
    return pattern.endswith("*") and not has_wildcard(pattern[:-1])


def compare_applies_to(before: str, after: str) -> str:
    """`same`, `narrowed` (the new pattern matches a subset), `broadened`, or
    `changed` (neither is decidable: treated as a widening)."""
    if before == after:
        return "same"
    if not has_wildcard(after) and glob_match(before, after):
        return "narrowed"
    if not has_wildcard(before) and glob_match(after, before):
        return "broadened"
    if has_wildcard(before) and has_wildcard(after):
        if _is_plain_prefix_glob(before) and after.startswith(before[:-1]):
            return "narrowed"
        if _is_plain_prefix_glob(after) and before.startswith(after[:-1]):
            return "broadened"
    return "changed"


def _diff_within(kind: str, before: Any, after: Any) -> Tuple[List[str], List[str]]:
    """(widened, narrowed) for a change of `within`. On `requires` a longer
    window accepts older prerequisites; on the negative kinds a shorter one
    forgets forbidden events sooner."""
    if before == after:
        return [], []
    old = within_seconds(before) if before else None
    new = within_seconds(after) if after else None
    if kind == "requires":
        if new is None:
            return ["within_removed"], []
        if old is None:
            return [], ["within_added"]
        return (["within_raised"], []) if new > old else ([], ["within_lowered"])
    if new is None:
        return [], ["within_removed"]
    if old is None:
        return ["within_added"], []
    return (["within_lowered"], []) if new < old else ([], ["within_raised"])


def diff_policy(before: Optional[Mapping[str, Any]], after: Optional[Mapping[str, Any]]
                ) -> Tuple[List[str], List[str], List[str]]:
    """(widened, narrowed, changed) change names for one policy id."""
    if before is None:
        return [], ["policy_added"], []
    if after is None:
        return ["policy_removed"], [], []
    widened: List[str] = []
    narrowed: List[str] = []
    changed: List[str] = []

    was_on, is_on = before.get("enabled", True), after.get("enabled", True)
    if was_on and not is_on:
        widened.append("policy_disabled")
    if is_on and not was_on:
        narrowed.append("policy_enabled")

    old_mode, new_mode = before.get("mode", "audit"), after.get("mode", "audit")
    if old_mode != new_mode:
        if new_mode == "audit":
            widened.append("mode_relaxed")
        else:
            narrowed.append("mode_tightened")

    if before["effect"] != after["effect"]:
        if EFFECT_STRICTNESS[after["effect"]] < EFFECT_STRICTNESS[before["effect"]]:
            widened.append("effect_relaxed")
        else:
            narrowed.append("effect_tightened")

    if before["kind"] != after["kind"]:
        # A different kind is a different rule: nothing of the old one is
        # known to hold, so it is read as a widening.
        widened.append("kind_changed")
        return widened, narrowed, changed
    kind = before["kind"]
    w, n = diff_conditions(before, after)
    widened += w
    narrowed += n
    _diff_during(before.get("during"), after.get("during"), widened, narrowed)
    if kind == "confines":
        _diff_confines(before, after, widened, narrowed)
        if before.get("message") != after.get("message"):
            changed.append("message_changed")
        return widened, narrowed, changed
    if kind in NEW_KINDS:
        _diff_new_kind(kind, before, after, widened, narrowed)
        if before.get("message") != after.get("message"):
            changed.append("message_changed")
        return widened, narrowed, changed

    applies = compare_applies_to(before["applies_to"]["action"], after["applies_to"]["action"])
    if applies == "narrowed":
        widened.append("applies_to_narrowed")
    elif applies == "broadened":
        narrowed.append("applies_to_broadened")
    elif applies == "changed":
        widened.append("applies_to_changed")

    w, n = _diff_within(kind, before.get("within"), after.get("within"))
    widened += w
    narrowed += n

    if kind == "at_most" and before["n"] != after["n"]:
        if after["n"] > before["n"]:
            widened.append("n_raised")
        else:
            narrowed.append("n_lowered")

    old_event, new_event = before["event"], after["event"]
    if old_event["action"] != new_event["action"] or old_event["phase"] != new_event["phase"]:
        widened.append("event_changed")

    # A new provenance can satisfy a `requires`; on a negative kind, one
    # fewer provenance lets an event slip past it.
    gained = _provenance(new_event) - _provenance(old_event)
    lost = _provenance(old_event) - _provenance(new_event)
    if gained:
        (widened if kind == "requires" else narrowed).append("provenance_added")
    if lost:
        (narrowed if kind == "requires" else widened).append("provenance_removed")

    old_conds, new_conds = _conditions(old_event), _conditions(new_event)
    old_pairs, new_pairs = _pairs(before), _pairs(after)
    if kind == "requires":
        if old_conds - new_conds:
            widened.append("where_removed")
        if new_conds - old_conds:
            narrowed.append("where_added")
        if old_pairs - new_pairs:
            widened.append("correlate_removed")
        if new_pairs - old_pairs:
            narrowed.append("correlate_added")
        _diff_invalidated_by(before.get("invalidated_by"), after.get("invalidated_by"), widened, narrowed)
        _diff_fresh("invalidated_by.", before.get("invalidated_by"), after.get("invalidated_by"), widened, narrowed)
    else:
        if new_conds - old_conds:
            widened.append("where_added")
        if old_conds - new_conds:
            narrowed.append("where_removed")
        if new_pairs - old_pairs:
            widened.append("correlate_added")
        if old_pairs - new_pairs:
            narrowed.append("correlate_removed")

    _diff_fresh("event.", old_event, new_event, widened, narrowed)
    if before.get("message") != after.get("message"):
        changed.append("message_changed")
    return widened, narrowed, changed


NEW_KINDS = ("sum_at_most", "exclusive", "once_per", "consumes")


def _diff_during(before: Optional[Mapping[str, Any]], after: Optional[Mapping[str, Any]],
                 widened: List[str], narrowed: List[str]) -> None:
    """The skill selector: a policy that applies only while a skill is
    active applies to fewer steps. Adding one, renaming its skill or pinning
    (or re-pinning) a version is a widening; removing it, or a pin, a
    narrowing."""
    if before == after:
        return
    if before is None:
        widened.append("during_added")
        return
    if after is None:
        narrowed.append("during_removed")
        return
    old_skill, new_skill = before.get("skill"), after.get("skill")
    if old_skill != new_skill:
        applies = compare_applies_to(f"skill:{old_skill}", f"skill:{new_skill}")
        # A selector that names more skills applies to more steps: a narrowing.
        (narrowed if applies == "broadened" else widened).append("during_skill_changed")
    old_hash, new_hash = before.get("content_hash"), after.get("content_hash")
    if old_hash != new_hash:
        (narrowed if new_hash is None else widened).append("during_version_changed")


def _diff_confines(before: Mapping[str, Any], after: Mapping[str, Any],
                   widened: List[str], narrowed: List[str]) -> None:
    """A `confines`: an action gained by its allow-list, or fewer steps it
    applies to, is a widening; the opposite, a narrowing."""
    applies = compare_applies_to(before["applies_to"]["action"], after["applies_to"]["action"])
    if applies == "narrowed":
        widened.append("applies_to_narrowed")
    elif applies == "broadened":
        narrowed.append("applies_to_broadened")
    elif applies == "changed":
        widened.append("applies_to_changed")
    old_allow, new_allow = set(before.get("allow") or []), set(after.get("allow") or [])
    if new_allow - old_allow:
        widened.append("allow_added")
    if old_allow - new_allow:
        narrowed.append("allow_removed")


def _diff_fresh(prefix: str, before: Optional[Mapping[str, Any]], after: Optional[Mapping[str, Any]],
                widened: List[str], narrowed: List[str]) -> None:
    """The freshness members of a matcher: one removed or changed lets an
    older event count (widening), one added or a shorter age narrows."""
    if not before or not after:
        return
    if "fresh_until" in before and "fresh_until" not in after:
        widened.append(f"{prefix}fresh_until_removed")
    if "fresh_until" in after and "fresh_until" not in before:
        narrowed.append(f"{prefix}fresh_until_added")
    if "fresh_until" in before and "fresh_until" in after and before["fresh_until"] != after["fresh_until"]:
        widened.append(f"{prefix}fresh_until_changed")
    old, new = before.get("max_age"), after.get("max_age")
    if old and not new:
        widened.append(f"{prefix}max_age_removed")
    elif new and not old:
        narrowed.append(f"{prefix}max_age_added")
    elif old and new:
        if new["seconds"] > old["seconds"]:
            widened.append(f"{prefix}max_age_raised")
        elif new["seconds"] < old["seconds"]:
            narrowed.append(f"{prefix}max_age_lowered")
        if old["from_fact"] != new["from_fact"]:
            widened.append(f"{prefix}max_age_changed")


def _seconds(rule: Mapping[str, Any]) -> Optional[int]:
    return within_seconds(rule["within"]) if rule.get("within") else None


def _diff_new_kind(kind: str, before: Mapping[str, Any], after: Mapping[str, Any], widened: List[str],
                   narrowed: List[str]) -> None:
    """`sum_at_most`, `exclusive`, `once_per` and `consumes`: the rows of
    the widening table, each pinned by the shared fixture."""
    if kind != "exclusive" and before["applies_to"]["action"] != after["applies_to"]["action"]:
        widened.append("applies_to_changed")
    old_pairs, new_pairs = _pairs(before), _pairs(after)
    was, now = _seconds(before), _seconds(after)
    if kind == "sum_at_most":
        # `max` may be a number as written: compare by its decimal value.
        old_max, new_max = Decimal(str(before["max"])), Decimal(str(after["max"]))
        if new_max > old_max:
            widened.append("max_raised")
        elif new_max < old_max:
            narrowed.append("max_lowered")
        if was != now:
            # A window shortened or added counts fewer transfers; removing it counts more.
            if now is None:
                narrowed.append("within_removed")
            elif was is None:
                widened.append("within_added")
            elif now < was:
                widened.append("within_shortened")
            else:
                narrowed.append("within_lengthened")
        old_event, new_event = before["event"], after["event"]
        if old_event["phase"] == "request" and new_event["phase"] == "response":
            widened.append("phase_request_to_response")
        elif old_event["phase"] == "response" and new_event["phase"] == "request":
            narrowed.append("phase_response_to_request")
        if old_event["action"] != new_event["action"]:
            widened.append("event_changed")
        if before["sum"] != after["sum"]:
            widened.append("sum_changed")
        if new_pairs - old_pairs:
            widened.append("correlate_added")
        if old_pairs - new_pairs:
            narrowed.append("correlate_removed")
        if _conditions(new_event) - _conditions(old_event):
            widened.append("where_added")
        if _conditions(old_event) - _conditions(new_event):
            narrowed.append("where_removed")
        _diff_fresh("event.", old_event, new_event, widened, narrowed)
    elif kind == "exclusive":
        old_keys = [(x["action"], x["phase"]) for x in before["sides"]]
        new_keys = [(x["action"], x["phase"]) for x in after["sides"]]
        for i in range(2):
            if old_keys[i] not in new_keys:
                widened.append(f"side_{i}_replaced")
        for i in range(2):
            if old_keys[i] not in new_keys:
                continue
            old_side, new_side = before["sides"][i], after["sides"][new_keys.index(old_keys[i])]
            if _conditions(new_side) - _conditions(old_side):
                widened.append(f"side_{i}_where_added")
            if _conditions(old_side) - _conditions(new_side):
                narrowed.append(f"side_{i}_where_removed")
            if _provenance(old_side) != _provenance(new_side):
                widened.append(f"side_{i}_provenance_changed")
            _diff_fresh(f"side_{i}.", old_side, new_side, widened, narrowed)
        if new_pairs - old_pairs:
            widened.append("correlate_added")
        if old_pairs - new_pairs:
            narrowed.append("correlate_removed")
    elif kind == "once_per":
        if was != now:
            if now is None:
                widened.append("within_removed")
            elif was is None:
                narrowed.append("within_added")
            elif now > was:
                widened.append("within_raised")
            else:
                narrowed.append("within_lowered")
        old_per, new_per = before["per"], after["per"]
        if old_per["action"] != new_per["action"] or old_per["phase"] != new_per["phase"]:
            widened.append("per_action_changed")
        if _conditions(old_per) - _conditions(new_per):
            widened.append("per_where_removed")
        if _conditions(new_per) - _conditions(old_per):
            narrowed.append("per_where_added")
        if old_pairs - new_pairs:
            widened.append("correlate_removed")
        if new_pairs - old_pairs:
            narrowed.append("correlate_added")
        _diff_fresh("per.", old_per, new_per, widened, narrowed)
    else:
        old_age, new_age = before.get("max_age_seconds"), after.get("max_age_seconds")
        if old_age is not None and new_age is None:
            widened.append("max_age_seconds_removed")
        elif new_age is not None and old_age is None:
            narrowed.append("max_age_seconds_added")
        elif old_age is not None and new_age > old_age:
            widened.append("max_age_seconds_raised")
        elif old_age is not None and new_age < old_age:
            narrowed.append("max_age_seconds_lowered")
        old_set, new_set = before["match"].get("ruleset"), after["match"].get("ruleset")
        if old_set is not None and new_set is None:
            widened.append("ruleset_removed")
        elif new_set is not None and old_set is None:
            narrowed.append("ruleset_added")
        elif old_set is not None:
            if set(new_set) - set(old_set):
                widened.append("ruleset_pattern_added")
            if set(old_set) - set(new_set):
                narrowed.append("ruleset_pattern_removed")
        old_v, new_v = before["match"]["record"].get("version_arg"), after["match"]["record"].get("version_arg")
        if old_v and not new_v:
            widened.append("version_arg_removed")
        elif new_v and not old_v:
            narrowed.append("version_arg_added")
        elif old_v != new_v:
            widened.append("version_arg_changed")
        old_id, new_id = before["outcome"]["id"], after["outcome"]["id"]
        if old_id != new_id:
            if "." in old_id and "." not in new_id and old_id.startswith(new_id + "."):
                widened.append("outcome_variant_to_outcome")
            elif "." not in old_id and "." in new_id and new_id.startswith(old_id + "."):
                narrowed.append("outcome_to_variant")
            else:
                widened.append("outcome_changed")
        if before["outcome"]["dependency"] != after["outcome"]["dependency"]:
            widened.append("dependency_changed")
        old_rec, new_rec = before["match"]["record"], after["match"]["record"]
        if old_rec["kind"] != new_rec["kind"] or old_rec["action_arg"] != new_rec["action_arg"]:
            widened.append("record_changed")


def diff_envelope_maps(before: Mapping[str, Any], after: Mapping[str, Any]) -> Tuple[List[Item], List[Item]]:
    """`(widened, narrowed)` of the per-run call-count maps of two envelopes:
    a key added or a value lowered narrows; a key removed or a value raised
    widens. Subject `envelope:<term>[<key>]`."""
    widened: List[Item] = []
    narrowed: List[Item] = []
    for term in ENVELOPE_MAP_TERMS:
        old, new = before.get(term) or {}, after.get(term) or {}
        for key in sorted(set(old) | set(new), key=byte_order):
            subject = f"envelope:{term}[{key}]"
            if key not in old:
                narrowed.append({"subject": subject, "change": "key_added"})
            elif key not in new:
                widened.append({"subject": subject, "change": "key_removed"})
            elif new[key] > old[key]:
                widened.append({"subject": subject, "change": "value_raised"})
            elif new[key] < old[key]:
                narrowed.append({"subject": subject, "change": "value_lowered"})
    return widened, narrowed


ENVELOPE_MAP_TERMS = ("max_calls_per_action_per_run", "max_calls_per_surface_per_run")


def rule_of_entry(entry: Mapping[str, Any]) -> Dict[str, Any]:
    """The rule a closure entry holds: its definition with the columns beside it."""
    return {**(entry.get("definition") or {}), "id": entry["id"], "kind": entry["kind"],
            "effect": entry["effect"], "mode": entry.get("mode", "audit"), "enabled": entry.get("enabled", True)}


def _diff_invalidated_by(before: Optional[Mapping[str, Any]], after: Optional[Mapping[str, Any]],
                         widened: List[str], narrowed: List[str]) -> None:
    """An invalidation that matches fewer events invalidates less: a
    widening of the `requires` it belongs to."""
    if before and not after:
        widened.append("invalidated_by_removed")
        return
    if after and not before:
        narrowed.append("invalidated_by_added")
        return
    if not before or not after:
        return
    if (before["action"] != after["action"] or before["phase"] != after["phase"]
            or _provenance(before) != _provenance(after)):
        widened.append("invalidated_by_changed")
    old_conds, new_conds = _conditions(before), _conditions(after)
    if new_conds - old_conds:
        widened.append("invalidated_by_where_added")
    if old_conds - new_conds:
        narrowed.append("invalidated_by_where_removed")
    old_pairs, new_pairs = _pairs(before), _pairs(after)
    if new_pairs - old_pairs:
        widened.append("invalidated_by_correlate_added")
    if old_pairs - new_pairs:
        narrowed.append("invalidated_by_correlate_removed")


def _diff_extractors(before: List[Mapping[str, Any]], after: List[Mapping[str, Any]], out: _Buckets) -> None:
    old = {(e["action"], e["phase"]): e for e in before}
    new = {(e["action"], e["phase"]): e for e in after}
    for key in sorted(set(old) | set(new), key=lambda k: (byte_order(k[0]), byte_order(k[1]))):
        subject = f"extractor:{key[0]}#{key[1]}"
        a, b = old.get(key), new.get(key)
        if a and not b:
            out.put(out.widened, subject, ["extractor_removed"])
            continue
        if b and not a:
            out.put(out.narrowed, subject, ["extractor_added"])
            continue
        facts_a = {f["name"]: f for f in a["facts"]}
        facts_b = {f["name"]: f for f in b["facts"]}
        for name in sorted(set(facts_a) | set(facts_b), key=byte_order):
            fact_subject = f"{subject}/{name}"
            x, y = facts_a.get(name), facts_b.get(name)
            if x and not y:
                out.put(out.widened, fact_subject, ["fact_removed"])
            elif y and not x:
                out.put(out.narrowed, fact_subject, ["fact_added"])
            else:
                was, now = bool(x.get("sensitive", False)), bool(y.get("sensitive", False))
                if was and not now:
                    out.put(out.widened, fact_subject, ["fact_made_non_sensitive"])
                if now and not was:
                    out.put(out.narrowed, fact_subject, ["fact_made_sensitive"])
                if x["path"] != y["path"] or x["type"] != y["type"]:
                    out.put(out.widened, fact_subject, ["fact_changed"])


_UNTRUSTED = {"trusted_fact_source": False, "tool_fact_trust": {}}


def _diff_sources(before: List[Mapping[str, Any]], after: List[Mapping[str, Any]], out: _Buckets) -> None:
    old = {(s["kind"], s["name"]): s for s in before}
    new = {(s["kind"], s["name"]): s for s in after}
    for key in sorted(set(old) | set(new), key=lambda k: (byte_order(k[0]), byte_order(k[1]))):
        a, b = old.get(key, _UNTRUSTED), new.get(key, _UNTRUSTED)
        subject = f"source:{key[0]}:{key[1]}"
        was, now = bool(a.get("trusted_fact_source")), bool(b.get("trusted_fact_source"))
        if now and not was:
            out.put(out.widened, subject, ["trust_granted"])
        if was and not now:
            out.put(out.narrowed, subject, ["trust_revoked"])
        tools_a = a.get("tool_fact_trust") or {}
        tools_b = b.get("tool_fact_trust") or {}
        for tool in sorted(set(tools_a) | set(tools_b), key=byte_order):
            tool_subject = f"source:mcp_tool:{key[1]}/{tool}"
            # What the tool's results were and are: its override, else its server's flag.
            trusted_before = tools_a.get(tool, was)
            trusted_after = tools_b.get(tool, now)
            if tool in tools_b and tool not in tools_a:
                change = "tool_override_trusted" if tools_b[tool] else "tool_override_untrusted"
            elif tool in tools_a and tool not in tools_b:
                change = "tool_override_removed"
            elif tools_a[tool] != tools_b[tool]:
                change = "tool_override_trusted" if tools_b[tool] else "tool_override_untrusted"
            else:
                continue
            if trusted_after and not trusted_before:
                out.put(out.widened, tool_subject, [change])
            elif trusted_before and not trusted_after:
                out.put(out.narrowed, tool_subject, [change])
            else:
                out.put(out.changed, tool_subject, [change])


def diff_run_policy_terms(before: Mapping[str, Any], after: Mapping[str, Any]) -> Dict[str, List[Item]]:
    """The classified diff of two sides (see the module text for the shape)."""
    out = _Buckets()
    old = {r["id"]: r for r in before.get("run_policies") or []}
    new = {r["id"]: r for r in after.get("run_policies") or []}
    for policy_id in sorted(set(old) | set(new), key=byte_order):
        widened, narrowed, changed = diff_policy(old.get(policy_id), new.get(policy_id))
        subject = f"policy:{policy_id}"
        out.put(out.widened, subject, widened)
        out.put(out.narrowed, subject, narrowed)
        out.put(out.changed, subject, changed)
    _diff_extractors(list(before.get("fact_extractors") or []), list(after.get("fact_extractors") or []), out)
    _diff_sources(list(before.get("sources") or []), list(after.get("sources") or []), out)
    envelope_widened, envelope_narrowed = diff_envelope_maps(before.get("envelope") or {}, after.get("envelope") or {})
    out.widened.extend(envelope_widened)
    out.narrowed.extend(envelope_narrowed)
    return out.result()


def terms_of_closure(closure: Mapping[str, Any]) -> Dict[str, Any]:
    """The run-policy terms of a contract closure, in the diff's input shape.

    The closure stores a policy as `{id, kind, effect, mode, enabled,
    definition}`; the rule is its definition with the other members beside
    it. Sources are the MCP servers with trust or tool overrides (named by
    the server name an action carries, `mcp_server_name`),
    skills and agent cards the closure lists; a source the closure does not
    list is untrusted.
    """
    rules = [
        rule_of_entry(p) for p in closure.get("run_policies") or []
    ]
    sources: List[Dict[str, Any]] = []
    composition = closure.get("composition") or {}
    for server in composition.get("mcp_servers") or []:
        if server.get("trusted_fact_source") or server.get("tool_fact_trust"):
            sources.append({
                "kind": "mcp", "name": server.get("mcp_server_name") or server.get("id"),
                "trusted_fact_source": bool(server.get("trusted_fact_source")),
                "tool_fact_trust": {
                    t["tool_name"]: bool(t["trusted"]) for t in server.get("tool_fact_trust") or []
                },
            })
    for skill in composition.get("skills") or []:
        if skill.get("trusted_fact_source"):
            sources.append({"kind": "skill", "name": skill.get("name") or skill.get("id"),
                            "trusted_fact_source": True})
    for card in closure.get("trusted_agent_cards") or []:
        sources.append({"kind": "a2a", "name": card, "trusted_fact_source": True})
    return {
        "run_policies": rules,
        "fact_extractors": list(closure.get("fact_extractors") or []),
        "sources": sources,
    }


__all__ = [
    "EFFECT_STRICTNESS", "compare_applies_to", "diff_envelope_maps", "diff_policy", "diff_run_policy_terms",
    "rule_of_entry", "terms_of_closure",
]
