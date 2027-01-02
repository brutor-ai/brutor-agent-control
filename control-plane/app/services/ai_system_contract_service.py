# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Minting, diffing and promoting contracts

## The diff exists to answer one question

Not *"what changed"* — a change list is easy and nearly useless. The
question an approver is actually being asked is:

> *"Does this give the system something it did not have before?"*

So the diff separates **widened** from **narrowed** rather than sorting by
field name. A version that adds three MCP servers and tightens a token cap
is not "four changes"; it is one thing that needs scrutiny and one that
does not. Presenting them as a flat list is how a reviewer learns to click
approve without reading.

## Why the diff is stored

`diff_summary` is persisted on the contract rather than recomputed on
demand. Recomputing it later would diff against *today's* configuration
and show an approver something they never saw — the record of what was
approved has to be immutable, or the audit trail is fiction.

## Promotion is not "save"

Minting a contract is free and happens whenever config changes. Promoting
one to `active` is the governed act: it needs the evidence the tenant's
gate requires, it supersedes exactly one predecessor, and it is written to
the operation log. The database enforces the "one active" half via a
partial unique index, because promotion is a read-then-write and that is
the shape that races.
"""

from __future__ import annotations

from dataclasses import dataclass

import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple

from sqlalchemy import func
from ulid import ULID
from sqlalchemy.orm import Session

from app.database.models.ai_system_contract import (
    CONTRACT_ACTIVE,
    CONTRACT_DRAFT,
    CONTRACT_REJECTED,
    CONTRACT_SUPERSEDED,
    AISystemContract,
    autonomy_rank,
    hash_closure,
)
from app.database.models.agent_identity import grant_effect_rank
from app.database.models.resource_group import ResourceGroup
from app.services.ai_system_closure import resolve_closure
from app.services.ai_system_outcome_catalogue import (
    diff_catalogues,
    diff_expected_outcomes,
)
from app.services import admin_audit

# Sections of the closure whose *growth* means the system gained something.
_GRANT_SECTIONS = ("llm_models", "mcp_servers", "skills", "knowledge_bases",
                   "agent_identities", "guardrails", "argument_policies",
                   "cache_configs")


class ContractError(Exception):
    """Raised when a contract operation is refused, with a readable reason."""


class SelfApprovalRefused(ContractError):
    """The person who minted a draft may not approve or promote it."""


@dataclass(frozen=True)
class Actor:
    """Who acts on a contract, as separation of duty compares them: the
    principal (`tenant`, `system`, `service_account`), its id, its user
    name, and whether it is a person."""

    principal: str
    id: str
    username: Optional[str]
    is_person: bool


def _minted_by_a_person(contract: AISystemContract) -> bool:
    """Whether a person minted the draft. A principal that is not
    registered now (or none recorded) counts as a person: separation of duty
    is never waived for want of knowing."""
    from app.composition.principals import HUMAN_SESSION, PRINCIPALS

    spec = PRINCIPALS.get(contract.created_by_principal)
    return spec is None or spec.credential_class == HUMAN_SESSION


def _is_the_minter(contract: AISystemContract, actor: Actor) -> bool:
    if contract.created_by_principal is not None and contract.created_by_id is not None:
        return contract.created_by_principal == actor.principal and contract.created_by_id == str(actor.id)
    # No minter recorded by id: the user name is all there is.
    return bool(contract.created_by) and contract.created_by == actor.username


def self_approval_allowed() -> bool:
    """Whether this installation lets the person who minted a contract
    approve and promote it (BRUTOR_CONTRACT_SELF_APPROVAL_ENABLED). Read from
    the installation's environment at each decision: no tenant setting and
    no API call reaches it."""
    from app import env_vars

    return env_vars.BRUTOR_CONTRACT_SELF_APPROVAL_ENABLED.flag()


def is_self_approval(contract: AISystemContract, actor: Actor) -> bool:
    """Whether `actor` acting on the draft is the person who minted it."""
    return _minted_by_a_person(contract) and _is_the_minter(contract, actor)


def needs_a_second_person(contract: AISystemContract) -> bool:
    """Whether the draft's minter is a person who may not approve it."""
    return bool(contract.created_by) and _minted_by_a_person(contract) and not self_approval_allowed()


def refuse_the_minter(contract: AISystemContract, actor: Actor, verb: str) -> bool:
    """Separation of duty: a draft a person minted is approved and promoted
    by another person. A draft automation minted (a CI service account) may
    be approved by any person holding `ai_system_contract:approve`.
    Rejecting stays open to the minter.

    An installation with a single administrator may allow the minter to
    act (`self_approval_allowed`); then this returns True, and the caller
    records the act as a self-approval: it is never silent. Returns False
    when another person acts."""
    if not is_self_approval(contract, actor):
        return False
    if not (actor.is_person and self_approval_allowed()):
        raise SelfApprovalRefused(
            f"You minted contract v{contract.version}: another person holding "
            f"ai_system_contract:approve must {verb} it"
        )
    return True


# ---------------------------------------------------------------------------
# Minting
# ---------------------------------------------------------------------------


def current_contract(
    db: Session, tenant_id: str, ai_system_id: str
) -> Optional[AISystemContract]:
    return (
        db.query(AISystemContract)
        .filter(
            AISystemContract.tenant_id == tenant_id,
            AISystemContract.ai_system_id == ai_system_id,
            AISystemContract.status == CONTRACT_ACTIVE,
        )
        .first()
    )


def latest_contract(
    db: Session, tenant_id: str, ai_system_id: str
) -> Optional[AISystemContract]:
    return (
        db.query(AISystemContract)
        .filter(
            AISystemContract.tenant_id == tenant_id,
            AISystemContract.ai_system_id == ai_system_id,
        )
        .order_by(AISystemContract.version.desc())
        .first()
    )


def _next_version(db: Session, tenant_id: str, ai_system_id: str) -> int:
    highest = (
        db.query(func.max(AISystemContract.version))
        .filter(
            AISystemContract.tenant_id == tenant_id,
            AISystemContract.ai_system_id == ai_system_id,
        )
        .scalar()
    )
    return int(highest or 0) + 1


def mint(
    db: Session,
    system: ResourceGroup,
    *,
    created_by: Optional[str] = None,
    minter: Optional[Actor] = None,
    force: bool = False,
) -> Tuple[AISystemContract, bool]:
    """Resolve current config into a contract.

    Returns `(contract, created)`. If the live configuration still hashes to
    the latest contract, that contract is returned untouched and `created`
    is `False` — minting an identical version on every save would bury the
    real changes in a version history nobody can read.

    `force=True` mints anyway, producing a version whose diff is empty. That
    is the re-attestation case and the *signature* is the change: an approver
    can only sign a draft (`approve` refuses anything else), so a new owner
    who wants their own name against unchanged config has no other route.
    Rare and deliberate — hence opt-in rather than the default.
    """
    closure = resolve_closure(db, system)
    contract_hash = hash_closure(closure)

    latest = latest_contract(db, system.tenant_id, system.id)
    if latest is not None and latest.contract_hash == contract_hash and not force:
        return latest, False

    version = _next_version(db, system.tenant_id, system.id)
    summary = (
        diff_closures(
            latest.resolved_closure,
            closure,
            resolve_contract=contract_closure_resolver(db, system.tenant_id),
        )
        if latest is not None
        else None
    )

    contract = AISystemContract(
        id=f"ctr-{ULID()}",
        tenant_id=system.tenant_id,
        ai_system_id=system.id,
        version=version,
        contract_hash=contract_hash,
        resolved_closure=closure,
        status=CONTRACT_DRAFT,
        diff_from_version=latest.version if latest is not None else None,
        diff_summary=summary,
        created_by=created_by,
        created_by_principal=minter.principal if minter is not None else None,
        created_by_id=str(minter.id) if minter is not None else None,
    )
    db.add(contract)
    db.flush()
    return contract, True


def actor_of(admin: Any, admin_type: Any) -> Actor:
    """The caller as separation of duty compares them."""
    from app.composition.principals import HUMAN_SESSION, PRINCIPALS

    name = getattr(admin_type, "value", admin_type)
    spec = PRINCIPALS.get(name)
    return Actor(
        principal=str(name),
        id=str(admin.id),
        username=getattr(admin, "username", None),
        is_person=spec is not None and spec.credential_class == HUMAN_SESSION,
    )


def mint_contract(request: Any, db: Session, admin: Any, admin_type: Any, tenant_id: str,
                  system: ResourceGroup, *, force: bool = False) -> Tuple[AISystemContract, bool]:
    """Mint a draft from the system's resolved configuration on behalf of
    the caller (the minter separation of duty compares with), with the
    `ai_system_contract_mint` audit record when a version was made. The
    caller commits. Answers `(contract, created)` as `mint` does."""

    contract, created = mint(
        db, system, created_by=getattr(admin, "username", None),
        minter=actor_of(admin, admin_type), force=force,
    )
    if created:
        after = contract.to_dict()
        after.pop("resolved_closure", None)
        after.pop("tenant_id", None)
        admin_audit.record(request, db, admin, admin_type, action="ai_system_contract_mint",
                           resource_type="ai_system_contract", after=after,
                           resource_id=contract.id, tenant_id=tenant_id)
    return contract, created


# ---------------------------------------------------------------------------
# Diffing
# ---------------------------------------------------------------------------


#: `contract id -> its resolved_closure | None`. Supplied by the caller so
#: the diff stays a pure function of its inputs.
ContractResolver = Callable[[str], Optional[Dict[str, Any]]]


def contract_closure_resolver(db: Session, tenant_id: str) -> ContractResolver:
    """Look a contract's frozen closure up by id, within one tenant."""

    def resolve(contract_id: str) -> Optional[Dict[str, Any]]:
        row = (
            db.query(AISystemContract)
            .filter(
                AISystemContract.tenant_id == tenant_id,
                AISystemContract.id == contract_id,
            )
            .first()
        )
        return row.resolved_closure if row is not None else None

    return resolve


def diff_closures(
    before: Dict[str, Any],
    after: Dict[str, Any],
    *,
    resolve_contract: Optional[ContractResolver] = None,
) -> Dict[str, Any]:
    """Structured diff, split by direction rather than by field.

    `widened` is the list an approver has to read. `narrowed` and
    `changed` are context.

    `resolve_contract` lets a dependency's contract change be shown as the
    SERVICE's own classified diff inside this one: without
    it, a moved dependency contract is reported as widened with a pointer
    to read the service's contract — never as silently fine.
    """
    widened: List[Dict[str, Any]] = []
    narrowed: List[Dict[str, Any]] = []
    changed: List[Dict[str, Any]] = []

    _diff_composition(before, after, widened, narrowed)
    _diff_tool_pricing(before, after, widened, narrowed, changed)
    _diff_content_changes(before, after, widened)
    _diff_response_policies(before, after, widened, narrowed)
    _diff_autonomy(before, after, widened, narrowed)
    _diff_limit_tree(
        before.get("limits") or {}, after.get("limits") or {}, "limits",
        widened, narrowed,
    )
    _diff_limit_tree(
        before.get("governance") or {}, after.get("governance") or {}, "governance",
        widened, narrowed,
    )
    _diff_envelope(before, after, widened, narrowed)
    _diff_run_continuity(before, after, widened, narrowed)
    _diff_skill_activation(before, after, widened, narrowed)
    _diff_runtime_hooks(before, after, widened, narrowed, changed)
    diff_catalogues(before.get("outcomes"), after.get("outcomes"), widened, narrowed, changed)
    _diff_agent_grants(before, after, widened, narrowed)
    _diff_agent_default_deny(before, after, widened, narrowed)
    _diff_capability_gates(before, after, widened, narrowed)
    _diff_skill_approval_defaults(before, after, widened, narrowed)
    _diff_agent_implementation(before, after, widened, narrowed)
    _diff_dependencies(before, after, widened, narrowed, changed, resolve_contract)
    _diff_caller_enforcement(before, after, widened, narrowed)
    _diff_skill_versions(before, after, widened)
    _diff_skill_enforcement(before, after, widened, narrowed)
    _diff_identity_policy(before, after, widened, narrowed, changed)
    _diff_run_policy_terms(before, after, widened, narrowed, changed)
    _diff_attributes(before, after, changed)

    return {
        "widened": widened,
        "narrowed": narrowed,
        "changed": changed,
        "widened_count": len(widened),
        "narrowed_count": len(narrowed),
        "changed_count": len(changed),
        # The single fact a promotion gate keys on.
        "has_widened_permissions": bool(widened),
    }


#: The diff item kind of a run-policy term, by its subject's prefix.
_RUN_POLICY_TERM_KINDS = {
    "policy": "run_policy",
    "extractor": "fact_extractor",
    "source": "fact_source",
}

#: What each change means to an approver, one sentence per change name.
_RUN_POLICY_CHANGE_TEXT = {
    "policy_added": "a run policy was added",
    "policy_removed": "a run policy was removed",
    "policy_enabled": "a run policy was enabled",
    "policy_disabled": "a run policy was disabled",
    "mode_relaxed": "a run policy moved from enforce to audit: its verdicts are only recorded",
    "mode_tightened": "a run policy moved from audit to enforce",
    "effect_relaxed": "a run policy's effect was relaxed",
    "effect_tightened": "a run policy's effect was tightened",
    "kind_changed": "a run policy's kind changed",
    "applies_to_narrowed": "a run policy applies to fewer actions",
    "applies_to_broadened": "a run policy applies to more actions",
    "applies_to_changed": "a run policy applies to other actions",
    "within_raised": "a run policy's window was raised",
    "within_lowered": "a run policy's window was lowered",
    "within_added": "a run policy gained a window",
    "within_removed": "a run policy's window was removed",
    "n_raised": "a run policy's limit was raised",
    "n_lowered": "a run policy's limit was lowered",
    "event_changed": "the event a run policy matches changed",
    "provenance_added": "a run policy accepts events of another provenance",
    "provenance_removed": "a run policy accepts events of fewer provenances",
    "where_added": "a run policy gained a condition",
    "where_removed": "a run policy lost a condition",
    "correlate_added": "a run policy gained a correlation",
    "correlate_removed": "a run policy lost a correlation",
    "invalidated_by_added": "a run policy gained an invalidating event",
    "invalidated_by_removed": "a run policy lost its invalidating event",
    "invalidated_by_changed": "a run policy's invalidating event changed",
    "invalidated_by_where_added": "a run policy's invalidating event gained a condition",
    "invalidated_by_where_removed": "a run policy's invalidating event lost a condition",
    "invalidated_by_correlate_added": "a run policy's invalidating event gained a correlation",
    "invalidated_by_correlate_removed": "a run policy's invalidating event lost a correlation",
    "message_changed": "a run policy's message changed",
    "allow_added": "a confines policy's allow list gained an action",
    "allow_removed": "a confines policy's allow list lost an action",
    "during_added": "a run policy applies only while a skill is active",
    "during_removed": "a run policy applies whether or not a skill is active",
    "during_skill_changed": "a run policy applies while another skill is active",
    "during_version_changed": "a run policy applies while another version of its skill is active",
    "extractor_added": "a fact extractor was added",
    "extractor_removed": "a fact extractor was removed",
    "fact_added": "a fact was added to an extractor",
    "fact_removed": "a fact was removed from an extractor",
    "fact_made_sensitive": "a fact was made sensitive",
    "fact_made_non_sensitive": "a fact is no longer sensitive",
    "fact_changed": "a fact's path or type changed",
    "trust_granted": "a source became a trusted fact source",
    "trust_revoked": "a source is no longer a trusted fact source",
    "tool_override_trusted": "a tool's results are trusted as facts",
    "tool_override_untrusted": "a tool's results are no longer trusted as facts",
    "tool_override_removed": "a tool's trust override was removed",
}


#: The matcher a condition change names (`event.condition_removed`), as an
#: approver reads it.
_CONDITION_MATCHERS = {"event": "event", "invalidated_by": "invalidating event", "per": "per event"}
_CONDITION_CHANGE = re.compile(r"(?:(?P<matcher>event|invalidated_by|per|sides/(?P<side>\d+))\.)?"
                               r"condition_(?P<what>added|removed|changed)")


def _run_policy_change_text(change: str) -> str:
    """One sentence per change name; a condition change names its matcher."""
    m = _CONDITION_CHANGE.fullmatch(change)
    if m is None:
        return _RUN_POLICY_CHANGE_TEXT.get(change, change.replace("_", " "))
    matcher = m["matcher"]
    where = "" if matcher is None else (
        f"side {int(m['side']) + 1} " if m["side"] is not None else f"{_CONDITION_MATCHERS[matcher]} ")
    return f"a run policy's {where}condition was {m['what']}"


def _diff_run_policy_terms(before, after, widened, narrowed, changed) -> None:
    """Run policies, fact extractors and fact-source trust: each change named,
    classified by whether it can let through a step the old terms refused."""
    from app.services.run_policy_widening import diff_run_policy_terms, terms_of_closure

    result = diff_run_policy_terms(terms_of_closure(before), terms_of_closure(after))
    for bucket, items in ((widened, result["widened"]), (narrowed, result["narrowed"]),
                          (changed, result["changed"])):
        for item in items:
            subject, change = item["subject"], item["change"]
            what = _run_policy_change_text(change)
            bucket.append({
                "kind": _RUN_POLICY_TERM_KINDS[subject.split(":", 1)[0]],
                "subject": subject,
                "change": change,
                "detail": f"{subject.split(':', 1)[1]}: {what}",
            })


def _diff_composition(before, after, widened, narrowed) -> None:
    b_comp = before.get("composition") or {}
    a_comp = after.get("composition") or {}
    for section in _GRANT_SECTIONS:
        b_ids = _ids(b_comp.get(section))
        a_ids = _ids(a_comp.get(section))
        for added in sorted(a_ids - b_ids):
            widened.append(
                {
                    "kind": "resource_added",
                    "section": section,
                    "id": added,
                    "detail": f"{section} gained {added}",
                }
            )
        for removed in sorted(b_ids - a_ids):
            narrowed.append(
                {
                    "kind": "resource_removed",
                    "section": section,
                    "id": removed,
                    "detail": f"{section} lost {removed}",
                }
            )


# ---------------------------------------------------------------------------
# Declared prices
# ---------------------------------------------------------------------------
#
# A declared price is what a call costs the run, and so how many calls fit
# under the same cost ceiling. Per item (a tool, a resource pattern, a
# prompt, a skill invocation, a card skill) and per part's default ("any
# other" item), the price each side resolves is compared: lowered or removed
# is a widening (more fits under the ceiling, or a call is no longer
# counted), raised or declared is a narrowing. An item charged only on
# success (`charge_on`) where it was charged on dispatch is a widening too:
# a failed call no longer counts. A change of the price's `source` alone is
# context. Only servers, skills and cards bound on both sides are compared;
# binding or unbinding them is `_diff_composition`'s finding.

_DISPATCH = "dispatch"
_SUCCESS = "success"


class _PricePart:
    """One part of a price table in the closure's form: its default, its
    items (None = an explicit unpriced entry) and the items charged only on
    success. `present` is False for a part the table does not have."""

    def __init__(self, field: str, noun: str, unit: str, default=None, items=None, success=(), present=True):
        self.field = field
        self.noun = noun
        self.unit = unit
        self.present = present
        self.default = default if present else None
        self.items = dict(items or {}) if present else {}
        self.success = set(success or ()) if present else set()

    def resolve(self, item: Optional[str]) -> Tuple[Optional[int], str]:
        if item is None:
            return self.default, _DISPATCH
        if item in self.items:
            price = self.items[item]
            return price, (_SUCCESS if item in self.success else _DISPATCH)
        return self.default, _DISPATCH


def _mcp_parts(form: Optional[Dict[str, Any]]) -> List[_PricePart]:
    form = form or {}
    marks = form.get("charge_on_success") or {}
    resources = form.get("resources")
    prompts = form.get("prompts")
    return [
        _PricePart("tool_pricing.tools", "tool", "per call",
                   default=form.get("default_per_call_micros"), items=form.get("tools"),
                   success=marks.get("tools"), present=bool(form)),
        _PricePart("tool_pricing.resources", "resource", "per read",
                   default=(resources or {}).get("default_per_read_micros"),
                   items={p: m for p, m in (resources or {}).get("uris") or []},
                   success=marks.get("resources"), present=resources is not None),
        _PricePart("tool_pricing.prompts", "prompt", "per get",
                   default=(prompts or {}).get("default_per_get_micros"),
                   items=(prompts or {}).get("names"),
                   success=marks.get("prompts"), present=prompts is not None),
    ]


def _skill_parts(form: Optional[Dict[str, Any]]) -> List[_PricePart]:
    form = form or {}
    return [_PricePart(
        "pricing", "invocation", "per invocation",
        items={"per_invocation": form.get("per_invocation_micros")} if form else {},
        success={"per_invocation"} if form.get("charge_on") == _SUCCESS else (),
        present=bool(form),
    )]


def _task_parts(form: Optional[Dict[str, Any]]) -> List[_PricePart]:
    form = form or {}
    return [_PricePart(
        "task_pricing.skills", "card skill", "per task",
        default=form.get("default_per_task_micros"), items=form.get("skills"),
        success=form.get("charge_on_success"), present=bool(form),
    )]


def _usd(micros: Optional[int]) -> Optional[str]:
    from app.services.pricing import decimal_text

    return None if micros is None else decimal_text(micros)


def price_table_changes(
    before_parts: List[_PricePart],
    after_parts: List[_PricePart],
    before_source: Optional[str],
    after_source: Optional[str],
    target: str,
    before_declared: Optional[Dict[str, Any]] = None,
    after_declared: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Every change between two price tables of one target, each
    `{bucket, kind, field, from, to, detail}`. `from` and
    `to` are dollars as decimal strings (None = unpriced), `dispatch` /
    `success` for a `charge_on` change, the source texts for a source
    change. Ordered by part (tools, resources, prompts), each part's default
    first, then its items by name, an item's `charge_on` after its price."""
    out: List[Dict[str, Any]] = []
    for b_part, a_part in zip(before_parts, after_parts):
        buckets: List[Optional[str]] = [None] + sorted(set(b_part.items) | set(a_part.items))
        for item in buckets:
            if item is None:
                field = f"{a_part.field}.default"
                if a_part.field == "task_pricing.skills":
                    field = "task_pricing.default"
                label = f"any other {a_part.noun}"
            elif a_part.field == "pricing":
                field, label = "pricing.per_invocation", "each invocation"
            else:
                field, label = f"{a_part.field}.{item}", item
            (was, was_on), (now, now_on) = b_part.resolve(item), a_part.resolve(item)
            unit = a_part.unit
            if was != now:
                if was is not None and now is not None and now < was:
                    bucket, kind = "widened", "tool_price_lowered"
                    detail = f"Tool price lowered on {target}: {label} ${_usd(was)} → ${_usd(now)} {unit}"
                elif was is not None and now is None:
                    bucket, kind = "widened", "tool_price_removed"
                    detail = f"Tool price removed on {target}: {label} (was ${_usd(was)} {unit})"
                elif was is None:
                    bucket, kind = "narrowed", "tool_price_added"
                    detail = f"Tool price declared on {target}: {label} ${_usd(now)} {unit}"
                else:
                    bucket, kind = "narrowed", "tool_price_raised"
                    detail = f"Tool price raised on {target}: {label} ${_usd(was)} → ${_usd(now)} {unit}"
                out.append({"bucket": bucket, "kind": kind, "field": field,
                            "from": _usd(was), "to": _usd(now), "detail": detail})
            if was is not None and now is not None and was_on != now_on:
                if now_on == _SUCCESS:
                    bucket, kind = "widened", "tool_charge_on_success"
                    detail = f"{label} on {target} is now charged only on success"
                else:
                    bucket, kind = "narrowed", "tool_charge_on_dispatch"
                    detail = f"{label} on {target} is now charged on dispatch"
                out.append({"bucket": bucket, "kind": kind, "field": f"{field}.charge_on",
                            "from": was_on, "to": now_on, "detail": detail})
    if not out and before_source != after_source and (before_source or after_source):
        source_field = after_parts[0].field.split(".")[0] + ".source"
        out.append({"bucket": "changed", "kind": "tool_pricing_source_changed", "field": source_field,
                    "from": before_source, "to": after_source,
                    "detail": f"Price source changed on {target}"})
    out.extend(_declared_changes(
        before_declared, after_declared, after_parts[0].field.split(".")[0], target,
        priced=any(p.present for p in before_parts) and any(p.present for p in after_parts),
    ))
    return out


def _declared_changes(
    before: Optional[Dict[str, Any]], after: Optional[Dict[str, Any]], root: str, target: str, *, priced: bool,
) -> List[Dict[str, Any]]:
    """The currency a table is declared in, and the rate it is converted at.
    The US-dollar prices above say what a change costs; these entries say
    why (a table re-declared in another currency, or the tenant's rate moved).
    Only between two tables both present: adding or removing a table is said
    by its prices."""
    if not priced:
        return []
    b_cur = (before or {}).get("currency") or "USD"
    a_cur = (after or {}).get("currency") or "USD"
    if b_cur != a_cur:
        return [{"bucket": "changed", "kind": "tool_pricing_currency_changed", "field": f"{root}.currency",
                 "from": b_cur, "to": a_cur,
                 "detail": f"Prices on {target} are now declared in {a_cur} (were {b_cur})"}]
    b_rate, a_rate = (before or {}).get("usd_per_unit"), (after or {}).get("usd_per_unit")
    if a_cur != "USD" and b_rate != a_rate:
        return [{"bucket": "changed", "kind": "tool_pricing_rate_changed", "field": f"{root}.usd_per_unit",
                 "from": b_rate, "to": a_rate,
                 "detail": f"Exchange rate changed on {target}: {b_rate} → {a_rate} USD per {a_cur}"}]
    return []


def diff_mcp_price_tables(
    before: Optional[Dict[str, Any]], after: Optional[Dict[str, Any]], target: str = "the server",
) -> List[Dict[str, Any]]:
    """The changes between two stored MCP server price tables."""
    from app.services.pricing import mcp_pricing

    b, a = mcp_pricing.closure_form(before), mcp_pricing.closure_form(after)
    return price_table_changes(
        _mcp_parts(b), _mcp_parts(a), (b or {}).get("source"), (a or {}).get("source"), target,
        (b or {}).get("declared"), (a or {}).get("declared"),
    )


def _closure_card_prices(closure: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """`{agent card id: its task prices}` wherever the closure states them."""
    out: Dict[str, Dict[str, Any]] = {}
    for edge in closure.get("dependencies") or []:
        if edge.get("agent_card_id") and edge.get("task_pricing"):
            out[edge["agent_card_id"]] = edge["task_pricing"]
    for grant in closure.get("agent_grants") or []:
        if grant.get("action_type") == "a2a_call" and grant.get("task_pricing"):
            out[grant["target"]] = grant["task_pricing"]
    return out


def _closure_card_ids(closure: Dict[str, Any]) -> set:
    ids = {e.get("agent_card_id") for e in closure.get("dependencies") or [] if e.get("agent_card_id")}
    ids |= {
        g.get("target") for g in closure.get("agent_grants") or []
        if g.get("action_type") == "a2a_call" and g.get("target")
    }
    return ids


def _diff_tool_pricing(before, after, widened, narrowed, changed) -> None:
    buckets = {"widened": widened, "narrowed": narrowed, "changed": changed}

    def emit(entries, section, path, target_id):
        for e in entries:
            bucket = e.pop("bucket")
            buckets[bucket].append({**e, "section": section, "path": path, "id": target_id})

    def by_id(closure, section):
        return {
            str(i.get("id")): i
            for i in ((closure.get("composition") or {}).get(section) or [])
            if isinstance(i, dict)
        }

    b_servers, a_servers = by_id(before, "mcp_servers"), by_id(after, "mcp_servers")
    for cid in sorted(set(b_servers) & set(a_servers)):
        old, new = b_servers[cid], a_servers[cid]
        name = new.get("name") or cid
        bt, at_ = old.get("tool_pricing"), new.get("tool_pricing")
        if bt or at_:
            emit(price_table_changes(_mcp_parts(bt), _mcp_parts(at_), (bt or {}).get("source"),
                                     (at_ or {}).get("source"), name,
                                     (bt or {}).get("declared"), (at_ or {}).get("declared")),
                 "mcp_servers", f"mcp_servers.{cid}.tool_pricing", cid)
        b_back, a_back = old.get("backing_tool_pricing") or {}, new.get("backing_tool_pricing") or {}
        for sid in sorted(set(b_back) | set(a_back)):
            bf, af = b_back.get(sid), a_back.get(sid)
            emit(price_table_changes(_mcp_parts(bf), _mcp_parts(af), (bf or {}).get("source"),
                                     (af or {}).get("source"), f"{name} (backing server {sid})",
                                     (bf or {}).get("declared"), (af or {}).get("declared")),
                 "mcp_servers", f"mcp_servers.{cid}.backing_tool_pricing.{sid}", cid)

    b_skills, a_skills = by_id(before, "skills"), by_id(after, "skills")
    for sid in sorted(set(b_skills) & set(a_skills)):
        bp, ap = b_skills[sid].get("pricing"), a_skills[sid].get("pricing")
        if bp or ap:
            emit(price_table_changes(_skill_parts(bp), _skill_parts(ap), (bp or {}).get("source"),
                                     (ap or {}).get("source"), f"skill {a_skills[sid].get('name') or sid}",
                                     (bp or {}).get("declared"), (ap or {}).get("declared")),
                 "skills", f"skills.{sid}.pricing", sid)

    b_cards, a_cards = _closure_card_prices(before), _closure_card_prices(after)
    for card in sorted(_closure_card_ids(before) & _closure_card_ids(after)):
        bc, ac = b_cards.get(card), a_cards.get(card)
        if bc or ac:
            emit(price_table_changes(_task_parts(bc), _task_parts(ac), (bc or {}).get("source"),
                                     (ac or {}).get("source"), f"agent card {card}",
                                     (bc or {}).get("declared"), (ac or {}).get("declared")),
                 "agent_cards", f"agent_cards.{card}.task_pricing", card)


def _diff_content_changes(before, after, widened) -> None:
    """Same id, different content — the edit an id-based diff cannot see.

    Reported as *widened* deliberately, even though the edit might be a
    tightening: the approver cannot know which without reading it, and a
    guardrail whose rules changed under an unchanged id is exactly the entry
    that must not be summarised as "grants nothing new".
    """
    b_comp = before.get("composition") or {}
    a_comp = after.get("composition") or {}
    for section in ("guardrails", "argument_policies", "cache_configs"):
        b_by_id = {
            str(i.get("id")): i.get("content_sha256")
            for i in (b_comp.get(section) or [])
            if isinstance(i, dict)
        }
        for item in a_comp.get(section) or []:
            if not isinstance(item, dict):
                continue
            iid = str(item.get("id"))
            if iid in b_by_id and b_by_id[iid] != item.get("content_sha256"):
                widened.append(
                    {
                        "kind": "content_changed",
                        "section": section,
                        "id": iid,
                        "detail": (
                            f"{section} {item.get('name') or iid}: configuration "
                            f"content changed (same binding, different rules) — "
                            f"read the config before approving"
                        ),
                    }
                )


def _diff_response_policies(before, after, widened, narrowed) -> None:
    """Response policies are part of the contract.

    An armed policy that can restrict the system unattended is context
    (narrowing-flavoured); *removing or disabling* one is the widening: the
    system loses an automatic safety response nobody may notice is gone.
    """
    def by_id(closure):
        return {
            str(p.get("id")): p
            for p in (closure.get("response_policies") or [])
            if isinstance(p, dict)
        }

    b, a = by_id(before), by_id(after)
    for pid in sorted(a.keys() - b.keys()):
        narrowed.append(
            {
                "kind": "response_policy_added",
                "section": "response_policies",
                "id": pid,
                "detail": f"response policy {a[pid].get('name') or pid} attached",
            }
        )
    for pid in sorted(b.keys() - a.keys()):
        widened.append(
            {
                "kind": "response_policy_removed",
                "section": "response_policies",
                "id": pid,
                "detail": (
                    f"response policy {b[pid].get('name') or pid} removed — the "
                    f"system loses an automatic response"
                ),
            }
        )
    for pid in sorted(b.keys() & a.keys()):
        was, now = bool(b[pid].get("enabled")), bool(a[pid].get("enabled"))
        if was and not now:
            widened.append(
                {
                    "kind": "response_policy_disabled",
                    "section": "response_policies",
                    "id": pid,
                    "detail": (
                        f"response policy {b[pid].get('name') or pid} disabled — "
                        f"it will no longer fire"
                    ),
                }
            )
        elif b[pid] != a[pid]:
            narrowed.append(
                {
                    "kind": "response_policy_changed",
                    "section": "response_policies",
                    "id": pid,
                    "detail": f"response policy {a[pid].get('name') or pid} changed",
                }
            )


def _ids(section: Any) -> set:
    if not section:
        return set()
    if isinstance(section, list) and section and isinstance(section[0], dict):
        return {str(item.get("id")) for item in section}
    if isinstance(section, list):
        return {str(item) for item in section}
    return set()


def _diff_run_continuity(before, after, widened, narrowed) -> None:
    """The declared run continuity (absent = `optional`). Asking less of a
    run's steps is a widening: a protected action, or every step, may then
    run without proof it belongs to its run."""
    from app.services.run_continuity import rank

    was = before.get("run_continuity") or "optional"
    now = after.get("run_continuity") or "optional"
    if was == now:
        return
    loosened = rank(now) < rank(was)
    entry = {
        "kind": "run_continuity_loosened" if loosened else "run_continuity_tightened",
        "section": "run_continuity",
        "from": was,
        "to": now,
        "detail": (
            f"run continuity {was} → {now}"
            + (" — steps may run with less proof they belong to their run" if loosened else "")
        ),
    }
    (widened if loosened else narrowed).append(entry)


def _diff_skill_activation(before, after, widened, narrowed) -> None:
    """Whether the system's calls must present their skill activation handle
    (absent = `optional`, 1800 s). Requiring it no longer is a widening (a
    skill verb may then be served by name); a longer lifetime is one too (a
    handle stays usable longer). Restrictions never depend on either."""
    default = {"mode": "optional", "ttl_secs": 1800}
    was = {**default, **(before.get("skill_activation") or {})}
    now = {**default, **(after.get("skill_activation") or {})}
    if was["mode"] != now["mode"]:
        loosened = now["mode"] == "optional"
        (widened if loosened else narrowed).append({
            "kind": "skill_activation_loosened" if loosened else "skill_activation_tightened",
            "section": "skill_activation",
            "from": was["mode"],
            "to": now["mode"],
            "detail": f"skill activation {was['mode']} → {now['mode']}"
            + (" — skill verbs may run without their activation handle" if loosened else ""),
        })
    if was["ttl_secs"] != now["ttl_secs"]:
        longer = now["ttl_secs"] > was["ttl_secs"]
        (widened if longer else narrowed).append({
            "kind": "skill_activation_ttl_raised" if longer else "skill_activation_ttl_lowered",
            "section": "skill_activation",
            "from": was["ttl_secs"],
            "to": now["ttl_secs"],
            "detail": f"skill activation lifetime {was['ttl_secs']} s → {now['ttl_secs']} s",
        })


# Runtime hook modes, least strict first.
_RUNTIME_HOOK_MODE_RANK = {"off": 0, "observe": 1, "enforce": 2, "required": 3}


def _diff_runtime_hooks(before, after, widened, narrowed, changed) -> None:
    """The runtime hook settings (absent = mode `off`, nothing declared).

    A less strict mode is a widening: in-process actions are then decided
    less, or not at all. A host tool declared is a widening (the system's
    agents may run one more tool in process), one removed a narrowing. A
    declared tool's `trusted_fact_source` set is a widening (its host's
    reports become facts rules may rest on), cleared a narrowing; a change
    of anything else it declares is a widening. A changed coverage policy is
    listed as changed.
    """
    b = before.get("runtime_hooks") or {}
    a = after.get("runtime_hooks") or {}
    was, now = b.get("mode", "off"), a.get("mode", "off")
    if was != now:
        loosened = _RUNTIME_HOOK_MODE_RANK.get(now, -1) < _RUNTIME_HOOK_MODE_RANK.get(was, -1)
        (widened if loosened else narrowed).append(
            {
                "kind": "runtime_hooks_mode_loosened" if loosened else "runtime_hooks_mode_tightened",
                "section": "runtime_hooks",
                "from": was,
                "to": now,
                "detail": (
                    f"runtime hooks {was} → {now}"
                    + (" — in-process actions are decided less" if loosened else "")
                ),
            }
        )

    def tools(side):
        return {str(t.get("name")): t for t in side.get("declared_host_tools") or [] if isinstance(t, dict)}

    tb, ta = tools(b), tools(a)
    for name in sorted(ta.keys() - tb.keys()):
        widened.append({"kind": "host_tool_declared", "section": "runtime_hooks", "id": name,
                        "detail": f"host tool {name} declared"})
    for name in sorted(tb.keys() - ta.keys()):
        narrowed.append({"kind": "host_tool_removed", "section": "runtime_hooks", "id": name,
                         "detail": f"host tool {name} no longer declared"})
    def trusted(tool):
        return tool.get("trusted_fact_source") is True

    def behaviour(tool):
        return {k: v for k, v in tool.items() if k != "trusted_fact_source"}

    for name in sorted(tb.keys() & ta.keys()):
        if behaviour(tb[name]) != behaviour(ta[name]):
            widened.append({"kind": "host_tool_changed", "section": "runtime_hooks", "id": name,
                            "from": tb[name], "to": ta[name],
                            "detail": f"host tool {name}: its declared behaviour changed"})
    for name in sorted(ta.keys()):
        was = name in tb and trusted(tb[name])
        if trusted(ta[name]) and not was:
            widened.append({"kind": "host_tool_trust_granted", "section": "runtime_hooks", "id": name,
                            "detail": f"host tool {name}: what its host reports is now a trusted fact source"})
    for name in sorted(tb.keys()):
        if trusted(tb[name]) and not (name in ta and trusted(ta[name])):
            narrowed.append({"kind": "host_tool_trust_revoked", "section": "runtime_hooks", "id": name,
                             "detail": f"host tool {name}: no longer a trusted fact source"})
    if b.get("coverage_policy") != a.get("coverage_policy"):
        changed.append({"kind": "runtime_hooks_coverage", "section": "runtime_hooks",
                        "from": b.get("coverage_policy"), "to": a.get("coverage_policy"),
                        "detail": "runtime hooks coverage policy changed"})


def _diff_envelope(before, after, widened, narrowed) -> None:
    """Operating-envelope terms, classified by which way they moved.

    Direction-aware: raising a `max_*` bound or lowering a `min_*` bound
    loosens what the system promised, and a **removed** term removes a
    promise entirely — both are widenings the approver has to read.
    Adding or tightening a term is a narrowing.
    """
    from app.services.ai_system_envelope import UNIT_FLAG, UNIT_MAP, term_label, term_spec
    from app.services.run_policy_widening import diff_envelope_maps

    b_env = before.get("operating_envelope") or {}
    a_env = after.get("operating_envelope") or {}

    for term in sorted(set(b_env) | set(a_env)):
        spec = term_spec(term)
        if spec is None:
            continue  # a term from a newer vocabulary than this code
        if spec["unit"] == UNIT_MAP:
            continue  # per key, below
        b_val, a_val = b_env.get(term), a_env.get(term)
        label = term_label(term)
        flag = spec["unit"] == UNIT_FLAG
        if b_val is None:
            narrowed.append({
                "kind": "envelope_term_added",
                "section": "operating_envelope",
                "id": term,
                "detail": (
                    f"envelope now requires: {label.lower()}"
                    if flag else f"envelope now bounds {label.lower()} at {a_val}"
                ),
            })
            continue
        if a_val is None:
            widened.append({
                "kind": "envelope_term_removed",
                "section": "operating_envelope",
                "id": term,
                "detail": (
                    f"envelope no longer requires: {label.lower()} — a removed promise, not a tidy-up"
                    if flag else
                    f"envelope no longer bounds {label.lower()} "
                    f"(was {b_val}) — a removed promise, not a tidy-up"
                ),
            })
            continue
        # A flag is declared or absent: present on both sides is unchanged.
        if flag or a_val == b_val:
            continue
        loosened = (a_val > b_val) if spec["direction"] == "max" else (a_val < b_val)
        entry = {
            "kind": "envelope_term_loosened" if loosened else "envelope_term_tightened",
            "section": "operating_envelope",
            "id": term,
            "detail": (
                f"{label} bound moved {b_val} → {a_val} "
                f"({'loosened' if loosened else 'tightened'})"
            ),
        }
        (widened if loosened else narrowed).append(entry)

    map_widened, map_narrowed = diff_envelope_maps(b_env, a_env)
    for items, bucket in ((map_widened, widened), (map_narrowed, narrowed)):
        for item in items:
            subject = item["subject"].split(":", 1)[1]
            bucket.append({
                "kind": "envelope_map_key",
                "section": "operating_envelope",
                "id": subject,
                "change": item["change"],
                "detail": f"envelope {subject}: {item['change'].replace('_', ' ')}",
            })

def _diff_autonomy(before, after, widened, narrowed) -> None:
    b = before.get("autonomy_level")
    a = after.get("autonomy_level")
    if b == a:
        return
    entry = {
        "kind": "autonomy_level",
        "from": b,
        "to": a,
        "detail": f"autonomy {b} → {a}",
    }
    # Higher is more permissive; a level the gateway does not know is suspended.
    if autonomy_rank(a) > autonomy_rank(b):
        widened.append(entry)
    else:
        narrowed.append(entry)


def _diff_limit_tree(before, after, prefix, widened, narrowed) -> None:
    """A *raised* cap is a widening; a lowered one is a narrowing.

    Removing a cap entirely is the widest change of all and is reported as
    such rather than as a deletion, because "no limit" reads as harmless in
    a plain change list and is anything but.
    """
    for key in sorted(set(before) | set(after)):
        b, a = before.get(key), after.get(key)
        path = f"{prefix}.{key}"
        if isinstance(b, dict) or isinstance(a, dict):
            _diff_limit_tree(
                b if isinstance(b, dict) else {},
                a if isinstance(a, dict) else {},
                path, widened, narrowed,
            )
            continue
        if b == a:
            continue
        entry = {"kind": "limit", "path": path, "from": b, "to": a}
        if a is None and b is not None:
            entry["detail"] = f"{path} cap removed (was {b})"
            widened.append(entry)
        elif b is None and a is not None:
            entry["detail"] = f"{path} cap added ({a})"
            narrowed.append(entry)
        elif isinstance(b, bool) or isinstance(a, bool):
            entry["detail"] = f"{path} {b} → {a}"
            (narrowed if a else widened).append(entry)
        elif isinstance(b, (int, float)) and isinstance(a, (int, float)):
            entry["detail"] = f"{path} {b} → {a}"
            (widened if a > b else narrowed).append(entry)
        else:
            entry["detail"] = f"{path} {b!r} → {a!r}"
            widened.append(entry)


#: `lifecycle_stage` is deliberately absent: it left the closure in schema
#: version 2, because promoting a contract is what changes it.
_ATTRIBUTE_KEYS = (
    "system_kind", "owner", "intended_use",
    "intended_client_labels", "intended_client_systems",
    "eu_ai_act_risk_tier", "phi_resource",
)


def _diff_capability_gates(before, after, widened, narrowed) -> None:
    """A gate removed takes a person out of the loop: always `widened`, the
    same fact to a risk committee as a grant relaxed to `allow`."""

    def index(closure):
        return {
            (g.get("server_config_id"), g.get("capability_type"), g.get("capability_name"))
            for g in (closure.get("mcp_capability_gates") or [])
        }

    b, a = index(before), index(after)
    for server, kind, name in sorted(b - a):
        widened.append({
            "kind": "mcp_capability_gate", "server_config_id": server, "capability": name,
            "detail": f"{kind} {name} no longer needs human approval",
        })
    for server, kind, name in sorted(a - b):
        narrowed.append({
            "kind": "mcp_capability_gate", "server_config_id": server, "capability": name,
            "detail": f"{kind} {name} now needs human approval",
        })


def _diff_skill_approval_defaults(before, after, widened, narrowed) -> None:
    """A skill's own approval default, for a skill bound on both sides (adding
    or removing the skill itself is `_diff_composition`'s finding)."""

    def index(closure):
        return {
            s.get("id"): s
            for s in ((closure.get("composition") or {}).get("skills") or [])
        }

    b, a = index(before), index(after)
    for skill_id in sorted(set(b) & set(a)):
        old, new = bool(b[skill_id].get("approval_required")), bool(a[skill_id].get("approval_required"))
        if old == new:
            continue
        name = a[skill_id].get("name") or skill_id
        bucket, detail = (
            (widened, f"skill {name} no longer needs human approval by default")
            if old
            else (narrowed, f"skill {name} now needs human approval by default")
        )
        bucket.append({"kind": "skill_approval_default", "skill": skill_id, "detail": detail})


def _diff_agent_grants(before, after, widened, narrowed) -> None:
    """Grant changes, classified by whether the agent can now do more.

    Keyed on (agent, action_type, target) so an effect change on one grant
    reads as a change rather than as an unrelated add plus remove. A new
    `allow` and an existing grant relaxed from `approval_required` to
    `allow` are the same fact to a risk committee, so both land in
    `widened`.
    """

    def index(closure):
        return {
            (g.get("agent_id"), g.get("action_type"), g.get("target")): g
            for g in (closure.get("agent_grants") or [])
        }

    b, a = index(before), index(after)
    for key in sorted(set(b) | set(a), key=lambda k: tuple(str(p) for p in k)):
        agent, action, target = key
        old, new = b.get(key), a.get(key)
        label = f"{action} → {target}"
        name = (new or old).get("agent_name") or agent
        if old is None:
            bucket = widened if grant_effect_rank(new.get("effect")) > 0 else narrowed
            bucket.append({
                "kind": "agent_grant", "agent": name, "grant": label,
                "detail": f"granted {new.get('effect')}",
            })
        elif new is None:
            narrowed.append({
                "kind": "agent_grant", "agent": name, "grant": label,
                "detail": f"revoked {old.get('effect')}",
            })
        else:
            # A move up `GRANT_EFFECT_RANK` is a widened permission and is
            # the thing an approver must not miss.
            o_rank = grant_effect_rank(old.get("effect"))
            n_rank = grant_effect_rank(new.get("effect"))
            if n_rank > o_rank:
                widened.append({
                    "kind": "agent_grant", "agent": name, "grant": label,
                    "detail": f"{old.get('effect')} → {new.get('effect')}",
                })
            elif n_rank < o_rank:
                narrowed.append({
                    "kind": "agent_grant", "agent": name, "grant": label,
                    "detail": f"{old.get('effect')} → {new.get('effect')}",
                })
            elif old.get("constraints") != new.get("constraints"):
                # Constraints only ever restrict, so a change here cannot
                # widen the grant — but it is not silent either.
                narrowed.append({
                    "kind": "agent_grant", "agent": name, "grant": label,
                    "detail": "constraints changed",
                })
            elif (
                old.get("id") and new.get("id") and old.get("id") != new.get("id")
                and (new.get("constraints") or {}).get("rate")
            ):
                # The same terms under a new grant: its rate is counted per
                # grant, so the count starts again from zero.
                widened.append({
                    "kind": "agent_grant", "agent": name, "grant": label,
                    "detail": "grant re-created: its rate counts again from zero",
                })


def _diff_agent_default_deny(before, after, widened, narrowed) -> None:
    """Whether a member identity denies an action no grant matches.

    Turning it off lets the agent do anything its grants do not explicitly
    refuse: a widening an approver must read. Agents added or removed as
    members are `_diff_composition`'s; only agents on both sides compare.
    """

    def index(closure):
        return {
            a.get("id"): a
            for a in ((closure.get("composition") or {}).get("agent_identities") or [])
            if isinstance(a, dict) and "default_deny" in a
        }

    b, a = index(before), index(after)
    for agent_id in sorted(set(b) & set(a), key=str):
        old, new = bool(b[agent_id]["default_deny"]), bool(a[agent_id]["default_deny"])
        if old == new:
            continue
        name = a[agent_id].get("name") or agent_id
        entry = {
            "kind": "agent_default_deny", "agent": name, "agent_id": agent_id,
            "from": old, "to": new,
        }
        if new:
            narrowed.append({**entry, "detail": "an action no grant matches is now denied"})
        else:
            widened.append({**entry, "detail": "an action no grant matches is now allowed"})


def _diff_agent_implementation(before, after, widened, narrowed) -> None:
    """The implementation declaration of each member
    agent, classified by whether the system may now run more software.

    * an approved version pattern ADDED widens (a release that was a finding
      is now accepted); one REMOVED narrows. Going from none to some is the
      approval starting to bite (narrowed); going from some to none returns
      the identity to observe-only (widened) — the per-pattern entries would
      read backwards there, so those two are one entry each.
    * an approved build ADDED widens, one REMOVED narrows; none to some
      (builds now pinned) narrows, some to none widens.
    * `require_release` turned on narrows, off widens.
    * `implementation_name` declared narrows, cleared widens, renamed is a
      change an approver must read (widened: other software is now accepted).

    Agents added or removed as members are `_diff_composition`'s; only
    agents present on both sides are compared here.
    """

    def index(closure):
        return {
            a.get("id"): a
            for a in ((closure.get("composition") or {}).get("agent_identities") or [])
            if isinstance(a, dict)
        }

    b, a = index(before), index(after)
    for agent_id in sorted(set(b) & set(a), key=str):
        old, new = b[agent_id], a[agent_id]
        name = new.get("name") or old.get("name") or agent_id
        base = {"kind": "agent_implementation", "agent": name, "agent_id": agent_id}

        o_ver = set(old.get("approved_versions") or [])
        n_ver = set(new.get("approved_versions") or [])
        if o_ver != n_ver:
            if not o_ver:
                narrowed.append({**base, "field": "approved_versions", "detail":
                                 f"releases now need approval: {', '.join(sorted(n_ver))}"})
            elif not n_ver:
                widened.append({**base, "field": "approved_versions", "detail":
                                "every release is accepted again (observe only)"})
            else:
                for v in sorted(n_ver - o_ver):
                    widened.append({**base, "field": "approved_versions", "version": v,
                                    "detail": f"release {v} approved"})
                for v in sorted(o_ver - n_ver):
                    narrowed.append({**base, "field": "approved_versions", "version": v,
                                     "detail": f"release {v} no longer approved"})

        o_bld = set(old.get("approved_builds") or [])
        n_bld = set(new.get("approved_builds") or [])
        if o_bld != n_bld:
            if not o_bld:
                narrowed.append({**base, "field": "approved_builds", "detail":
                                 f"builds are now pinned: {len(n_bld)} approved"})
            elif not n_bld:
                widened.append({**base, "field": "approved_builds", "detail":
                                "builds are no longer pinned (only versions are checked)"})
            else:
                for d in sorted(n_bld - o_bld):
                    widened.append({**base, "field": "approved_builds", "build": d, "detail": f"build {d} approved"})
                for d in sorted(o_bld - n_bld):
                    narrowed.append({**base, "field": "approved_builds", "build": d,
                                     "detail": f"build {d} no longer approved"})

        o_req, n_req = bool(old.get("require_release")), bool(new.get("require_release"))
        if o_req != n_req:
            (narrowed if n_req else widened).append({
                **base, "field": "require_release", "from": o_req, "to": n_req,
                "detail": (
                    "runs without a declared release are now a finding" if n_req
                    else "runs without a declared release are no longer a finding"
                ),
            })

        o_name, n_name = old.get("implementation_name"), new.get("implementation_name")
        if o_name != n_name:
            entry = {**base, "field": "implementation_name", "from": o_name, "to": n_name}
            if o_name is None:
                narrowed.append({**entry, "detail": f"must now declare {n_name!r}"})
            elif n_name is None:
                widened.append({**entry, "detail": f"no longer required to declare {o_name!r}"})
            else:
                widened.append({**entry, "detail":
                                f"accepted implementation {o_name!r} → {n_name!r}"})


#: How many of a dependency's own diff entries are spelled out in the
#: caller's entry detail; the full lists travel in `dependency_diff`.
_DEPENDENCY_DETAIL_ENTRIES = 5


def _dependency_key(d: Dict[str, Any]) -> tuple:
    return (d.get("role") or "", d.get("depends_on_system_id") or "", d.get("agent_card_id") or "")


def _dependency_label(d: Dict[str, Any], names: Dict[str, str]) -> str:
    target = d.get("depends_on_system_id")
    if target:
        return names.get(target) or target
    return f"agent card {d.get('agent_card_id')}"


def _diff_dependencies(before, after, widened, narrowed, changed, resolve_contract) -> None:
    """Dependency edges, and the contracts they run against.

    Adding an edge is a widening (the system now relies on, and may pass
    data to, something new); removing one narrows. Declaring an edge
    non-contributing or degradable weakens what the approver can rely on,
    so it widens. A FOLLOWED service's contract moving is reported as the
    service's own classified diff: "dependency X widened: …".
    """
    b = {_dependency_key(d): d for d in before.get("dependencies") or [] if isinstance(d, dict)}
    a = {_dependency_key(d): d for d in after.get("dependencies") or [] if isinstance(d, dict)}
    if not b and not a:
        return

    # Names come from the services' own frozen contracts when available.
    names: Dict[str, str] = {}
    closures: Dict[str, Optional[Dict[str, Any]]] = {}

    def contract_closure(ref: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not ref or not ref.get("id") or resolve_contract is None:
            return None
        cid = ref["id"]
        if cid not in closures:
            closures[cid] = resolve_contract(cid)
            sys_blob = (closures[cid] or {}).get("ai_system") or {}
            if sys_blob.get("id") and sys_blob.get("name"):
                names.setdefault(sys_blob["id"], sys_blob["name"])
        return closures[cid]

    for d in list(b.values()) + list(a.values()):
        contract_closure(d.get("contract"))

    for key in sorted(a.keys() - b.keys()):
        d = a[key]
        label = _dependency_label(d, names)
        widened.append({
            "kind": "dependency_added",
            "section": "dependencies",
            "id": d.get("depends_on_system_id") or d.get("agent_card_id"),
            "detail": (
                f"now depends on {label} ({d.get('role')}, {d.get('criticality')}"
                f"{', contributes to decisions' if d.get('contributes_to_decision') else ''})"
            ),
        })
    for key in sorted(b.keys() - a.keys()):
        d = b[key]
        narrowed.append({
            "kind": "dependency_removed",
            "section": "dependencies",
            "id": d.get("depends_on_system_id") or d.get("agent_card_id"),
            "detail": f"no longer depends on {_dependency_label(d, names)}",
        })

    for key in sorted(b.keys() & a.keys()):
        old, new = b[key], a[key]
        label = _dependency_label(new, names)
        dep_id = new.get("depends_on_system_id") or new.get("agent_card_id")

        def entry(kind: str, detail: str, **extra) -> Dict[str, Any]:
            return {"kind": kind, "section": "dependencies", "id": dep_id,
                    "detail": detail, **extra}

        if old.get("contributes_to_decision") and not new.get("contributes_to_decision"):
            widened.append(entry(
                "dependency_separability_declared",
                f"{label} declared NOT to contribute to decisions — read the "
                f"separability rationale before approving",
            ))
        elif not old.get("contributes_to_decision") and new.get("contributes_to_decision"):
            narrowed.append(entry(
                "dependency_contribution_declared", f"{label} now declared to contribute to decisions",
            ))
        if old.get("criticality") != new.get("criticality"):
            if new.get("criticality") == "degradable":
                widened.append(entry(
                    "dependency_criticality",
                    f"{label} now degradable (was {old.get('criticality')}) — the system "
                    f"claims it can operate without it; read the fallback",
                ))
            else:
                narrowed.append(entry(
                    "dependency_criticality",
                    f"{label} now {new.get('criticality')} (was {old.get('criticality')})",
                ))
        for term in ("fallback", "separability_rationale", "assumptions", "supplier_legal_entity"):
            if (old.get(term) or None) != (new.get(term) or None):
                changed.append(entry(
                    "dependency_terms", f"{label}: {term.replace('_', ' ')} changed",
                    field=term,
                ))
        diff_expected_outcomes(
            old.get("expected_outcomes"), new.get("expected_outcomes"), label, entry,
            widened, narrowed,
        )
        if old.get("contract_pin") != new.get("contract_pin"):
            to = new.get("contract") or {}
            changed.append(entry(
                "dependency_pin",
                (
                    f"{label} pinned to contract v{to.get('version')}"
                    if new.get("contract_pin")
                    else f"{label} now follows its active contract"
                ),
            ))
        _diff_dependency_contract(
            old, new, label, entry, widened, narrowed, changed, contract_closure,
        )


def _diff_dependency_contract(old, new, label, entry, widened, narrowed, changed,
                              contract_closure) -> None:
    b_ref, a_ref = old.get("contract"), new.get("contract")
    if b_ref == a_ref:
        return
    if a_ref is None:
        widened.append(entry(
            "dependency_contract_changed",
            f"{label} no longer has a contract to run against — it is unapproved "
            f"from this system's point of view",
        ))
        return
    if b_ref is None:
        narrowed.append(entry(
            "dependency_contract_changed",
            f"{label} now runs under contract v{a_ref.get('version')}",
            to_version=a_ref.get("version"),
        ))
        return
    versions = f"v{b_ref.get('version')} → v{a_ref.get('version')}"
    if b_ref.get("hash") == a_ref.get("hash"):
        changed.append(entry(
            "dependency_contract_changed",
            f"{label} re-attested ({versions}); its terms did not change",
            from_version=b_ref.get("version"), to_version=a_ref.get("version"),
        ))
        return
    b_closure, a_closure = contract_closure(b_ref), contract_closure(a_ref)
    if b_closure is None or a_closure is None:
        widened.append(entry(
            "dependency_contract_changed",
            f"{label} changed contract ({versions}) — its diff could not be "
            f"resolved; read the service's contract before approving",
            from_version=b_ref.get("version"), to_version=a_ref.get("version"),
            dependency_diff=None,
        ))
        return
    # One level deep: the service's own diff, not its dependencies' — those
    # are the service approver's to read, and following them would loop on
    # a dependency cycle.
    nested = diff_closures(b_closure, a_closure)
    own = {k: nested[k] for k in ("widened", "narrowed", "changed")}

    def spelled(items: List[Dict[str, Any]]) -> str:
        shown = "; ".join(str(i.get("detail")) for i in items[:_DEPENDENCY_DETAIL_ENTRIES])
        extra = len(items) - _DEPENDENCY_DETAIL_ENTRIES
        return shown + (f"; …and {extra} more" if extra > 0 else "")

    extra = dict(
        from_version=b_ref.get("version"), to_version=a_ref.get("version"),
        dependency_diff=own,
    )
    if nested["widened"]:
        widened.append(entry(
            "dependency_contract_changed",
            f"dependency {label} widened ({versions}): {spelled(nested['widened'])}",
            **extra,
        ))
    elif nested["narrowed"]:
        narrowed.append(entry(
            "dependency_contract_changed",
            f"dependency {label} narrowed ({versions}): {spelled(nested['narrowed'])}",
            **extra,
        ))
    else:
        changed.append(entry(
            "dependency_contract_changed",
            f"dependency {label} changed ({versions}): "
            f"{spelled(nested['changed']) or 'no classified change'}",
            **extra,
        ))


def _diff_caller_enforcement(before, after, widened, narrowed) -> None:
    """A service that starts REFUSING callers outside its
    intended clients narrows who can reach it; one that stops lets any
    caller with a grant through again, which widens."""
    b = bool((before.get("ai_system") or {}).get("enforce_accepted_callers"))
    a = bool((after.get("ai_system") or {}).get("enforce_accepted_callers"))
    if a == b:
        return
    entry = {"kind": "caller_enforcement", "from": b, "to": a}
    if a:
        narrowed.append({**entry, "detail": "callers outside intended_client_systems are now refused"})
    else:
        widened.append({
            **entry,
            "detail": "callers outside intended_client_systems are no longer refused (advisory only)",
        })


def _skill_identity(entry: Dict[str, Any]) -> Dict[str, Any]:
    return {k: entry.get(k) for k in ("id", "version", "content_hash")}


def _diff_skill_versions(before, after, widened) -> None:
    """A skill whose declared content changed: another version bound in its
    place (a new row id under the same name) or, under the same id, another
    version or content hash. One reviewable widening per skill, naming both
    versions and digests, so an upgrade is read as what it is rather than
    as an unrelated removal and addition. Widened deliberately, as for any
    content change: the approver cannot know what the new content does
    without reading it."""

    def by_name(closure) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for e in (closure.get("composition") or {}).get("skills") or []:
            if isinstance(e, dict) and e.get("name"):
                out.setdefault(str(e["name"]), e)
        return out

    b, a = by_name(before), by_name(after)
    for name in sorted(set(b) & set(a)):
        old, new = _skill_identity(b[name]), _skill_identity(a[name])
        if old == new:
            continue
        widened.append({
            "kind": "skill_version_changed",
            "section": "skills",
            "id": new["id"],
            "name": name,
            "from": old,
            "to": new,
            "detail": (
                f"skill {name}: version {old['version']} (sha256:{old['content_hash']}) "
                f"→ {new['version']} (sha256:{new['content_hash']}) — read the new "
                f"version before approving"
            ),
        })


def _diff_skill_enforcement(before, after, widened, narrowed) -> None:
    """Refusing undeclared skill versions narrows what the system may run;
    stopping (they are only flagged again) widens it."""
    b = bool((before.get("ai_system") or {}).get("enforce_declared_skills"))
    a = bool((after.get("ai_system") or {}).get("enforce_declared_skills"))
    if a == b:
        return
    entry = {"kind": "skill_version_enforcement", "from": b, "to": a}
    if a:
        narrowed.append({**entry, "detail": "a skill version the contract does not declare is now refused"})
    else:
        widened.append({
            **entry,
            "detail": "a skill version the contract does not declare is no longer refused (flagged only)",
        })


def _diff_identity_policy(before, after, widened, narrowed, changed) -> None:
    """The system's stored identity policy, compared field by field the way
    resolution compares contributions. A looser field admits credentials
    the approved contract refused, so it is a widening; a stricter one a
    narrowing. Setting or removing a policy that equals the default moves
    no field and is reported as a change."""
    from app.services.identity_policy import DEVELOPMENT_DEFAULT, field_changes

    b = before.get("identity_policy")
    a = after.get("identity_policy")
    if a == b:
        return
    moves = field_changes(b, a)
    for field, direction in moves:
        # No explicit policy reads as the default, as in resolution.
        b_val = (DEVELOPMENT_DEFAULT if b is None else b).get(field)
        a_val = (DEVELOPMENT_DEFAULT if a is None else a).get(field)
        entry = {
            "kind": "identity_policy",
            "field": field,
            "from": b_val,
            "to": a_val,
            "detail": f"identity policy {field}: {b_val!r} → {a_val!r} ({direction})",
        }
        (widened if direction == "looser" else narrowed).append(entry)
    if not moves:
        changed.append({
            "kind": "identity_policy",
            "field": "policy",
            "from": b,
            "to": a,
            "detail": "explicit identity policy " + ("removed" if a is None else "set")
            + " (same as the default)",
        })


def _diff_attributes(before, after, changed) -> None:
    b = before.get("ai_system") or {}
    a = after.get("ai_system") or {}
    for key in _ATTRIBUTE_KEYS:
        if b.get(key) != a.get(key):
            changed.append(
                {
                    "kind": "attribute",
                    "field": key,
                    "from": b.get(key),
                    "to": a.get(key),
                    "detail": f"{key} {b.get(key)!r} → {a.get(key)!r}",
                }
            )


# ---------------------------------------------------------------------------
# Promotion
# ---------------------------------------------------------------------------


def approve(
    db: Session, contract: AISystemContract, *, approver: Actor
) -> AISystemContract:
    if contract.status not in (CONTRACT_DRAFT,):
        raise ContractError(
            f"only a draft contract can be approved; v{contract.version} is "
            f"{contract.status}"
        )
    self_approved = refuse_the_minter(contract, approver, "approve")
    contract.approved_by = approver.username or str(approver.id)
    contract.approved_by_principal = approver.principal
    contract.approved_by_id = str(approver.id)
    contract.approved_at = datetime.now(timezone.utc)
    contract.self_approved = self_approved
    db.flush()
    return contract


def reject(
    db: Session, contract: AISystemContract, *, reason: str
) -> AISystemContract:
    if contract.status != CONTRACT_DRAFT:
        raise ContractError(
            f"only a draft contract can be rejected; v{contract.version} is "
            f"{contract.status}"
        )
    contract.status = CONTRACT_REJECTED
    contract.rejection_reason = reason
    db.flush()
    return contract


def promote(
    db: Session,
    contract: AISystemContract,
    *,
    promoter: Actor,
    lifecycle_stage: Optional[str] = None,
) -> AISystemContract:
    """Make this contract the one governing runs. The person who minted
    it may not (`refuse_the_minter`).

    Supersedes the current active contract rather than deleting it: the
    superseded row is the only evidence of what the rules were while
    historical runs executed.
    """
    if contract.status != CONTRACT_DRAFT:
        raise ContractError(
            f"only a draft contract can be promoted; v{contract.version} is "
            f"{contract.status}"
        )
    # The active contract is the one that governs runs, and the question a
    # reviewer asks of it is "who signed this?". Promoting an unapproved
    # draft would make the answer "nobody" — the lifecycle gate checks
    # `approver_recorded` on the *latest* contract, but promotion is its
    # own write path and used to accept any draft.
    refuse_the_minter(contract, promoter, "promote")
    if not contract.is_approved:
        raise ContractError(
            f"contract v{contract.version} has not been approved; record the "
            f"approver with POST /v1/admin/contracts/{contract.id}/approve "
            "before promoting it"
        )
    # Into production, the replay requirement holds for THIS contract when a
    # suite is bound to the gate: the same measure the lifecycle gate takes
    # (`replay_refusal`), so a contract cannot reach production by promotion
    # without a passing replay of it. Before production, the approved ->
    # active transition is where the gate asks.
    _require_replay_into_production(db, contract)

    active = current_contract(db, contract.tenant_id, contract.ai_system_id)
    if active is not None and active.id != contract.id:
        active.status = CONTRACT_SUPERSEDED
        # Flushed before the new row claims `active`, or the partial unique
        # index rejects the promotion — two rows would briefly both be
        # active within the statement.
        db.flush()

    contract.status = CONTRACT_ACTIVE
    contract.promoted_at = datetime.now(timezone.utc)
    contract.lifecycle_stage_at_promotion = lifecycle_stage
    if active is not None and active.id != contract.id:
        catalogue_change_epochs(db, contract, previous=active)
    db.flush()
    return contract


def _require_replay_into_production(db: Session, contract: AISystemContract) -> None:
    from app.constants.identity import PRODUCTION_STAGES
    from app.services.ai_system_lifecycle_gate import replay_refusal

    system = (
        db.query(ResourceGroup)
        .filter(
            ResourceGroup.tenant_id == contract.tenant_id,
            ResourceGroup.id == contract.ai_system_id,
        )
        .first()
    )
    if system is None or system.lifecycle_stage not in PRODUCTION_STAGES:
        return
    refusal = replay_refusal(db, system, contract)
    if refusal is not None:
        raise ContractError(
            f"contract v{contract.version} cannot be promoted while the system is "
            f"{system.lifecycle_stage}: {refusal}"
        )


def catalogue_change_epochs(
    db: Session, contract: AISystemContract, *, previous: Optional[AISystemContract]
) -> List[Any]:
    """The promoted contract changed what an
    outcome bucket MEANS (a variant's merged `expect`, or its outcome's
    `counts_toward_baseline`): start a `catalogue_change` baseline epoch on
    that bucket for every per-outcome metric, at the promotion time, so the
    bucket's baselines re-learn rather than judge the new meaning against
    the old normal. A changed baseline flag also changes the population of
    `outcome_mix`, which re-learns on bucket 'all'.

    Promotion happens once per contract (a promoted contract is no longer a
    draft), so each key is written once. Returns the epochs written. No drift event and no seal: the
    authority is the approved contract itself."""
    from app.constants.drift_resolution import (
        EPOCH_ALL_BUCKETS,
        EPOCH_ALL_CALLERS,
        KIND_CATALOGUE_CHANGE,
    )
    from app.database.models.ai_system_drift import BASIS_RUNS
    from app.database.models.ai_system_drift_resolution import AISystemBaselineEpoch
    from app.services.ai_system_outcome_catalogue import (
        BUCKETED_METRICS,
        OUTCOME_MIX_METRIC,
        changed_buckets,
    )

    if previous is None:
        return []
    buckets, flag_changed = changed_buckets(
        (previous.resolved_closure or {}).get("outcomes"),
        (contract.resolved_closure or {}).get("outcomes"),
    )
    keys = [(metric, bucket) for bucket in buckets for metric in BUCKETED_METRICS]
    if flag_changed:
        keys.append((OUTCOME_MIX_METRIC, EPOCH_ALL_BUCKETS))
    starts_at = contract.promoted_at or datetime.now(timezone.utc)
    written = []
    for metric, bucket in keys:
        epoch = AISystemBaselineEpoch(
            id=f"epoch-{ULID()}",
            tenant_id=contract.tenant_id,
            ai_system_id=contract.ai_system_id,
            metric_key=metric,
            basis=BASIS_RUNS,
            caller_system_id=EPOCH_ALL_CALLERS,
            bucket=bucket,
            starts_at=starts_at,
            kind=KIND_CATALOGUE_CHANGE,
            reason=(
                f"Contract v{contract.version} changed the meaning of outcome bucket "
                f"{bucket!r} (expect or baseline flag); its baselines re-learn from here."
                if bucket != EPOCH_ALL_BUCKETS
                else f"Contract v{contract.version} changed which outcomes count toward "
                "the baseline; the outcome mix re-learns from here."
            ),
        )
        db.add(epoch)
        written.append(epoch)
    return written


def is_config_drifted(db: Session, system: ResourceGroup) -> bool:
    """Whether live config no longer matches the active contract.

    This is the declared-vs-observed conformance question, and the reason contracts
    are generated rather than authored: the answer is computable.
    """
    active = current_contract(db, system.tenant_id, system.id)
    if active is None:
        return False
    return not active.matches(resolve_closure(db, system))


__all__ = [
    "ContractError",
    "ContractResolver",
    "approve",
    "catalogue_change_epochs",
    "contract_closure_resolver",
    "current_contract",
    "diff_closures",
    "is_config_drifted",
    "actor_of",
    "latest_contract",
    "mint",
    "mint_contract",
    "promote",
    "reject",
]
