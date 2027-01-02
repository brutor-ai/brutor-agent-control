# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The write paths of resource groups: create, update and delete a group; bind
and unbind its models and server configurations; its capability filters;
its limits (budgets included) and governance, of the group and of each
binding.

The admin endpoints (`app/api/v1/endpoints/admin/resource_groups.py`) and
configuration as code (`/v1/admin/config/apply`) write through these
functions, so the checks, the audit records, the notifications and the
core's cache invalidations are the same whichever way a change arrives.
Each takes the group row (the caller found it in the tenant), raises
`HTTPException` for what it refuses and never commits: the caller owns the
transaction (an invalidation is published at its commit).
"""


from datetime import datetime, timezone
from ulid import ULID
from typing import Any, Callable, Dict, Iterable, Optional, List, Tuple
from fastapi import HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy import and_

from app.constants.outcomes import starter_catalogue
from app.core.sync_bridge import block_on
from app.constants.tenant import TenantResourceTypes
from app.database.models.llm_model import LLModel
from app.database.models.server_config import ServerConfig
from app.database.models.agent_skill import AgentSkill
from app.database.models.ai_asset import LIFECYCLE_PROPOSED
from app.database.models.resource_group import ResourceGroup, GroupType, DEFAULT_SYSTEM_KIND, resource_group_llm_models, resource_group_server_configs, resource_group_mcp_capabilities, resource_group_llm_governance, restrictive_merge, merge_limit_documents, LimitFamily, _merge_governance_child_first, _governance_restrictive_merge, validate_llm_governance, validate_mcp_governance, validate_skill_governance, _skill_governance_restrictive_merge, _ACCESS_STRICTNESS, _MCP_ACCESS_STRICTNESS, _ENFORCE_STRICTNESS, _SKILL_EXECUTION_STRICTNESS, MEDIA_GOVERNANCE_FIELD_RULES, _media_governance_restrictive_merge
from app.services.cache_invalidation import invalidate_proxy_cache
from app.services.notifications import notify_group_members_about_resource_change
from app.core.logging_system import BrutorLogger
from app.api.v1.models.admin.resource_group import (
    ResourceGroupResponse, LLMGlobalLimitsResponse,
    MCPGlobalLimitsResponse,
    SkillGlobalLimitsResponse,
    MediaGlobalLimitsResponse,
    MediaGlobalGovernanceResponse,
    LLMModelLimitsResponse, MCPServerLimitsResponse, SkillItemLimitsResponse, LLMModelGovernanceResponse,
    LLMGlobalGovernanceResponse, MCPGlobalGovernanceResponse,
    SkillGlobalGovernanceResponse, SkillGovernanceResponse,
    MCPCapabilityInfo, MCPCapabilityFilterResponse, SiblingLimitInfo, LimitCapacityInfo,
    ModelLimitInfo, PerModelCapacityInfo,
    ServerLimitInfo, PerServerCapacityInfo,
    SkillLimitInfo, PerSkillCapacityInfo,
)
from app.api.v1.models.admin.resource_group import IdentityFloorPreview
from app.services import identity_floor_change

import copy
from app.middleware.trusted_proxies import client_ip



def _compute_inherited_limits(group: ResourceGroup, attr: str) -> Optional[dict]:
    """
    Compute the inherited floor for a limit field by merging all ancestor limits
    (excluding the group itself) by the rule of their family
    (`merge_limit_documents`). Returns None if no ancestors have limits.
    """
    ancestors = group.get_ancestors()  # root → ... → parent (excludes self)
    return merge_limit_documents(attr, [getattr(ancestor, attr, None) for ancestor in ancestors])


def _compute_inherited_governance(group: ResourceGroup, attr_name: str) -> Optional[dict]:
    """
    Compute inherited LLM or MCP governance from ancestors only (excluding
    self). Skill and media governance: `_compute_inherited_skill_governance`,
    `_compute_inherited_media_governance`.
    """
    ancestors = group.get_ancestors()  # root → ... → parent (excludes self)
    if not ancestors:
        return None

    effective = None
    for ancestor in ancestors:
        gov = getattr(ancestor, attr_name, None)
        if gov:
            if effective is None:
                effective = copy.deepcopy(gov)
            else:
                _governance_restrictive_merge(effective, gov)
    return effective


# Fields where a HIGHER value is MORE restrictive (opposite of every other
# limit). The only case today is `cooldown_seconds` — a longer penalty
# lockout means callers must wait longer, which is stricter, not looser.
# Without this set, a parent with cooldown=60 would reject a child with
# cooldown=120 ("exceeds inherited limit") even though 120s is the more
# restrictive policy. Applies to both LLM throughput and MCP frequency
# sections.
_INVERTED_RESTRICTIVE_FIELDS = {"cooldown_seconds"}


def _validate_not_less_restrictive(
    new_limits: dict,
    inherited_floor: Optional[dict],
    path: str = "",
) -> List[str]:
    """
    Validate that new_limits are not less restrictive than the inherited floor.
    Returns a list of violation messages.
    """
    if not inherited_floor:
        return []

    violations = []
    for key, floor_val in inherited_floor.items():
        field_path = f"{path}.{key}" if path else key
        new_val = new_limits.get(key)

        if new_val is None:
            continue  # Not setting this field — OK

        if isinstance(floor_val, dict) and isinstance(new_val, dict):
            violations.extend(_validate_not_less_restrictive(new_val, floor_val, field_path))
        elif isinstance(floor_val, bool) and isinstance(new_val, bool):
            # Bool branch MUST run before the int/float branch because
            # `isinstance(True, int)` is True in Python (bool ⊂ int).
            # Without this ordering, hard_stop=True parent vs hard_stop=False
            # child would silently slip through as a numeric comparison
            # (False=0 > True=1 is false → no violation flagged).
            if floor_val and not new_val:
                violations.append(
                    f"{field_path}: cannot disable — enforced by parent group"
                )
        elif isinstance(floor_val, (int, float)) and isinstance(new_val, (int, float)):
            if key in _INVERTED_RESTRICTIVE_FIELDS:
                # Higher = more restrictive (cooldown_seconds). A child
                # with a SHORTER cooldown is less restrictive than its
                # parent and must be rejected.
                if new_val < floor_val:
                    violations.append(
                        f"{field_path}: value {new_val} is less restrictive than "
                        f"inherited {floor_val} (longer cooldown = stricter)"
                    )
            elif new_val > floor_val:
                violations.append(
                    f"{field_path}: value {new_val} exceeds inherited limit {floor_val} from parent"
                )

    return violations


# ── Governance: which fields can be *relaxed*, and what "looser" means ──
#
# Limits and governance are both restrictive-merge structures, but the
# comparison is not the same. A limit is a number where lower is stricter;
# a governance field can be a number, an enum with its own strictness
# ordering, a boolean that ANDs, or a list that merges by intersection.
# The `*_restrictive_merge` functions in `resource_group.py` are the
# authority on those semantics, and the rule tables below mirror them
# field for field.
#
# Two rules keep this table honest:
#
#   1. Only fields the merge actually restricts appear here — refusing a
#      value the runtime never constrains would be a false alarm. The
#      skill table lists all five schema fields because the merge now
#      restricts all five; it previously covered three, which is how the
#      Python and Rust sides drifted apart.
#   2. Fields that merge by UNION (blocked_tools, banned_patterns,
#      banned_argument_patterns, mandatory_fragments, deny_classifications)
#      are absent too: a child can only ever add to them, so no child
#      value can be a relaxation.

#: How a field is compared against the value inherited from ancestors.
_GOV_MIN_WINS = "min_wins"          # lower is stricter
_GOV_STRICTNESS = "strictness"      # enum with an explicit ordering
_GOV_BOOL_AND = "bool_and"          # False is stricter; child may not re-enable
_GOV_LIST_SUBSET = "list_subset"    # merges by intersection; extras are dropped

#: (path, rule, ordering, operator-facing label). `path` is dotted; a
#: single segment means the governance blob is flat (MCP, skill).
_GOVERNANCE_RULES: Dict[str, tuple] = {
    "llm_global_governance": (
        ("temperature.max", _GOV_MIN_WINS, None, "Max Temperature"),
        ("temperature.enforce", _GOV_STRICTNESS, _ENFORCE_STRICTNESS, "Temperature Enforce Mode"),
        ("context_window.max_input_tokens", _GOV_MIN_WINS, None, "Max Input Tokens"),
        ("context_window.max_output_tokens", _GOV_MIN_WINS, None, "Max Output Tokens"),
        ("context_window.enforce", _GOV_STRICTNESS, _ENFORCE_STRICTNESS, "Context Window Enforce Mode"),
        ("tool_use.access", _GOV_STRICTNESS, _ACCESS_STRICTNESS, "Tool Access"),
        ("tool_use.approval_timeout_seconds", _GOV_MIN_WINS, None, "Approval Timeout"),
        ("tool_use.max_tool_calls_per_request", _GOV_MIN_WINS, None, "Max Tool Calls per Request"),
        ("tool_use.max_tool_calls_per_hour", _GOV_MIN_WINS, None, "Max Tool Calls per Hour"),
        ("tool_use.max_tool_calls_per_day", _GOV_MIN_WINS, None, "Max Tool Calls per Day"),
        ("tool_use.allowed_tools", _GOV_LIST_SUBSET, None, "Allowed Tools"),
    ),
    "mcp_global_governance": (
        ("default_tool_access", _GOV_STRICTNESS, _MCP_ACCESS_STRICTNESS, "Default Tool Access"),
        ("default_resource_access", _GOV_STRICTNESS, _MCP_ACCESS_STRICTNESS, "Default Resource Access"),
        ("default_prompt_access", _GOV_STRICTNESS, _MCP_ACCESS_STRICTNESS, "Default Prompt Access"),
        ("default_resource_template_access", _GOV_STRICTNESS, _MCP_ACCESS_STRICTNESS, "Default Resource Template Access"),
        ("approval_timeout_seconds", _GOV_MIN_WINS, None, "Approval Timeout"),
    ),
    "skill_global_governance": (
        ("execution_mode", _GOV_STRICTNESS, _SKILL_EXECUTION_STRICTNESS, "Execution Mode"),
        ("discovery_enabled", _GOV_BOOL_AND, None, "Skill Discovery"),
        ("approval_timeout_seconds", _GOV_MIN_WINS, None, "Approval Timeout"),
        ("max_concurrent_executions", _GOV_MIN_WINS, None, "Max Concurrent Executions"),
        ("max_tool_calls_per_execution", _GOV_MIN_WINS, None, "Max Tool Calls per Execution"),
    ),
}


def _compute_inherited_media_governance(group: ResourceGroup) -> Optional[dict]:
    """Media governance merged across ancestors only (excluding self), as
    the proxy walks the chain."""
    return _merge_governance_child_first(
        [getattr(a, 'media_global_governance', None) for a in group.get_ancestors()],
        _media_governance_restrictive_merge,
    )


def _compute_inherited_skill_governance(group: ResourceGroup) -> Optional[dict]:
    """Skill governance merged across ancestors only (excluding self), as
    the proxy walks the chain."""
    return _merge_governance_child_first(
        [getattr(a, 'skill_global_governance', None) for a in group.get_ancestors()],
        _skill_governance_restrictive_merge,
    )


def _validate_media_governance_not_less_restrictive(
    new_governance: Optional[dict],
    inherited_governance: Optional[dict],
) -> List[str]:
    """
    Media governance is a ``{mode: {field: value}}`` document with per-field
    rules, so it needs its own comparison rather than the flat rule table.

    A child relaxes when it raises a ceiling, lowers the `speed_min` floor,
    drops a requirement a parent set, or widens a whitelist beyond what the
    parent allows (whitelists intersect, so the extra entries never apply).
    """
    if not new_governance or not inherited_governance:
        return []

    violations: List[str] = []
    for mode, inherited_fields in inherited_governance.items():
        new_fields = new_governance.get(mode)
        if not isinstance(new_fields, dict) or not isinstance(inherited_fields, dict):
            continue
        for field, floor_val in inherited_fields.items():
            rule = MEDIA_GOVERNANCE_FIELD_RULES.get(field)
            if rule is None or field not in new_fields:
                continue
            new_val = new_fields[field]
            if new_val is None or floor_val is None:
                continue
            label = f"{mode}.{field}"

            if rule == 'whitelist':
                if isinstance(new_val, list) and isinstance(floor_val, list) and floor_val:
                    extra = [x for x in new_val if x not in floor_val]
                    if extra:
                        violations.append(
                            f"{label}: {', '.join(str(e) for e in extra)} "
                            f"not permitted by the inherited policy"
                        )
            elif rule == 'bool_or':
                if floor_val is True and new_val is False:
                    violations.append(f"{label}: cannot switch off — required by a parent group")
            elif isinstance(new_val, bool) or isinstance(floor_val, bool):
                continue
            elif isinstance(new_val, (int, float)) and isinstance(floor_val, (int, float)):
                if rule == 'ceiling' and new_val > floor_val:
                    violations.append(
                        f"{label}: {new_val} is looser than the inherited maximum of {floor_val}"
                    )
                elif rule == 'floor' and new_val < floor_val:
                    violations.append(
                        f"{label}: {new_val} is looser than the inherited minimum of {floor_val}"
                    )
    return violations


def _dotted_get(blob: Optional[dict], path: str):
    """Read a dotted path out of a governance blob, or None."""
    node: Any = blob
    for segment in path.split("."):
        if not isinstance(node, dict):
            return None
        node = node.get(segment)
    return node


def _validate_governance_not_less_restrictive(
    new_governance: Optional[dict],
    inherited_governance: Optional[dict],
    attr_name: str,
) -> List[str]:
    """
    Validate that `new_governance` does not relax any value this group
    inherits from its ancestors. Returns operator-readable violations.

    Governance is min-wins at runtime, so a looser child value changes
    nothing about enforcement — which is exactly why it must be refused
    rather than stored. A saved policy the runtime discards is a false
    record: it reads like a decision on the group's page, it travels into
    exports and sealed contracts, and it silently becomes real the day an
    ancestor relaxes its own value. The console shows the inherited
    ceiling on every field, so a refusal here is always actionable.
    """
    if not new_governance or not inherited_governance:
        return []

    violations: List[str] = []
    for path, rule, ordering, label in _GOVERNANCE_RULES.get(attr_name, ()):
        new_val = _dotted_get(new_governance, path)
        floor_val = _dotted_get(inherited_governance, path)
        if new_val is None or floor_val is None:
            continue

        if rule == _GOV_MIN_WINS:
            # bool is a subclass of int in Python — never compare one here.
            if isinstance(new_val, bool) or isinstance(floor_val, bool):
                continue
            if not isinstance(new_val, (int, float)) or not isinstance(floor_val, (int, float)):
                continue
            if new_val > floor_val:
                violations.append(
                    f"{label}: {new_val} is looser than the inherited maximum of {floor_val}"
                )

        elif rule == _GOV_STRICTNESS:
            if ordering.rank(new_val) < ordering.rank(floor_val):
                violations.append(
                    f"{label}: '{new_val}' is looser than the inherited '{floor_val}'"
                )

        elif rule == _GOV_BOOL_AND:
            if floor_val is False and new_val is True:
                violations.append(
                    f"{label}: cannot re-enable — disabled by a parent group"
                )

        elif rule == _GOV_LIST_SUBSET:
            if isinstance(new_val, list) and isinstance(floor_val, list):
                extra = sorted(set(new_val) - set(floor_val))
                if extra:
                    violations.append(
                        f"{label}: {', '.join(str(e) for e in extra)} "
                        f"not allowed by the inherited policy"
                    )

    return violations


# Fields that are policy flags / wait-times, not summable budget quantities.
# `cooldown_seconds` lives here because cooldowns don't *allocate* — each
# scope owns its own lockout; summing siblings' cooldowns against the parent
# is meaningless.
_NON_SUMMABLE_FIELDS = {
    "hard_stop",
    "daily_warning_percent",
    "monthly_warning_percent",
    "cooldown_seconds",
}


def _resolve_budget_holder(
    group: ResourceGroup,
    attr_name: str,
    db: Session,
    children_of: Optional[Callable[[ResourceGroup], List[ResourceGroup]]] = None,
) -> Optional[tuple]:
    """
    The group whose budget this group draws on, and the other groups drawing
    on it. Returns ``(holder, sharers)`` or ``None`` when no ancestor sets
    limits.

    The holder is the nearest ancestor that actually sets limits, not simply
    the immediate parent: estates commonly set a budget once at the
    organisation and leave the departments between it and an AI system
    unset. Anchoring on the parent meant both the capacity display and the
    sibling-sum check went silent at exactly the depth operators configure.

    The sharers are the holder's direct children minus the one on this
    group's own path — that child *is* this group's branch, so counting its
    allocation as somebody else's claim would double-book the branch
    against itself.

    `_compute_capacity_info` (what the console shows) and
    `_validate_siblings_sum` (what the API refuses) both resolve through
    here, so the warning an operator sees while typing is a faithful
    prediction of the refusal they would get on save.
    """
    ancestors = group.get_ancestors()  # root → ... → parent (excludes self)
    if not ancestors:
        return None

    holder = None
    for candidate in reversed(ancestors):  # nearest first
        if getattr(candidate, attr_name, None):
            holder = candidate
            break
    if holder is None:
        return None

    path_ids = {a.id for a in ancestors} | {group.id}
    if children_of is not None:
        # The holder's active children as a plan sees them: what an apply
        # has written by the time it writes `group` (configuration as code).
        children = [c for c in children_of(holder) if c.is_active]
    else:
        children = db.query(ResourceGroup).filter(
            ResourceGroup.parent_group_id == holder.id,
            ResourceGroup.tenant_id == group.tenant_id,
            ResourceGroup.is_active == True,
        ).all()
    sharers = [c for c in children if c.id not in path_ids]
    return holder, sharers


def _validate_siblings_sum(
    group: ResourceGroup,
    new_limits: dict,
    attr_name: str,
    db: Session,
    children_of: Optional[Callable[[ResourceGroup], List[ResourceGroup]]] = None,
) -> List[str]:
    """
    Validate that this group's proposed limits plus every other group
    drawing on the same budget do not exceed that budget, for any summable
    numeric metric.

    Only summable budget fields are checked (amounts, counts), not policy
    flags (`hard_stop`, warning percents) or per-scope wait times
    (`cooldown_seconds`), which do not allocate.
    """
    resolved = _resolve_budget_holder(group, attr_name, db, children_of)
    if resolved is None:
        return []
    holder, sharers = resolved

    holder_limits = getattr(holder, attr_name, None)
    if not holder_limits:
        return []

    sharer_limits_list = [getattr(s, attr_name, None) for s in sharers]
    return _check_sibling_sum_against_parent(
        new_limits, sharer_limits_list, holder_limits
    )


def _check_sibling_sum_against_parent(
    new_limits: dict,
    sibling_limits_list: List[Optional[dict]],
    parent_limits: dict,
    path: str = "",
) -> List[str]:
    """
    Recursively check that sum of new_limits + siblings doesn't exceed parent
    for any numeric budget field.
    """
    violations = []

    for key, parent_val in parent_limits.items():
        if key in _NON_SUMMABLE_FIELDS:
            continue

        field_path = f"{path}.{key}" if path else key
        new_val = new_limits.get(key)

        if isinstance(parent_val, dict):
            # Recurse into nested objects
            if isinstance(new_val, dict):
                sibling_sub = [
                    (s.get(key) if isinstance(s, dict) and s else None)
                    for s in sibling_limits_list
                ]
                violations.extend(_check_sibling_sum_against_parent(
                    new_val, sibling_sub, parent_val, field_path
                ))
        elif isinstance(parent_val, (int, float)) and isinstance(new_val, (int, float)):
            if parent_val <= 0:
                continue  # Parent has no limit for this metric

            # Sum this group's proposed value + all siblings' values
            sibling_sum = 0
            for s_limits in sibling_limits_list:
                if isinstance(s_limits, dict):
                    s_val = s_limits.get(key)
                    if isinstance(s_val, (int, float)):
                        sibling_sum += s_val

            total = new_val + sibling_sum
            if total > parent_val:
                violations.append(
                    f"{field_path}: sum of child limits ({total}) exceeds parent limit ({parent_val})"
                )

    return violations


def _require_readable_mcp_limits(limits: Optional[Dict[str, Any]]) -> None:
    """Refuse (400) an MCP limits document the gateway could not read: it
    would refuse every call of the group to the server."""
    is_valid, error_message = ResourceGroup.validate_mcp_limits_structure(limits)
    if not is_valid:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid MCP limits: {error_message}")


def _require_item_document(model: Any, limits: Optional[Dict[str, Any]], item_label: str) -> None:
    """Refuse (400) a binding's limits that are not a `model` document: a key
    the gateway does not read, or a value of the wrong type."""
    from app.api.v1.models.admin import limits_documents

    problem = limits_documents.problem(model, limits) if limits else None
    if problem:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid {item_label} limits: {problem}")


def _reject_item_limits_above_group(
    new_limits: Optional[dict],
    effective_group_limits: Optional[dict],
    item_label: str,
) -> None:
    """
    Refuse a per-item limit looser than the group's effective ceiling.

    A per-model, per-server or per-skill limit merges with the group's own
    limits most-restrictive-wins, so a per-item value above the group's
    ceiling never applies. Storing it anyway leaves a number on the item's
    dialog that the runtime discards, and turns real the day the group is
    relaxed — the same failure the group-wide endpoints have refused since
    they shipped, one level further down.

    Over-*allocation* between items is deliberately not refused here: the
    per-item dialogs warn when the sum exceeds the group's budget, but
    sharing one pool between several models is a normal arrangement and the
    group ceiling still binds at request time.
    """
    violations = _validate_not_less_restrictive(new_limits or {}, effective_group_limits)
    if violations:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Cannot set {item_label} limits looser than the group's effective "
                f"limits: {'; '.join(violations)}"
            ),
        )


def _reject_item_governance_above_group(
    new_governance: Optional[dict],
    effective_group_governance: Optional[dict],
    attr_name: str,
    item_label: str,
) -> None:
    """
    Refuse per-item governance looser than the group's effective policy.

    Same reasoning as `_reject_item_limits_above_group`, applied to the
    policy documents, using the same rule table the group-wide endpoints
    use so the two levels cannot disagree about what "looser" means.
    """
    relaxations = _validate_governance_not_less_restrictive(
        new_governance, effective_group_governance, attr_name
    )
    if relaxations:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Cannot set {item_label} governance looser than the group's effective "
                f"policy: {'; '.join(relaxations)}"
            ),
        )


# =========================================================================
# CAPACITY INFO HELPERS (sibling allocation data)
# =========================================================================

_SKIP_SUM_FIELDS = {
    "hard_stop",
    "daily_warning_percent",
    "monthly_warning_percent",
    # Cooldowns aren't allocations — each scope owns its own lockout time.
    # The capacity view sums child *allocations* against the parent's
    # ceiling; summing cooldowns produces a nonsense "available" number.
    "cooldown_seconds",
}


def _compute_capacity_info(
    group: ResourceGroup,
    attr_name: str,
    db: Session,
) -> Optional[LimitCapacityInfo]:
    """
    The budget this group draws on, what the other groups drawing on it have
    claimed, and what is left. Resolves the holder and the sharers through
    `_resolve_budget_holder`, the same way `_validate_siblings_sum` does, so
    the console cannot show one arithmetic while the API enforces another.
    """
    resolved = _resolve_budget_holder(group, attr_name, db)
    if resolved is None:
        return None
    holder, sharers = resolved

    parent_limits = getattr(holder, attr_name, None)

    sibling_infos = [
        SiblingLimitInfo(
            group_id=s.id,
            group_name=s.display_name or s.name,
            limits=getattr(s, attr_name, None),
        )
        for s in sharers
    ]

    sibling_total = _sum_numeric_limits([getattr(s, attr_name, None) for s in sharers])
    available = _subtract_limits(parent_limits, sibling_total) if sibling_total else parent_limits

    return LimitCapacityInfo(
        parent_limit=parent_limits,
        parent_name=holder.display_name or holder.name,
        parent_is_immediate=(holder.id == group.parent_group_id),
        siblings=sibling_infos,
        sibling_total=sibling_total,
        available=available,
    )


def _sum_numeric_limits(limits_list: list) -> Optional[dict]:
    """Sum numeric values across a list of limit dicts, recursively."""
    result = {}
    for limits in limits_list:
        if not isinstance(limits, dict):
            continue
        _add_limits(result, limits)
    return result if result else None


def _add_limits(target: dict, source: dict) -> None:
    """Add numeric values from source into target, recursively."""
    for key, val in source.items():
        if key in _SKIP_SUM_FIELDS:
            continue
        if isinstance(val, dict):
            if key not in target:
                target[key] = {}
            if isinstance(target[key], dict):
                _add_limits(target[key], val)
        elif isinstance(val, (int, float)):
            target[key] = target.get(key, 0) + val


def _subtract_limits(parent: dict, sibling_total: dict) -> dict:
    """Subtract sibling_total from parent to get available capacity."""
    result = {}
    for key, parent_val in parent.items():
        if key in _SKIP_SUM_FIELDS:
            continue
        sib_val = sibling_total.get(key)
        if isinstance(parent_val, dict):
            if isinstance(sib_val, dict):
                result[key] = _subtract_limits(parent_val, sib_val)
            else:
                result[key] = parent_val
        elif isinstance(parent_val, (int, float)):
            if isinstance(sib_val, (int, float)):
                result[key] = max(0, parent_val - sib_val)
            else:
                result[key] = parent_val
    return result


def _names_by_id(db: Session, model, tenant_id: str, ids) -> dict:
    """`{id: name}` for one tenant's rows, in one round trip.

    The three capacity helpers below each walked an association table and
    resolved one display name per row with its own SELECT — a group with 40
    bound models was 41 queries to answer a question one `IN` clause
    answers. Missing ids are simply absent; callers fall back to the id.
    """
    ids = [i for i in dict.fromkeys(ids) if i]
    if not ids:
        return {}
    return {
        row_id: name
        for row_id, name in db.query(model.id, model.name).filter(
            model.id.in_(ids), model.tenant_id == tenant_id
        )
    }


def _compute_per_model_capacity_info(
    group: ResourceGroup,
    model_id: str,
    db: Session,
) -> Optional[PerModelCapacityInfo]:
    """Compute capacity for a per-model limit: group global - other models' allocations."""
    from app.database.models.llm_model import LLModel

    effective_global = group.get_effective_llm_limits()
    if not effective_global:
        return None

    # Get all other models in this group with per-model limits
    rows = db.execute(
        resource_group_llm_models.select().where(
            resource_group_llm_models.c.resource_group_id == group.id,
            resource_group_llm_models.c.llm_model_id != model_id,
        )
    ).fetchall()

    other_models = []
    other_limits_list = []
    names = _names_by_id(
        db, LLModel, group.tenant_id,
        [r.llm_model_id for r in rows if r.limits],
    )
    for row in rows:
        if row.limits:
            model_name = names.get(row.llm_model_id, row.llm_model_id)
            other_models.append(ModelLimitInfo(
                llm_model_id=row.llm_model_id,
                llm_model_name=model_name,
                limits=row.limits,
            ))
            other_limits_list.append(row.limits)

    if not other_limits_list and not effective_global:
        return None

    other_total = _sum_numeric_limits(other_limits_list)
    available = _subtract_limits(effective_global, other_total) if other_total else effective_global

    return PerModelCapacityInfo(
        group_global_limit=effective_global,
        group_name=group.display_name or group.name,
        other_models=other_models,
        other_models_total=other_total,
        available=available,
    )


def _compute_per_server_capacity_info(
    group: ResourceGroup,
    server_config_id: str,
    db: Session,
) -> Optional[PerServerCapacityInfo]:
    """Compute capacity for a per-server limit: group global MCP - other servers' allocations."""
    effective_global = group.get_effective_mcp_limits()
    if not effective_global:
        return None

    rows = db.execute(
        resource_group_server_configs.select().where(
            resource_group_server_configs.c.resource_group_id == group.id,
            resource_group_server_configs.c.server_config_id != server_config_id,
        )
    ).fetchall()

    from app.database.models.server_config import ServerConfig

    other_servers = []
    other_limits_list = []
    names = _names_by_id(
        db, ServerConfig, group.tenant_id,
        [r.server_config_id for r in rows if r.limits],
    )
    for row in rows:
        if row.limits:
            name = names.get(row.server_config_id, row.server_config_id)
            other_servers.append(ServerLimitInfo(
                server_config_id=row.server_config_id,
                server_name=name,
                limits=row.limits,
            ))
            other_limits_list.append(row.limits)

    if not other_limits_list and not effective_global:
        return None

    other_total = _sum_numeric_limits(other_limits_list)
    available = _subtract_limits(effective_global, other_total) if other_total else effective_global

    return PerServerCapacityInfo(
        group_global_limit=effective_global,
        group_name=group.display_name or group.name,
        other_servers=other_servers,
        other_servers_total=other_total,
        available=available,
    )


def _compute_per_skill_capacity_info(
    group: ResourceGroup,
    skill_id: str,
    db: Session,
) -> Optional[PerSkillCapacityInfo]:
    """Compute capacity for a per-skill limit: group global skill - other skills' allocations."""
    effective_global = group.get_effective_skill_limits()
    if not effective_global:
        return None

    from app.database.models.agent_skill import resource_group_agent_skills

    rows = db.execute(
        resource_group_agent_skills.select().where(
            resource_group_agent_skills.c.resource_group_id == group.id,
            resource_group_agent_skills.c.agent_skill_id != skill_id,
        )
    ).fetchall()

    other_skills = []
    other_limits_list = []
    names = _names_by_id(
        db, AgentSkill, group.tenant_id,
        [r.agent_skill_id for r in rows if r.limits],
    )
    for row in rows:
        if row.limits:
            name = names.get(row.agent_skill_id, row.agent_skill_id)
            other_skills.append(SkillLimitInfo(
                agent_skill_id=row.agent_skill_id,
                skill_name=name,
                limits=row.limits,
            ))
            other_limits_list.append(row.limits)

    if not other_limits_list and not effective_global:
        return None

    other_total = _sum_numeric_limits(other_limits_list)
    available = _subtract_limits(effective_global, other_total) if other_total else effective_global

    return PerSkillCapacityInfo(
        group_global_limit=effective_global,
        group_name=group.display_name or group.name,
        other_skills=other_skills,
        other_skills_total=other_total,
        available=available,
    )


def _compute_inherited_model_governance(group: ResourceGroup, model_id: str, db: Session) -> Optional[dict]:
    """
    Compute the inherited governance floor for a specific model from ancestors
    (excluding the group itself). Queries resource_group_llm_governance at each level.
    Uses governance-specific restrictive merge.
    """
    ancestors = group.get_ancestors()  # root → ... → parent (excludes self)
    if not ancestors:
        return None

    effective = None
    for ancestor in ancestors:
        row = db.execute(
            resource_group_llm_governance.select().where(
                and_(
                    resource_group_llm_governance.c.resource_group_id == ancestor.id,
                    resource_group_llm_governance.c.llm_model_id == model_id,
                )
            )
        ).fetchone()
        if row and row.governance:
            gov = row.governance if isinstance(row.governance, dict) else {}
            if effective is None:
                effective = copy.deepcopy(gov)
            else:
                _governance_restrictive_merge(effective, gov)
    return effective


def _compute_effective_model_governance(group: ResourceGroup, model_id: str, db: Session) -> Optional[dict]:
    """
    Compute effective governance for a specific model by walking
    the full ancestor chain (root → ... → self) and applying restrictive merge.

    The effective governance is: governance_restrictive_merge(effective_global_from_hierarchy, per_model_from_hierarchy)
    - First, compute the group's effective llm_global_governance (ceiling)
    - Then, merge per-model governance from ancestors (tightens within that ceiling)
    """
    # Step 1: Get effective global LLM governance from group hierarchy (ceiling)
    effective_global = group.get_effective_llm_governance()

    # Step 2: Walk ancestor chain for per-model governance
    chain = group.get_ancestors(include_self=True)  # root → ... → self
    per_model_effective = None
    for g in chain:
        row = db.execute(
            resource_group_llm_governance.select().where(
                and_(
                    resource_group_llm_governance.c.resource_group_id == g.id,
                    resource_group_llm_governance.c.llm_model_id == model_id,
                )
            )
        ).fetchone()
        if row and row.governance:
            gov = row.governance if isinstance(row.governance, dict) else {}
            if per_model_effective is None:
                per_model_effective = copy.deepcopy(gov)
            else:
                _governance_restrictive_merge(per_model_effective, gov)

    # Step 3: Merge global ceiling with per-model governance
    if effective_global and per_model_effective:
        result = copy.deepcopy(effective_global)
        _governance_restrictive_merge(result, per_model_effective)
        return result
    elif effective_global:
        return effective_global
    elif per_model_effective:
        return per_model_effective
    return None


def _validated_client_systems(
    db: Session, tenant_id: str, group_id: Optional[str], ids: Optional[List[str]]
) -> Optional[List[str]]:
    """`intended_client_systems` → 422 unless every id is an AI
    System in the tenant other than this group."""
    from app.services.ai_system_composition import (
        DependencyValidationError,
        validate_intended_client_systems,
    )

    try:
        return validate_intended_client_systems(
            db, tenant_id=tenant_id, group_id=group_id, ids=ids
        )
    except DependencyValidationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc



def _update_descendant_paths(group: ResourceGroup, db: Session):
    """
    Recursively update hierarchy_path for all descendants after a rename or re-parent.

    Walks via parent_group_id relationships so it's immune to stale paths.
    """
    children = db.query(ResourceGroup).filter(
        ResourceGroup.parent_group_id == group.id,
        ResourceGroup.tenant_id == group.tenant_id
    ).all()

    for child in children:
        child.hierarchy_path = f"{group.hierarchy_path}/{child.name}"
        child.hierarchy_level = group.hierarchy_level + 1
        _update_descendant_paths(child, db)


#: The refusal of a name another group of the tenant has.
NAME_TAKEN = "A group with this name already exists in this tenant"
#: The unique constraint that holds it (`uq_resource_groups_tenant_name`).
NAME_CONSTRAINT = "uq_resource_groups_tenant_name"


def refuse_taken_name(db: Session, tenant_id: str, name: str, *, excluding: Optional[str] = None) -> None:
    """409 when another group of the tenant (an AI System included) has the
    name: a group's name is unique in its tenant."""
    q = db.query(ResourceGroup.id).filter(ResourceGroup.tenant_id == tenant_id, ResourceGroup.name == name)
    if excluding is not None:
        q = q.filter(ResourceGroup.id != excluding)
    if q.first() is not None:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=NAME_TAKEN)


def is_name_conflict(error: IntegrityError) -> bool:
    """Whether a database refusal is the tenant-wide name constraint."""
    text_ = str(getattr(error, "orig", error))
    return NAME_CONSTRAINT in text_ or (
        "UNIQUE constraint failed" in text_ and "resource_groups.tenant_id, resource_groups.name" in text_
    )


def flush_names(db: Session) -> None:
    """Flush; the tenant-wide name constraint refusing it is the 409 the
    check above answers (a concurrent writer took the name)."""
    try:
        db.flush()
    except IntegrityError as error:
        if is_name_conflict(error):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=NAME_TAKEN) from None
        raise



# ── Save-time checks (no writes): the setters below run them, and
# configuration as code runs them at plan time ───────────────────────────

#: A group's limits, the structure check of each and its refusal's prefix.
_LIMIT_STRUCTURE = {
    "llm_global_limits": ("validate_llm_limits", "Invalid LLM limits"),
    "mcp_global_limits": ("validate_mcp_limits", "Invalid MCP limits"),
    "skill_global_limits": ("validate_skill_limits", "Invalid skill limits"),
    "media_global_limits": (None, None),  # its request model checks it (`MediaGlobalLimitsUpdate`)
}


def check_global_limits(db: Session, group: ResourceGroup, attr: str, limits: Any, *,
                        children_of: Optional[Callable[[ResourceGroup], List[ResourceGroup]]] = None) -> None:
    """400 for limits the group may not hold: a structure the gateway does
    not read, a value looser than what the group inherits, or siblings that
    together exceed what their parent allows. `attr` is one of
    `llm_global_limits`, `mcp_global_limits`, `skill_global_limits`,
    `media_global_limits`. Writes nothing (the group is not changed).

    `group` may be a transient group (not in the session) whose
    `parent_group` chain is transient too: a plan's view of a group as an
    apply will write it. `children_of(holder)` then answers the budget
    holder's children as that apply will have written them (default: the
    database's)."""
    method, label = _LIMIT_STRUCTURE[attr]
    if method is not None:
        probe = ResourceGroup()
        setattr(probe, attr, limits)
        is_valid, error_message = getattr(probe, method)()
        if not is_valid:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"{label}: {error_message}")
    # A child may only tighten what it inherits: the proxy merges limits
    # across the chain, so a looser value here would be discarded.
    violations = _validate_not_less_restrictive(limits, _compute_inherited_limits(group, attr))
    if violations:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot set less restrictive than inherited limits: {'; '.join(violations)}"
        )
    sibling_violations = _validate_siblings_sum(group, limits, attr, db, children_of)
    if sibling_violations:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Sibling limits exceed parent capacity: {'; '.join(sibling_violations)}"
        )


#: A group's governance, its structure check and its refusal's prefix.
_GOVERNANCE_STRUCTURE = {
    "llm_global_governance": (validate_llm_governance, "Invalid LLM governance"),
    "mcp_global_governance": (validate_mcp_governance, "Invalid MCP governance"),
    "skill_global_governance": (validate_skill_governance, "Invalid skill governance"),
    "media_global_governance": (None, None),  # its request model checks it (`MediaGlobalGovernanceUpdate`)
}


def check_global_governance(group: ResourceGroup, attr: str, governance: Any) -> None:
    """400 for governance the group may not hold: a structure the gateway
    does not read, or a policy looser than what the group inherits
    (governance is min-wins at runtime, so a looser value would change
    nothing today and quietly become real the day an ancestor relaxes).
    `attr` is one of `llm_global_governance`, `mcp_global_governance`,
    `skill_global_governance`, `media_global_governance`."""
    validate, label = _GOVERNANCE_STRUCTURE[attr]
    if validate is not None:
        is_valid, error_message = validate(governance)
        if not is_valid:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"{label}: {error_message}")
    if attr == "media_global_governance":
        relaxations = _validate_media_governance_not_less_restrictive(
            governance, _compute_inherited_media_governance(group),
        )
    elif attr == "skill_global_governance":
        relaxations = _validate_governance_not_less_restrictive(
            governance, _compute_inherited_skill_governance(group), attr,
        )
    else:
        relaxations = _validate_governance_not_less_restrictive(
            governance, _compute_inherited_governance(group, attr), attr,
        )
    if relaxations:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                "Cannot set governance looser than the policy inherited from "
                "parent groups: " + "; ".join(relaxations)
            ),
        )


def check_item_limits(group: ResourceGroup, family: str, limits: Any) -> None:
    """400 for the limits of one binding (`family`: `model`, `server` or
    `skill`) the group may not hold: a server's in a structure the gateway
    does not read, or any value above the group's effective ceiling (the
    restrictive merge would discard it, so it must not be stored).
    `ItemLimitsUpdate.limits` is an untyped dict: this is the structural
    gate before persistence, the family's limits document (closed)."""
    from app.api.v1.models.admin import limits_documents

    if family == "model":
        _require_item_document(limits_documents.LlmLimitsDocument, limits, "per-model")
        _reject_item_limits_above_group(limits, group.get_effective_llm_limits() or None, "per-model")
    elif family == "server":
        _require_readable_mcp_limits(limits)
        _reject_item_limits_above_group(limits, group.get_effective_mcp_limits() or None, "per-server")
    elif family == "skill":
        _require_item_document(limits_documents.SkillLimitsDocument, limits, "per-skill")
        _reject_item_limits_above_group(limits, group.get_effective_skill_limits() or None, "per-skill")
    else:
        raise ValueError(f"not a binding family: {family!r}")


def check_item_governance(group: ResourceGroup, family: str, governance: Any) -> None:
    """400 for the governance of one binding (`family`: `model` or `skill`)
    the group may not hold: a structure the gateway does not read, or a
    policy looser than the group's effective one (discarded by the
    restrictive merge, so it must not be stored)."""
    if family == "model":
        is_valid, error_message = validate_llm_governance(governance)
        if not is_valid:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid LLM governance: {error_message}")
        _reject_item_governance_above_group(
            governance, group.get_effective_llm_governance() or None, 'llm_global_governance', 'per-model',
        )
    elif family == "skill":
        is_valid, error_message = validate_skill_governance(governance)
        if not is_valid:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=f"Invalid skill governance: {error_message}")
        _reject_item_governance_above_group(
            governance, group.get_effective_skill_governance() or None, 'skill_global_governance', 'per-skill',
        )
    else:
        raise ValueError(f"not a governed binding family: {family!r}")


def check_capability_filters(db: Session, group: ResourceGroup, config_id: Optional[str], capabilities: Any, *,
                             ancestor_filters: Optional[Callable[[ResourceGroup], Optional[Iterable[Tuple[str, str, str]]]]] = None,
                             ) -> None:
    """422 for a capability type or access the gateway does not know; 400
    for an access looser than an ancestor group's for the same capability
    of the same server configuration. `capabilities` are `MCPCapabilityInfo`s.

    `ancestor_filters` answers an ancestor's filters of the configuration,
    `(capability_type, capability_name, access)`, when they are not the
    stored ones (configuration as code: an ancestor the same documents
    create or change, checked before its write); None for an ancestor reads
    the stored ones. `config_id` is None for a configuration not stored yet
    (no stored filter names it)."""
    valid_types = {"tool", "resource", "prompt", "resource_template"}
    for cap in capabilities:
        if cap.capability_type not in valid_types:
            raise HTTPException(
                status_code=422,
                detail=f"Invalid capability_type '{cap.capability_type}'. Must be one of: {', '.join(valid_types)}"
            )
    valid_access = {'enabled', 'approval_required', 'disabled'}
    for cap in capabilities:
        if cap.access not in valid_access:
            raise HTTPException(
                status_code=422,
                detail=f"Invalid access value '{cap.access}'. Must be one of: {', '.join(valid_access)}"
            )
    # Check inherited restrictive access — cannot relax parent's access level
    # Strictness: enabled(0) < approval_required(1) < disabled(2);
    # an access the gateway does not know reads as disabled.
    inherited_access_map = {}  # (cap_type, cap_name) → most restrictive access from ancestors
    for ancestor in group.get_ancestors():
        stated = ancestor_filters(ancestor) if ancestor_filters is not None else None
        if stated is not None:
            ancestor_rows = list(stated)
        elif config_id is None:
            ancestor_rows = []
        else:
            ancestor_rows = [(r.capability_type, r.capability_name, r.access) for r in db.execute(
                resource_group_mcp_capabilities.select().where(
                    resource_group_mcp_capabilities.c.resource_group_id == ancestor.id,
                    resource_group_mcp_capabilities.c.server_config_id == config_id,
                )
            ).fetchall()]
        for cap_type, cap_name, access in ancestor_rows:
            key = (cap_type, cap_name)
            if key in inherited_access_map:
                # Keep the most restrictive
                if _MCP_ACCESS_STRICTNESS.rank(access) > _MCP_ACCESS_STRICTNESS.rank(inherited_access_map[key]):
                    inherited_access_map[key] = access
            else:
                inherited_access_map[key] = access

    violations = []
    for cap in capabilities:
        key = (cap.capability_type, cap.capability_name)
        if key in inherited_access_map:
            parent_access = inherited_access_map[key]
            if _MCP_ACCESS_STRICTNESS.rank(cap.access) < _MCP_ACCESS_STRICTNESS.rank(parent_access):
                violations.append(
                    f"{cap.capability_type}:{cap.capability_name} "
                    f"(tried '{cap.access}', parent requires '{parent_access}')"
                )
    if violations:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Cannot set access less restrictive than parent group: {', '.join(violations)}"
        )


def check_create(db: Session, tenant_id: str, group_data: Any) -> Optional[List[str]]:
    """The save-time checks of a create, without writing: the parent, the
    gated lifecycle stage of an AI System, the MCP limits, the intended
    client systems and the name. Raises `HTTPException` for what a create
    would refuse; answers the intended client systems as a create stores
    them (sorted, de-duplicated)."""
    # An AI System's lifecycle stage is gated.
    # PATCH already refuses to move it (see update_resource_group);
    # without this, POST was the back door: a system could be born
    # `active` with no contract, no approver and no replay, and the
    # fleet board would report it as governed. Every system starts
    # at `proposed`; the lifecycle endpoint moves it from there.
    # Other group types keep `lifecycle_stage` as documentation.
    if (
        group_data.group_type == GroupType.AI_SYSTEM
        and group_data.lifecycle_stage not in (None, LIFECYCLE_PROPOSED)
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                "An AI System's lifecycle stage is gated on evidence. "
                f"Create it as '{LIFECYCLE_PROPOSED}' (or omit "
                "lifecycle_stage), then use "
                "POST /v1/admin/ai-systems/{id}/lifecycle, which "
                "reports what each transition requires and what is "
                "missing."
            ),
        )

    _require_readable_mcp_limits(group_data.mcp_global_limits)

    # Intended client systems must be AI Systems in this
    # tenant. Normalised (sorted, de-duplicated) so the contract
    # closure hashes a set, not the order it was ticked in.
    clients = _validated_client_systems(db, tenant_id, None, group_data.intended_client_systems)

    if group_data.parent_group_id and db.query(ResourceGroup.id).filter(
        ResourceGroup.id == group_data.parent_group_id, ResourceGroup.tenant_id == tenant_id,
    ).first() is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Parent group '{group_data.parent_group_id}' not found",
        )

    # A group's name is its natural key: unique in the tenant (the
    # configuration documents name groups by it).
    refuse_taken_name(db, tenant_id, group_data.name)

    return clients


def create(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group_data: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Create a resource group (`POST /resource-groups`); returns the new row."""
    admin_tenant_id = tenant_id
    admin_id = admin.id
    # Verify parent group exists if specified
    if group_data.parent_group_id:
        parent_group = db.query(ResourceGroup).filter(
            ResourceGroup.id == group_data.parent_group_id,
            ResourceGroup.tenant_id == admin_tenant_id
        ).first()

        if not parent_group:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Parent group '{group_data.parent_group_id}' not found"
            )

        # Calculate hierarchy info
        hierarchy_level = parent_group.hierarchy_level + 1
        if parent_group.hierarchy_path:
            hierarchy_path = f"{parent_group.hierarchy_path}/{group_data.name}"
        else:
            hierarchy_path = f"{parent_group.name}/{group_data.name}"
    else:
        hierarchy_level = 0
        hierarchy_path = group_data.name

    group_data.intended_client_systems = check_create(db, admin_tenant_id, group_data)

    # Create new group
    new_group = ResourceGroup(
        id=f"group-{ULID()}",
        tenant_id=admin_tenant_id,
        name=group_data.name,
        display_name=group_data.display_name,
        description=group_data.description,
        group_type=group_data.group_type or GroupType.CUSTOM,
        # The request model has already defaulted this
        # to 'agent' for AI Systems and rejected it for anything else.
        system_kind=group_data.system_kind.value if group_data.system_kind else None,
        # A new AI System starts with the editable
        # starter outcome catalogue (task_completed /
        # nothing_to_do), approved with its first contract.
        declared_outcomes=(
            starter_catalogue()
            if group_data.group_type == GroupType.AI_SYSTEM
            else None
        ),
        parent_group_id=group_data.parent_group_id,
        hierarchy_level=hierarchy_level,
        hierarchy_path=hierarchy_path,
        icon=group_data.icon,
        color=group_data.color,
        # Governance / ownership (AI-System attributes on the RG)
        owner=group_data.owner,
        intended_use=group_data.intended_use,
        intended_client_labels=group_data.intended_client_labels,
        intended_client_systems=group_data.intended_client_systems,
        enforce_accepted_callers=bool(group_data.enforce_accepted_callers),
        lifecycle_stage=group_data.lifecycle_stage,
        autonomy_level=group_data.autonomy_level,
        **({'version': group_data.version} if group_data.version else {}),
        llm_global_limits=group_data.llm_global_limits,
        mcp_global_limits=group_data.mcp_global_limits,
        # Compliance posture is set at
        # group creation when the operator already knows
        # this group will host (say) a high-risk EU AI Act
        # application. Otherwise it stays null and is set
        # later via the Governance → Compliance sub-tab.
        eu_ai_act_risk_tier=group_data.eu_ai_act_risk_tier,
        eu_ai_act_role=group_data.eu_ai_act_role,
        phi_resource=group_data.phi_resource,
        sensitive_data=bool(group_data.sensitive_data),
        is_active=group_data.is_active,
        inherit_resources=group_data.inherit_resources,
        created_by=admin_id,
        updated_by=admin_id
    )

    db.add(new_group)
    flush_names(db)

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, new_group.id, action="create"))

    logger.info("Resource group created", context={
        "group_id": new_group.id,
        "group_name": new_group.name,
        "group_type": new_group.group_type.value if new_group.group_type else None,
        "tenant_id": admin_tenant_id,
        "admin_id": admin_id
    })

    # Audit log
    audit.log(
        action="resource_group_create",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=new_group.id,
        details={
            "group_id": new_group.id,
            "group_name": new_group.name,
            "group_type": new_group.group_type.value if new_group.group_type else None,
            "parent_group_id": new_group.parent_group_id
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    return new_group



def update(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    group_data: Any,
    audit: Any,
    logger: BrutorLogger,
    *,
    dry_run: bool = False,
) -> Any:
    """Update a resource group (`PATCH /resource-groups/{id}`); returns the
    PATCH's answer, a `ResourceGroupResponse` (with `identity_floor_change`).

    `dry_run`: every check and write of the update in a savepoint that is
    rolled back, so nothing is written, audited, notified or raised; returns
    an `IdentityFloorPreview` (what the update would do to the credential
    floor of AI Systems in production). Safe inside a larger transaction."""
    if not dry_run:
        return _update(request, db, admin, admin_type, tenant_id, group, group_data, audit, logger)
    savepoint = db.begin_nested()
    try:
        return _update(request, db, admin, admin_type, tenant_id, group, group_data, audit, logger, dry_run=True)
    finally:
        if savepoint.is_active:
            savepoint.rollback()


def check_update(db: Session, tenant_id: str, group: ResourceGroup, group_data: Any, admin: Any = None) -> Any:
    """The save-time checks of an update, without writing: the update run
    as a dry run (`update(dry_run=True)`). Raises `HTTPException` for what
    the update would refuse; answers the `IdentityFloorPreview`."""
    from types import SimpleNamespace

    actor = admin if admin is not None else SimpleNamespace(id=None, username=None)
    return update(None, db, actor, None, tenant_id, group, group_data, None, None, dry_run=True)


def _update(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    group_data: Any,
    audit: Any,
    logger: BrutorLogger,
    *,
    dry_run: bool = False,
) -> Any:
    """The update itself (`update`)."""
    admin_tenant_id = tenant_id
    group_id = group.id
    admin_id = admin.id
    # The credential floor of every group the update can move, as it
    # stands before it.
    floor_before = identity_floor_change.snapshot(db, admin_tenant_id, [group.id])

    # Track changes for audit
    changes = {}

    # Update fields if provided
    if group_data.name is not None and group_data.name != group.name:
        refuse_taken_name(db, admin_tenant_id, group_data.name, excluding=group.id)
        changes['name'] = {'old': group.name, 'new': group_data.name}
        group.name = group_data.name

        # Update hierarchy path if name changed
        if group.parent_group_id:
            parent = db.query(ResourceGroup).get(group.parent_group_id)
            if parent.hierarchy_path:
                group.hierarchy_path = f"{parent.hierarchy_path}/{group.name}"
            else:
                group.hierarchy_path = f"{parent.name}/{group.name}"
        else:
            group.hierarchy_path = group.name

        # Cascade: update all descendants' hierarchy_paths
        _update_descendant_paths(group, db)

    if group_data.display_name is not None:
        changes['display_name'] = {'old': group.display_name, 'new': group_data.display_name}
        group.display_name = group_data.display_name

    if group_data.description is not None:
        group.description = group_data.description

    if group_data.group_type is not None:
        changes['group_type'] = {
            'old': group.group_type.value if group.group_type else None,
            'new': group_data.group_type.value
        }
        group.group_type = group_data.group_type

    if group_data.icon is not None:
        group.icon = group_data.icon

    if group_data.color is not None:
        group.color = group_data.color

    if group_data.llm_global_limits is not None:
        changes['llm_global_limits_updated'] = True
        group.llm_global_limits = group_data.llm_global_limits

    if group_data.mcp_global_limits is not None:
        _require_readable_mcp_limits(group_data.mcp_global_limits)
        changes['mcp_global_limits_updated'] = True
        group.mcp_global_limits = group_data.mcp_global_limits

    if group_data.is_active is not None:
        changes['is_active'] = {'old': group.is_active, 'new': group_data.is_active}
        group.is_active = group_data.is_active

    if group_data.inherit_resources is not None:
        changes['inherit_resources'] = {'old': group.inherit_resources, 'new': group_data.inherit_resources}
        group.inherit_resources = group_data.inherit_resources

    if group_data.skill_global_governance is not None:
        ok, err = validate_skill_governance(group_data.skill_global_governance)
        if not ok:
            raise HTTPException(status_code=400, detail=f"Invalid skill_global_governance: {err}")
        changes['skill_global_governance'] = {'old': group.skill_global_governance, 'new': group_data.skill_global_governance}
        group.skill_global_governance = group_data.skill_global_governance

    # Compliance posture. Use
    # `model_fields_set` so an explicit `null` is preserved
    # (the operator clearing the tier or PHI flag must reach
    # the DB, not be filtered out by the not-None check).
    if 'eu_ai_act_risk_tier' in group_data.model_fields_set:
        changes['eu_ai_act_risk_tier'] = {
            'old': group.eu_ai_act_risk_tier,
            'new': group_data.eu_ai_act_risk_tier,
        }
        group.eu_ai_act_risk_tier = group_data.eu_ai_act_risk_tier
    if 'eu_ai_act_role' in group_data.model_fields_set:
        changes['eu_ai_act_role'] = {
            'old': group.eu_ai_act_role,
            'new': group_data.eu_ai_act_role,
        }
        group.eu_ai_act_role = group_data.eu_ai_act_role
    if 'phi_resource' in group_data.model_fields_set:
        changes['phi_resource'] = {
            'old': group.phi_resource,
            'new': group_data.phi_resource,
        }
        group.phi_resource = group_data.phi_resource
    if 'sensitive_data' in group_data.model_fields_set:
        # NOT NULL column: an explicit null clears the flag.
        new_sensitive = bool(group_data.sensitive_data)
        changes['sensitive_data'] = {
            'old': bool(group.sensitive_data),
            'new': new_sensitive,
        }
        group.sensitive_data = new_sensitive

    # An AI System's lifecycle stage is gated.
    #
    # Without this, the gate is decorative: the evidence requirements
    # live on POST /v1/admin/ai-systems/{id}/lifecycle, and a plain
    # PATCH here would set the same column with no contract, no
    # approver and no check for widened permissions. An ungated path
    # to a governed field is worse than no gate at all, because the
    # fleet board would still report the system as approved.
    #
    # For every other group type `lifecycle_stage` is documentation
    # and stays freely editable.
    if (
        'lifecycle_stage' in group_data.model_fields_set
        and group.group_type == GroupType.AI_SYSTEM
        and group_data.lifecycle_stage != group.lifecycle_stage
    ):
        raise HTTPException(
            status_code=409,
            detail=(
                "An AI System's lifecycle stage is gated on evidence. "
                f"Use POST /v1/admin/ai-systems/{group.id}/lifecycle, "
                "which reports what each transition requires and what "
                "is missing."
            ),
        )

    # Governance / ownership (AI-System attributes on the RG).
    # Use `model_fields_set` so an explicit null clears the field.
    # Binding the replay suite the promotion gate
    # consults. Validated rather than trusted: a dangling id would
    # make the gate refuse every promotion with "suite no longer
    # exists", which is a confusing way to learn about a typo.
    if 'replay_suite_id' in group_data.model_fields_set:
        _suite_id = group_data.replay_suite_id
        if _suite_id:
            from app.database.models.ai_system_replay import (
                AISystemReplaySuite,
            )
            _suite = (
                db.query(AISystemReplaySuite)
                .filter(
                    AISystemReplaySuite.id == _suite_id,
                    AISystemReplaySuite.tenant_id == group.tenant_id,
                )
                .first()
            )
            if _suite is None:
                raise HTTPException(
                    status_code=422,
                    detail=f"Replay suite {_suite_id!r} not found",
                )
            if _suite.ai_system_id != group.id:
                raise HTTPException(
                    status_code=422,
                    detail=(
                        f"Replay suite {_suite.name!r} was built from "
                        f"{_suite.ai_system_id}'s traffic and cannot "
                        f"gate {group.id} — its cases are another "
                        "system's runs."
                    ),
                )

    # Estate rollup exclusion. Server stamps who and when: an
    # exclusion is an attestation, and an attestation names its author.
    if 'rollup_exclusion' in group_data.model_fields_set:
        _excl = group_data.rollup_exclusion
        _new_excl = None
        if _excl is not None:
            _new_excl = {
                "reason": _excl.reason,
                "note": _excl.note,
                "expires_at": _excl.expires_at.isoformat() if _excl.expires_at else None,
                "by": str(admin.id),
                "at": datetime.now(timezone.utc).isoformat(),
            }
        changes['rollup_exclusion'] = {'old': group.rollup_exclusion, 'new': _new_excl}
        group.rollup_exclusion = _new_excl

    if 'intended_client_systems' in group_data.model_fields_set:
        group_data.intended_client_systems = _validated_client_systems(
            db, admin_tenant_id, group.id, group_data.intended_client_systems
        )

    for _gov_field in (
        'owner', 'intended_use', 'intended_client_labels',
        'intended_client_systems', 'lifecycle_stage',
        'autonomy_level', 'version', 'replay_suite_id',
    ):
        if _gov_field in group_data.model_fields_set:
            changes[_gov_field] = {
                'old': getattr(group, _gov_field),
                'new': getattr(group_data, _gov_field),
            }
            setattr(group, _gov_field, getattr(group_data, _gov_field))

    # Accepted-caller enforcement is a property of a
    # SERVICE, and only an AI System is called as one. Checked against
    # the MERGED group type (a PATCH may carry only this field).
    if 'enforce_accepted_callers' in group_data.model_fields_set:
        _enforce = bool(group_data.enforce_accepted_callers)
        if _enforce and group.group_type != GroupType.AI_SYSTEM:
            raise HTTPException(
                status_code=422,
                detail=(
                    "enforce_accepted_callers is only valid on an AI System "
                    f"(this group is {getattr(group.group_type, 'value', group.group_type)!r})"
                ),
            )
        if bool(group.enforce_accepted_callers) != _enforce:
            changes['enforce_accepted_callers'] = {
                'old': bool(group.enforce_accepted_callers), 'new': _enforce,
            }
            group.enforce_accepted_callers = _enforce

    # Whether this system's basis deviations as a delegate count in
    # its own health. A health setting, not a promise: no contract
    # version; audited with before and after; the health is scored
    # again under the new setting below, so the stored verdict
    # always says what it was scored under.
    _rescore_health = False
    if 'delegate_basis_health' in group_data.model_fields_set:
        _on = bool(group_data.delegate_basis_health)
        if _on and group.group_type != GroupType.AI_SYSTEM:
            raise HTTPException(
                status_code=422,
                detail=(
                    "delegate_basis_health is only valid on an AI System "
                    f"(this group is {getattr(group.group_type, 'value', group.group_type)!r})"
                ),
            )
        if bool(group.delegate_basis_health) != _on:
            changes['delegate_basis_health'] = {
                'old': bool(group.delegate_basis_health), 'new': _on,
            }
            group.delegate_basis_health = _on
            _rescore_health = True

    # Refusing undeclared skill versions is a promise of the
    # AI System's contract: only an AI System has one.
    if 'enforce_declared_skills' in group_data.model_fields_set:
        _enforce_skills = bool(group_data.enforce_declared_skills)
        if _enforce_skills and group.group_type != GroupType.AI_SYSTEM:
            raise HTTPException(
                status_code=422,
                detail=(
                    "enforce_declared_skills is only valid on an AI System "
                    f"(this group is {getattr(group.group_type, 'value', group.group_type)!r})"
                ),
            )
        if bool(group.enforce_declared_skills) != _enforce_skills:
            changes['enforce_declared_skills'] = {
                'old': bool(group.enforce_declared_skills), 'new': _enforce_skills,
            }
            group.enforce_declared_skills = _enforce_skills

    # AI System kind. Applied after group_type above so
    # the coupling check below sees the merged state.
    if 'system_kind' in group_data.model_fields_set:
        _new_kind = (
            group_data.system_kind.value if group_data.system_kind else None
        )
        changes['system_kind'] = {'old': group.system_kind, 'new': _new_kind}
        group.system_kind = _new_kind

    # A run's idle window and how long a dispatched A2A step waits
    # for its task's terminal state: per AI System, an explicit null
    # restores the platform default.
    for _run_field in ('run_idle_timeout_seconds', 'a2a_pending_timeout_seconds'):
        if _run_field in group_data.model_fields_set:
            _new = getattr(group_data, _run_field)
            if getattr(group, _run_field) != _new:
                changes[_run_field] = {'old': getattr(group, _run_field), 'new': _new}
                setattr(group, _run_field, _new)

    # A PATCH can break the group_type/system_kind coupling in ways
    # neither request model can see on its own, because an omitted
    # field means "leave unchanged" and only the merged object knows
    # the result. Reconcile it here so the model's flush hook never
    # has to raise (which would surface as a 500).
    if 'group_type' in group_data.model_fields_set or 'system_kind' in group_data.model_fields_set:
        _is_ai_system = group.group_type == GroupType.AI_SYSTEM
        if _is_ai_system and not group.system_kind:
            # Promoted to AI System with no kind stated — default it,
            # consistent with create and the flush hook.
            group.system_kind = DEFAULT_SYSTEM_KIND
            changes['system_kind'] = {'old': None, 'new': DEFAULT_SYSTEM_KIND}
        elif not _is_ai_system and group.system_kind:
            # Demoted away from AI System. The stored kind is now
            # definitionally meaningless, so clear it rather than 422
            # the operator for not having sent `system_kind: null`
            # alongside the demotion. Audited via `changes`, and the
            # genuinely wrong case — a kind supplied *together with* a
            # non-AI-System group_type — is already a 422 from the
            # request model before we reach here.
            changes['system_kind'] = {'old': group.system_kind, 'new': None}
            group.system_kind = None
        if not _is_ai_system and group.enforce_accepted_callers:
            # Demoted away from AI System: nothing calls it as a
            # service any more, so the enforcement flag goes with it
            # (audited), like system_kind above.
            changes['enforce_accepted_callers'] = {'old': True, 'new': False}
            group.enforce_accepted_callers = False

        # Backstop: any combination the two branches above failed to
        # normalise is a bug, and 422 beats a 500 from the flush hook.
        _ok, _err = group.validate_system_kind()
        if not _ok:
            raise HTTPException(status_code=422, detail=_err)

    if group_data.a2a_global_limits is not None:
        # Empty dict is a valid "clear the limits" signal; both
        # None (not supplied) and {} need to round-trip cleanly.
        from app.database.models.resource_group import validate_a2a_limits
        ok, err = validate_a2a_limits(group_data.a2a_global_limits)
        if not ok:
            raise HTTPException(status_code=400, detail=f"Invalid a2a_global_limits: {err}")
        changes['a2a_global_limits_updated'] = True
        group.a2a_global_limits = group_data.a2a_global_limits or None

    if group_data.a2a_global_governance is not None:
        from app.database.models.resource_group import validate_a2a_governance
        ok, err = validate_a2a_governance(group_data.a2a_global_governance)
        if not ok:
            raise HTTPException(status_code=400, detail=f"Invalid a2a_global_governance: {err}")
        changes['a2a_global_governance_updated'] = True
        group.a2a_global_governance = group_data.a2a_global_governance or None

    # Handle parent change
    if group_data.parent_group_id is not None:
        if group_data.parent_group_id != group.parent_group_id:
            # Verify new parent exists
            if group_data.parent_group_id:
                new_parent = db.query(ResourceGroup).filter(
                    ResourceGroup.id == group_data.parent_group_id,
                    ResourceGroup.tenant_id == admin_tenant_id
                ).first()

                if not new_parent:
                    raise HTTPException(
                        status_code=status.HTTP_404_NOT_FOUND,
                        detail=f"Parent group '{group_data.parent_group_id}' not found"
                    )

                # Check for circular reference
                if new_parent.id == group.id or group in new_parent.get_ancestors():
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Cannot create circular group hierarchy"
                    )

                group.hierarchy_level = new_parent.hierarchy_level + 1
                if new_parent.hierarchy_path:
                    group.hierarchy_path = f"{new_parent.hierarchy_path}/{group.name}"
                else:
                    group.hierarchy_path = f"{new_parent.name}/{group.name}"
            else:
                # Moving to root
                group.hierarchy_level = 0
                group.hierarchy_path = group.name

            changes['parent_group_id'] = {
                'old': group.parent_group_id,
                'new': group_data.parent_group_id
            }
            group.parent_group_id = group_data.parent_group_id

            # Cascade: update all descendants' hierarchy_paths
            _update_descendant_paths(group, db)

    group.updated_by = admin_id
    flush_names(db)

    # What the update did to the credential floor of AI Systems in
    # production: computed the same way for a dry run, which then
    # rolls back and answers with it alone.
    floor_changes = identity_floor_change.changes(
        db, admin_tenant_id, floor_before, identity_floor_change.snapshot(db, admin_tenant_id, [group.id])
    )
    if dry_run:
        # The caller's savepoint is rolled back (`update`).
        return IdentityFloorPreview(identity_floor_change=floor_changes)
    identity_floor_change.raise_findings(
        db, admin_tenant_id, floor_changes, cause=f"resource group {group_id} was changed"
    )

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    logger.info("Resource group updated", context={
        "group_id": group_id,
        "changes": changes,
        "tenant_id": admin_tenant_id,
        "admin_id": admin_id
    })

    audit.log(
        action="resource_group_update",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group_id,
        details={
            "group_id": group_id,
            "group_name": group.name,
            "changes": changes,
            "identity_floor_change": floor_changes,
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    if _rescore_health:
        # In a savepoint: a health computation that fails leaves the
        # setting saved and the stored verdict to the next sweep.
        from app.services.ai_system_assurance import upsert_health

        try:
            with db.begin_nested():
                upsert_health(db, group)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Health not rescored after a delegate_basis_health change", context={
                "group_id": group_id, "error": str(exc),
            })

    # Invalidate enforcer cache so new limits take effect immediately

    # include_limits=True so the response echoes the just-saved
    # limits/governance (incl. a2a/media) — otherwise the admin UI's
    # form reload showed null and the edit appeared to vanish.
    return ResourceGroupResponse(
        **group.to_dict(include_limits=True),
        identity_floor_change=floor_changes,
    )



def delete(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Delete a resource group (cascades to children and memberships)."""
    admin_tenant_id = tenant_id
    group_id = group.id
    admin_id = admin.id
    # Prevent deletion of system groups (e.g. Default)
    if getattr(group, 'is_system', False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Cannot delete system resource group '{group.name}'. "
                   f"System groups are managed by the platform."
        )

    group_name = group.name
    child_count = len(list(group.children))
    member_count = group.members.count()

    db.delete(group)
    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="delete"))

    logger.info("Resource group deleted", context={
        "group_id": group_id,
        "group_name": group_name,
        "child_count": child_count,
        "member_count": member_count,
        "tenant_id": admin_tenant_id,
        "admin_id": admin_id
    })

    audit.log(
        action="resource_group_delete",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group_id,
        details={
            "group_id": group_id,
            "group_name": group_name,
            "child_count": child_count,
            "member_count": member_count
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    return None



def refuse_derived(row: Any, group: ResourceGroup, verb: str) -> None:
    """409 `derived_binding` for a binding the group has through a routing
    group it binds (`app/services/routing_group_bindings.py`): it is not
    unbound, nor given its own limits, governance or visibility, on its own."""
    via = getattr(row, "bound_via_routing_group_id", None) if row is not None else None
    if via is None:
        return
    from app.core.refusal import Refusal

    raise Refusal(409, "derived_binding",
                  f"The model is bound to group '{group.name}' through routing group '{via}', which the group binds: "
                  f"it is not {verb} on its own. Bind the model directly, or unbind the routing group.",
                  routing_group_id=via)


def add_model(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    body: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Bind an LLM model to the group; returns the endpoint's answer."""
    admin_tenant_id = tenant_id
    group_id = group.id
    # Verify model exists
    model = db.query(LLModel).filter(
        LLModel.id == body.llm_model_id,
        LLModel.tenant_id == admin_tenant_id
    ).first()

    if not model:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"LLM model '{body.llm_model_id}' not found"
        )

    # Check for existing association
    existing = db.execute(
        resource_group_llm_models.select().where(
            resource_group_llm_models.c.resource_group_id == group_id,
            resource_group_llm_models.c.llm_model_id == body.llm_model_id
        )
    ).first()

    if existing and existing.bound_via_routing_group_id is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Model '{model.name}' is already assigned to group '{group.name}'"
        )

    # Portal visibility default: one rule with a change preview's
    # binding (app/services/model_binding_defaults.py).
    from app.services import routing_group_bindings
    from app.services.model_binding_defaults import portal_visible_for

    portal_visible = portal_visible_for(
        db, group, model, getattr(body, "portal_visible", None)
    )

    if existing:
        # Bound so far through a routing group the group binds: the row
        # becomes the direct binding (it stays when the routing group goes).
        db.execute(
            resource_group_llm_models.update().where(
                resource_group_llm_models.c.resource_group_id == group_id,
                resource_group_llm_models.c.llm_model_id == body.llm_model_id,
            ).values(bound_via_routing_group_id=None, created_by=str(admin.id), portal_visible=portal_visible)
        )
    else:
        db.execute(
            resource_group_llm_models.insert().values(
                resource_group_id=group_id,
                llm_model_id=body.llm_model_id,
                created_by=str(admin.id),
                portal_visible=portal_visible,
            )
        )
    db.flush()
    # A routing group's virtual model brings its members.
    routing_group_bindings.sync(db, admin_tenant_id, request=request, actor=str(admin.id))

    block_on(invalidate_proxy_cache(request, "model", admin_tenant_id, body.llm_model_id, action="update"))
    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    logger.info("LLM model added to group", context={
        "group_id": group_id,
        "group_name": group.name,
        "model_id": body.llm_model_id,
        "model_name": model.name,
        "tenant_id": admin_tenant_id
    })

    audit.log(
        action="resource_group_add_llm_model",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type="resource_group",
        resource_id=group_id,
        details={
            "group_id": group_id,
            "group_name": group.name,
            "model_id": body.llm_model_id,
            "model_name": model.name
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    return {"status": "added", "group_id": group_id, "llm_model_id": body.llm_model_id}



def remove_model(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    model_id: str,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Unbind an LLM model from the group."""
    admin_tenant_id = tenant_id
    group_id = group.id
    # Find the association
    existing = db.execute(
        resource_group_llm_models.select().where(
            resource_group_llm_models.c.resource_group_id == group_id,
            resource_group_llm_models.c.llm_model_id == model_id
        )
    ).first()

    if not existing:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Model '{model_id}' is not directly assigned to group '{group.name}'"
        )
    refuse_derived(existing, group, "unbound")

    # Delete the association
    db.execute(
        resource_group_llm_models.delete().where(
            resource_group_llm_models.c.resource_group_id == group_id,
            resource_group_llm_models.c.llm_model_id == model_id
        )
    )
    db.flush()
    # A virtual model takes the members it brought; a member a bound
    # routing group still has is bound through it again.
    from app.services import routing_group_bindings

    routing_group_bindings.sync(db, admin_tenant_id, request=request, actor=str(admin.id))

    block_on(invalidate_proxy_cache(request, "model", admin_tenant_id, model_id, action="update"))
    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    logger.info("LLM model removed from group", context={
        "group_id": group_id,
        "group_name": group.name,
        "model_id": model_id,
        "tenant_id": admin_tenant_id
    })

    audit.log(
        action="resource_group_remove_llm_model",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type="resource_group",
        resource_id=group_id,
        details={
            "group_id": group_id,
            "group_name": group.name,
            "model_id": model_id
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    return None



def set_capability_filters(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    config_id: str,
    body: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Replace the group's capability filters of a server config; returns the `MCPCapabilityFilterResponse`."""
    admin_tenant_id = tenant_id
    group_id = group.id
    config = db.query(ServerConfig).filter(
        ServerConfig.id == config_id,
        ServerConfig.tenant_id == admin_tenant_id
    ).first()
    if not config:
        raise HTTPException(status_code=404, detail=f"Server config '{config_id}' not found")

    # Verify group has this server config assigned (direct or inherited)
    effective_configs = group.get_effective_server_configs()
    if not any(c.id == config_id for c in effective_configs):
        raise HTTPException(
            status_code=404,
            detail=f"Server config '{config.name}' is not accessible by group '{group.name}'"
        )

    check_capability_filters(db, group, config_id, body.capabilities)

    # Delete all existing filters for this group+server
    db.execute(
        resource_group_mcp_capabilities.delete().where(
            resource_group_mcp_capabilities.c.resource_group_id == group_id,
            resource_group_mcp_capabilities.c.server_config_id == config_id
        )
    )

    # Insert new filters
    now = datetime.now(timezone.utc)
    for cap in body.capabilities:
        db.execute(
            resource_group_mcp_capabilities.insert().values(
                tenant_id=admin_tenant_id,
                resource_group_id=group_id,
                server_config_id=config_id,
                capability_type=cap.capability_type,
                capability_name=cap.capability_name,
                access=cap.access,
                approval_timeout_seconds=cap.approval_timeout_seconds,
                created_at=now,
                updated_at=now,
                created_by=str(admin.id)
            )
        )

    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    logger.info("MCP capability filters updated", context={
        "group_id": group_id,
        "group_name": group.name,
        "server_config_id": config_id,
        "server_name": config.name,
        "capability_count": len(body.capabilities),
        "tenant_id": admin_tenant_id
    })

    audit.log(
        action="resource_group_update_mcp_capabilities",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type="resource_group",
        resource_id=group_id,
        details={
            "group_id": group_id,
            "group_name": group.name,
            "server_config_id": config_id,
            "server_name": config.name,
            "capability_count": len(body.capabilities),
            "enabled_count": sum(1 for c in body.capabilities if c.access == 'enabled'),
            "approval_required_count": sum(1 for c in body.capabilities if c.access == 'approval_required'),
            "disabled_count": sum(1 for c in body.capabilities if c.access == 'disabled')
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    # Return updated state
    capabilities = [
        MCPCapabilityInfo(
            capability_type=cap.capability_type,
            capability_name=cap.capability_name,
            access=cap.access,
            approval_timeout_seconds=cap.approval_timeout_seconds,
        )
        for cap in body.capabilities
    ]

    return MCPCapabilityFilterResponse(
        group_id=group.id,
        group_name=group.name,
        server_config_id=config.id,
        server_config_name=config.name,
        capabilities=capabilities,
        total=len(capabilities),
        has_filters=len(capabilities) > 0
    )



def clear_capability_filters(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    config_id: str,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Clear the group's capability filters of a server config."""
    admin_tenant_id = tenant_id
    group_id = group.id
    result = db.execute(
        resource_group_mcp_capabilities.delete().where(
            resource_group_mcp_capabilities.c.resource_group_id == group_id,
            resource_group_mcp_capabilities.c.server_config_id == config_id
        )
    )
    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    logger.info("MCP capability filters cleared", context={
        "group_id": group_id,
        "group_name": group.name,
        "config_id": config_id,
        "deleted_count": result.rowcount,
        "tenant_id": admin_tenant_id
    })

    audit.log(
        action="resource_group_clear_mcp_capabilities",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type="resource_group",
        resource_id=group_id,
        details={
            "group_id": group_id,
            "group_name": group.name,
            "config_id": config_id,
            "deleted_count": result.rowcount
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    return None



def set_llm_global_limits(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    limits_data: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Set the group's LLM limits (budgets included); returns the `LLMGlobalLimitsResponse`."""
    admin_tenant_id = tenant_id
    group_id = group.id
    check_global_limits(db, group, 'llm_global_limits', limits_data.llm_global_limits)

    old_limits = group.llm_global_limits
    group.llm_global_limits = limits_data.llm_global_limits
    group.updated_by = admin.id

    db.flush()
    db.refresh(group)

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_update_llm_global_limits",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={
            "group_name": group.name,
            "old_limits": old_limits,
            "new_limits": group.llm_global_limits
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )


    return LLMGlobalLimitsResponse(
        group_id=group.id,
        group_name=group.name,
        llm_global_limits=group.llm_global_limits,
        effective_llm_limits=group.get_effective_llm_limits() or None,
        inherited_llm_limits=_compute_inherited_limits(group, 'llm_global_limits'),
        capacity=_compute_capacity_info(group, 'llm_global_limits', db),
    )



def set_mcp_global_limits(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    limits_data: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Set the group's MCP limits; returns the `MCPGlobalLimitsResponse`."""
    admin_tenant_id = tenant_id
    group_id = group.id
    check_global_limits(db, group, 'mcp_global_limits', limits_data.mcp_global_limits)

    old_limits = group.mcp_global_limits
    group.mcp_global_limits = limits_data.mcp_global_limits
    group.updated_by = admin.id

    db.flush()
    db.refresh(group)

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_update_mcp_global_limits",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={
            "group_name": group.name,
            "old_limits": old_limits,
            "new_limits": group.mcp_global_limits
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )


    return MCPGlobalLimitsResponse(
        group_id=group.id,
        group_name=group.name,
        mcp_global_limits=group.mcp_global_limits,
        effective_mcp_limits=group.get_effective_mcp_limits() or None,
        inherited_mcp_limits=_compute_inherited_limits(group, 'mcp_global_limits'),
        capacity=_compute_capacity_info(group, 'mcp_global_limits', db),
    )



def set_skill_global_limits(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    limits_data: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Set the group's skill limits; returns the `SkillGlobalLimitsResponse`."""
    admin_tenant_id = tenant_id
    group_id = group.id
    check_global_limits(db, group, 'skill_global_limits', limits_data.skill_global_limits)

    old_limits = group.skill_global_limits
    group.skill_global_limits = limits_data.skill_global_limits
    group.updated_by = admin.id

    db.flush()
    db.refresh(group)

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_update_skill_global_limits",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={
            "group_name": group.name,
            "old_limits": old_limits,
            "new_limits": group.skill_global_limits
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )


    return SkillGlobalLimitsResponse(
        group_id=group.id,
        group_name=group.name,
        skill_global_limits=group.skill_global_limits,
        effective_skill_limits=group.get_effective_skill_limits() or None,
        inherited_skill_limits=_compute_inherited_limits(group, 'skill_global_limits'),
        capacity=_compute_capacity_info(group, 'skill_global_limits', db),
    )



def set_llm_global_governance(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    governance_data: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Set the group's LLM governance; returns the `LLMGlobalGovernanceResponse`."""
    admin_tenant_id = tenant_id
    group_id = group.id
    check_global_governance(group, 'llm_global_governance', governance_data.governance)

    old_governance = group.llm_global_governance
    group.llm_global_governance = governance_data.governance
    group.updated_by = admin.id

    db.flush()
    db.refresh(group)

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_update_llm_global_governance",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={
            "group_name": group.name,
            "old_governance": old_governance,
            "new_governance": group.llm_global_governance
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    return LLMGlobalGovernanceResponse(
        group_id=group.id,
        group_name=group.name,
        llm_global_governance=group.llm_global_governance,
        effective_llm_governance=group.get_effective_llm_governance() or None,
        inherited_llm_governance=_compute_inherited_governance(group, 'llm_global_governance'),
    )



def clear_llm_global_governance(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Clear the group's LLM governance."""
    admin_tenant_id = tenant_id
    group_id = group.id
    group.llm_global_governance = None
    group.updated_by = admin.id

    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_delete_llm_global_governance",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={"group_name": group.name},
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )



def set_mcp_global_governance(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    governance_data: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Set the group's MCP governance; returns the `MCPGlobalGovernanceResponse`."""
    admin_tenant_id = tenant_id
    group_id = group.id
    check_global_governance(group, 'mcp_global_governance', governance_data.governance)

    old_governance = group.mcp_global_governance
    group.mcp_global_governance = governance_data.governance
    group.updated_by = admin.id

    db.flush()
    db.refresh(group)

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_update_mcp_global_governance",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={
            "group_name": group.name,
            "old_governance": old_governance,
            "new_governance": group.mcp_global_governance
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    return MCPGlobalGovernanceResponse(
        group_id=group.id,
        group_name=group.name,
        mcp_global_governance=group.mcp_global_governance,
        effective_mcp_governance=group.get_effective_mcp_governance() or None,
        inherited_mcp_governance=_compute_inherited_governance(group, 'mcp_global_governance'),
    )



def clear_mcp_global_governance(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Clear the group's MCP governance."""
    admin_tenant_id = tenant_id
    group_id = group.id
    group.mcp_global_governance = None
    group.updated_by = admin.id

    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_delete_mcp_global_governance",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={"group_name": group.name},
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )



def set_skill_global_governance(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    governance_data: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Set the group's skill governance; returns the `SkillGlobalGovernanceResponse`."""
    admin_tenant_id = tenant_id
    group_id = group.id
    check_global_governance(group, 'skill_global_governance', governance_data.governance)

    old_governance = group.skill_global_governance
    group.skill_global_governance = governance_data.governance
    group.updated_by = admin.id

    db.flush()
    db.refresh(group)

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_update_skill_global_governance",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={
            "group_name": group.name,
            "old_governance": old_governance,
            "new_governance": group.skill_global_governance
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    return SkillGlobalGovernanceResponse(
        group_id=group.id,
        group_name=group.name,
        skill_global_governance=group.skill_global_governance,
        effective_skill_governance=group.get_effective_skill_governance() or None,
        inherited_skill_governance=_compute_inherited_skill_governance(group),
    )



def clear_skill_global_governance(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Clear the group's skill governance."""
    admin_tenant_id = tenant_id
    group_id = group.id
    group.skill_global_governance = None
    group.updated_by = admin.id

    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_delete_skill_global_governance",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={"group_name": group.name},
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )



def set_model_limits(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    model_id: str,
    limits_data: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Set the limits of a bound model; returns the `LLMModelLimitsResponse`."""
    admin_tenant_id = tenant_id
    group_id = group.id
    from app.database.models.llm_model import LLModel
    model = db.query(LLModel).filter(LLModel.id == model_id, LLModel.tenant_id == admin_tenant_id).first()
    if not model:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")

    row = db.execute(
        resource_group_llm_models.select().where(
            resource_group_llm_models.c.resource_group_id == group_id,
            resource_group_llm_models.c.llm_model_id == model_id,
        )
    ).first()
    if not row:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' is not assigned to group '{group_id}'")
    refuse_derived(row, group, "given limits")

    # A per-item value above the group's ceiling is discarded by the
    # restrictive merge, so it must not be stored.
    check_item_limits(group, "model", limits_data.limits)

    db.execute(
        resource_group_llm_models.update().where(
            resource_group_llm_models.c.resource_group_id == group_id,
            resource_group_llm_models.c.llm_model_id == model_id,
        ).values(limits=limits_data.limits)
    )
    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_update_llm_model_limits",
        admin=admin, admin_type=admin_type, tenant_id=admin_tenant_id,
        success=True, resource_type=TenantResourceTypes.RESOURCE_GROUPS.value, resource_id=group.id,
        details={"group_name": group.name, "model_id": model_id, "model_name": model.name, "limits": limits_data.limits},
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method, request_path=str(request.url.path), db=db
    )


    effective_global = group.get_effective_llm_limits() or None
    effective = None
    if effective_global and limits_data.limits:
        effective = copy.deepcopy(effective_global)
        effective = restrictive_merge(effective, limits_data.limits, LimitFamily.LLM)
    elif limits_data.limits:
        effective = copy.deepcopy(limits_data.limits)
    elif effective_global:
        effective = copy.deepcopy(effective_global)

    return LLMModelLimitsResponse(
        group_id=group.id, group_name=group.name,
        llm_model_id=model.id, llm_model_name=model.name,
        limits=limits_data.limits,
        effective_global_limits=effective_global, effective_limits=effective,
        portal_visible=bool(row.portal_visible) if row is not None else None,
        capacity=_compute_per_model_capacity_info(group, model_id, db),
    )



def set_model_portal_visibility(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    model_id: str,
    body: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Show or hide a bound model in the portal picker; returns the `LLMModelLimitsResponse`."""
    admin_tenant_id = tenant_id
    group_id = group.id
    from app.database.models.llm_model import LLModel
    model = db.query(LLModel).filter(LLModel.id == model_id, LLModel.tenant_id == admin_tenant_id).first()
    if not model:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' not found")

    row = db.execute(
        resource_group_llm_models.select().where(
            resource_group_llm_models.c.resource_group_id == group_id,
            resource_group_llm_models.c.llm_model_id == model_id,
        )
    ).first()
    if not row:
        raise HTTPException(status_code=404, detail=f"Model '{model_id}' is not assigned to group '{group_id}'")
    refuse_derived(row, group, "shown in the portal")

    db.execute(
        resource_group_llm_models.update().where(
            resource_group_llm_models.c.resource_group_id == group_id,
            resource_group_llm_models.c.llm_model_id == model_id,
        ).values(portal_visible=body.portal_visible)
    )
    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_update_llm_model_portal_visibility",
        admin=admin, admin_type=admin_type, tenant_id=admin_tenant_id,
        success=True, resource_type=TenantResourceTypes.RESOURCE_GROUPS.value, resource_id=group.id,
        details={"group_name": group.name, "model_id": model_id, "model_name": model.name, "portal_visible": body.portal_visible},
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method, request_path=str(request.url.path), db=db
    )

    return LLMModelLimitsResponse(
        group_id=group.id, group_name=group.name,
        llm_model_id=model.id, llm_model_name=model.name,
        limits=row.limits,
        portal_visible=body.portal_visible,
        capacity=_compute_per_model_capacity_info(group, model_id, db),
    )



def clear_model_limits(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    model_id: str,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Clear the limits of a bound model."""
    admin_tenant_id = tenant_id
    group_id = group.id
    db.execute(
        resource_group_llm_models.update().where(
            resource_group_llm_models.c.resource_group_id == group_id,
            resource_group_llm_models.c.llm_model_id == model_id,
        ).values(limits=None)
    )
    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_clear_llm_model_limits",
        admin=admin, admin_type=admin_type, tenant_id=admin_tenant_id,
        success=True, resource_type=TenantResourceTypes.RESOURCE_GROUPS.value, resource_id=group.id,
        details={"group_name": group.name, "model_id": model_id},
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method, request_path=str(request.url.path), db=db
    )




def set_server_limits(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    server_id: str,
    limits_data: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Set the limits of a bound server config; returns the `MCPServerLimitsResponse`."""
    admin_tenant_id = tenant_id
    group_id = group.id
    from app.database.models.server_config import ServerConfig
    server = db.query(ServerConfig).filter(ServerConfig.id == server_id, ServerConfig.tenant_id == admin_tenant_id).first()
    if not server:
        raise HTTPException(status_code=404, detail=f"Server '{server_id}' not found")

    row = db.execute(
        resource_group_server_configs.select().where(
            resource_group_server_configs.c.resource_group_id == group_id,
            resource_group_server_configs.c.server_config_id == server_id,
        )
    ).first()
    if not row:
        raise HTTPException(status_code=404, detail=f"Server '{server_id}' is not assigned to group '{group_id}'")

    # Validate the per-server limits structure (execution / data /
    # frequency / per_tool). ItemLimitsUpdate.limits is an untyped
    # dict, so this is the only structural gate before persistence.
    check_item_limits(group, "server", limits_data.limits)


    db.execute(
        resource_group_server_configs.update().where(
            resource_group_server_configs.c.resource_group_id == group_id,
            resource_group_server_configs.c.server_config_id == server_id,
        ).values(limits=limits_data.limits)
    )
    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_update_mcp_server_limits",
        admin=admin, admin_type=admin_type, tenant_id=admin_tenant_id,
        success=True, resource_type=TenantResourceTypes.RESOURCE_GROUPS.value, resource_id=group.id,
        details={"group_name": group.name, "server_id": server_id, "server_name": server.name, "limits": limits_data.limits},
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method, request_path=str(request.url.path), db=db
    )


    effective_global = group.get_effective_mcp_limits() or None
    effective = None
    if effective_global and limits_data.limits:
        effective = copy.deepcopy(effective_global)
        effective = restrictive_merge(effective, limits_data.limits, LimitFamily.MCP)
    elif limits_data.limits:
        effective = copy.deepcopy(limits_data.limits)
    elif effective_global:
        effective = copy.deepcopy(effective_global)

    return MCPServerLimitsResponse(
        group_id=group.id, group_name=group.name,
        server_config_id=server.id, server_config_name=server.name,
        limits=limits_data.limits,
        effective_global_limits=effective_global, effective_limits=effective,
        capacity=_compute_per_server_capacity_info(group, server_id, db),
    )



def clear_server_limits(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    server_id: str,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Clear the limits of a bound server config."""
    admin_tenant_id = tenant_id
    group_id = group.id
    db.execute(
        resource_group_server_configs.update().where(
            resource_group_server_configs.c.resource_group_id == group_id,
            resource_group_server_configs.c.server_config_id == server_id,
        ).values(limits=None)
    )
    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_clear_mcp_server_limits",
        admin=admin, admin_type=admin_type, tenant_id=admin_tenant_id,
        success=True, resource_type=TenantResourceTypes.RESOURCE_GROUPS.value, resource_id=group.id,
        details={"group_name": group.name, "server_id": server_id},
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method, request_path=str(request.url.path), db=db
    )




def set_skill_limits(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    skill_id: str,
    limits_data: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Set the limits of a bound skill; returns the `SkillItemLimitsResponse`."""
    admin_tenant_id = tenant_id
    group_id = group.id
    from app.database.models.agent_skill import resource_group_agent_skills
    skill = db.query(AgentSkill).filter(AgentSkill.id == skill_id, AgentSkill.tenant_id == admin_tenant_id).first()
    if not skill:
        raise HTTPException(status_code=404, detail=f"Skill '{skill_id}' not found")

    row = db.execute(
        resource_group_agent_skills.select().where(
            resource_group_agent_skills.c.resource_group_id == group_id,
            resource_group_agent_skills.c.agent_skill_id == skill_id,
        )
    ).first()
    if not row:
        raise HTTPException(status_code=404, detail=f"Skill '{skill_id}' is not assigned to group '{group_id}'")

    # A per-item value above the group's ceiling is discarded by the
    # restrictive merge, so it must not be stored.
    check_item_limits(group, "skill", limits_data.limits)

    db.execute(
        resource_group_agent_skills.update().where(
            resource_group_agent_skills.c.resource_group_id == group_id,
            resource_group_agent_skills.c.agent_skill_id == skill_id,
        ).values(limits=limits_data.limits)
    )
    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_update_agent_skill_limits",
        admin=admin, admin_type=admin_type, tenant_id=admin_tenant_id,
        success=True, resource_type=TenantResourceTypes.RESOURCE_GROUPS.value, resource_id=group.id,
        details={"group_name": group.name, "skill_id": skill_id, "skill_name": skill.name, "limits": limits_data.limits},
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method, request_path=str(request.url.path), db=db
    )


    effective_global = group.get_effective_skill_limits() or None
    effective = None
    if effective_global and limits_data.limits:
        effective = copy.deepcopy(effective_global)
        effective = restrictive_merge(effective, limits_data.limits, LimitFamily.SKILL)
    elif limits_data.limits:
        effective = copy.deepcopy(limits_data.limits)
    elif effective_global:
        effective = copy.deepcopy(effective_global)

    return SkillItemLimitsResponse(
        group_id=group.id, group_name=group.name,
        agent_skill_id=skill.id, agent_skill_name=skill.name,
        limits=limits_data.limits,
        effective_global_limits=effective_global, effective_limits=effective,
        capacity=_compute_per_skill_capacity_info(group, skill_id, db),
    )



def clear_skill_limits(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    skill_id: str,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Clear the limits of a bound skill."""
    admin_tenant_id = tenant_id
    group_id = group.id
    from app.database.models.agent_skill import resource_group_agent_skills
    db.execute(
        resource_group_agent_skills.update().where(
            resource_group_agent_skills.c.resource_group_id == group_id,
            resource_group_agent_skills.c.agent_skill_id == skill_id,
        ).values(limits=None)
    )
    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_clear_agent_skill_limits",
        admin=admin, admin_type=admin_type, tenant_id=admin_tenant_id,
        success=True, resource_type=TenantResourceTypes.RESOURCE_GROUPS.value, resource_id=group.id,
        details={"group_name": group.name, "skill_id": skill_id},
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method, request_path=str(request.url.path), db=db
    )




def set_model_governance(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    model_id: str,
    governance_data: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Set the governance of a bound model; returns the `LLMModelGovernanceResponse`."""
    admin_tenant_id = tenant_id
    group_id = group.id
    model = db.query(LLModel).filter(LLModel.id == model_id, LLModel.tenant_id == admin_tenant_id).first()
    if not model:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"LLM model '{model_id}' not found")
    refuse_derived(db.execute(resource_group_llm_models.select().where(
        resource_group_llm_models.c.resource_group_id == group_id,
        resource_group_llm_models.c.llm_model_id == model_id)).first(), group, "given governance")

    check_item_governance(group, "model", governance_data.governance)

    # Upsert: check if row exists
    existing = db.execute(
        resource_group_llm_governance.select().where(
            and_(
                resource_group_llm_governance.c.resource_group_id == group_id,
                resource_group_llm_governance.c.llm_model_id == model_id,
            )
        )
    ).fetchone()

    now = datetime.now(timezone.utc)
    if existing:
        old_governance = existing.governance
        db.execute(
            resource_group_llm_governance.update().where(
                resource_group_llm_governance.c.tenant_id == existing.tenant_id,
                resource_group_llm_governance.c.id == existing.id,
            ).values(
                governance=governance_data.governance,
                updated_at=now,
            )
        )
    else:
        old_governance = None
        db.execute(
            resource_group_llm_governance.insert().values(
                id=f"rglg-{ULID()}",
                tenant_id=admin_tenant_id,
                resource_group_id=group_id,
                llm_model_id=model_id,
                governance=governance_data.governance,
                created_at=now,
                updated_at=now,
                created_by=admin.id,
            )
        )

    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_update_llm_model_governance",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={
            "group_name": group.name,
            "llm_model_id": model_id,
            "llm_model_name": model.name,
            "old_governance": old_governance,
            "new_governance": governance_data.governance,
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    inherited_gov = _compute_inherited_model_governance(group, model_id, db)
    effective_gov = _compute_effective_model_governance(group, model_id, db)

    return LLMModelGovernanceResponse(
        group_id=group.id,
        group_name=group.name,
        llm_model_id=model.id,
        llm_model_name=model.name,
        governance=governance_data.governance,
        effective_governance=effective_gov,
        inherited_governance=inherited_gov,
        has_governance=True,
    )



def clear_model_governance(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    model_id: str,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Clear the governance of a bound model."""
    admin_tenant_id = tenant_id
    group_id = group.id
    result = db.execute(
        resource_group_llm_governance.delete().where(
            and_(
                resource_group_llm_governance.c.resource_group_id == group_id,
                resource_group_llm_governance.c.llm_model_id == model_id,
            )
        )
    )

    db.flush()

    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_delete_llm_model_governance",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={
            "group_name": group.name,
            "llm_model_id": model_id,
            "rows_deleted": result.rowcount,
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )



def set_skill_governance(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    skill_id: str,
    governance_data: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Set the governance of a bound skill; returns the `SkillGovernanceResponse`."""
    admin_tenant_id = tenant_id
    group_id = group.id
    from app.database.models.agent_skill import resource_group_agent_skills
    skill = db.query(AgentSkill).filter(AgentSkill.id == skill_id, AgentSkill.tenant_id == admin_tenant_id).first()
    if not skill:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Agent skill '{skill_id}' not found")

    check_item_governance(group, "skill", governance_data.governance)

    # Must be a direct association (not inherited)
    row = db.execute(
        resource_group_agent_skills.select().where(
            resource_group_agent_skills.c.resource_group_id == group_id,
            resource_group_agent_skills.c.agent_skill_id == skill_id,
        )
    ).first()
    if not row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Skill '{skill_id}' is not directly assigned to group '{group_id}'")

    old_governance = row.governance
    db.execute(
        resource_group_agent_skills.update().where(
            resource_group_agent_skills.c.resource_group_id == group_id,
            resource_group_agent_skills.c.agent_skill_id == skill_id,
        ).values(governance=governance_data.governance)
    )
    db.flush()

    block_on(invalidate_proxy_cache(request, "skill", admin_tenant_id, skill_id, action="update"))
    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_update_agent_skill_governance",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={
            "group_name": group.name,
            "skill_id": skill_id,
            "skill_name": skill.name,
            "old_governance": old_governance,
            "new_governance": governance_data.governance,
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    effective_global = group.get_effective_skill_governance() or None
    effective = None
    if effective_global and governance_data.governance:
        effective = _skill_governance_restrictive_merge(
            copy.deepcopy(governance_data.governance), effective_global
        )
    elif governance_data.governance:
        effective = copy.deepcopy(governance_data.governance)
    elif effective_global:
        effective = copy.deepcopy(effective_global)

    return SkillGovernanceResponse(
        group_id=group.id,
        group_name=group.name,
        agent_skill_id=skill.id,
        agent_skill_name=skill.name,
        governance=governance_data.governance,
        effective_global_governance=effective_global,
        effective_governance=effective,
        has_governance=True,
    )



def clear_skill_governance(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    skill_id: str,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Clear the governance of a bound skill."""
    admin_tenant_id = tenant_id
    group_id = group.id
    from app.database.models.agent_skill import resource_group_agent_skills
    db.execute(
        resource_group_agent_skills.update().where(
            resource_group_agent_skills.c.resource_group_id == group_id,
            resource_group_agent_skills.c.agent_skill_id == skill_id,
        ).values(governance=None)
    )
    db.flush()

    block_on(invalidate_proxy_cache(request, "skill", admin_tenant_id, skill_id, action="update"))
    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    audit.log(
        action="resource_group_delete_agent_skill_governance",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={
            "group_name": group.name,
            "skill_id": skill_id,
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )



def add_server_config(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    body: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Bind a server config to the group; returns the endpoint's answer."""
    admin_tenant_id = tenant_id
    group_id = group.id
    # Verify server config exists
    config = db.query(ServerConfig).filter(
        ServerConfig.id == body.server_config_id,
        ServerConfig.tenant_id == admin_tenant_id
    ).first()

    if not config:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Server config '{body.server_config_id}' not found"
        )

    # Check for existing association
    existing = db.execute(
        resource_group_server_configs.select().where(
            resource_group_server_configs.c.resource_group_id == group_id,
            resource_group_server_configs.c.server_config_id == body.server_config_id
        )
    ).first()

    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Server config '{config.name}' is already assigned to group '{group.name}'"
        )

    # Insert association
    db.execute(
        resource_group_server_configs.insert().values(
            resource_group_id=group_id,
            server_config_id=body.server_config_id,
            created_by=str(admin.id)
        )
    )
    db.flush()

    notify_group_members_about_resource_change(
        db=db,
        tenant_id=admin_tenant_id,
        group_ids=[group_id],
        resource_kind="mcp_server",
        resource_id=body.server_config_id,
        resource_name=config.name,
        action="added",
        actor_username=admin.username,
        logger=logger,
    )

    block_on(invalidate_proxy_cache(request, "mcp_server", admin_tenant_id, body.server_config_id, action="update"))
    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    logger.info("Server config added to group", context={
        "group_id": group_id,
        "group_name": group.name,
        "server_config_id": body.server_config_id,
        "server_name": config.name,
        "tenant_id": admin_tenant_id
    })

    audit.log(
        action="resource_group_add_server_config",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type="resource_group",
        resource_id=group_id,
        details={
            "group_id": group_id,
            "group_name": group.name,
            "server_config_id": body.server_config_id,
            "server_name": config.name
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    return {"status": "added", "group_id": group_id, "server_config_id": body.server_config_id}



def remove_server_config(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    config_id: str,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Unbind a server config from the group."""
    admin_tenant_id = tenant_id
    group_id = group.id
    # Find the association
    existing = db.execute(
        resource_group_server_configs.select().where(
            resource_group_server_configs.c.resource_group_id == group_id,
            resource_group_server_configs.c.server_config_id == config_id
        )
    ).first()

    if not existing:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Server config '{config_id}' is not directly assigned to group '{group.name}'"
        )

    # Resolve the server config name for the notification body
    # before we lose the association.
    removed_config = db.query(ServerConfig).filter(
        ServerConfig.id == config_id,
        ServerConfig.tenant_id == admin_tenant_id,
    ).first()
    removed_config_name = removed_config.name if removed_config else config_id

    # Delete the association
    db.execute(
        resource_group_server_configs.delete().where(
            resource_group_server_configs.c.resource_group_id == group_id,
            resource_group_server_configs.c.server_config_id == config_id
        )
    )
    db.flush()

    notify_group_members_about_resource_change(
        db=db,
        tenant_id=admin_tenant_id,
        group_ids=[group_id],
        resource_kind="mcp_server",
        resource_id=config_id,
        resource_name=removed_config_name,
        action="removed",
        actor_username=admin.username,
        logger=logger,
    )

    block_on(invalidate_proxy_cache(request, "mcp_server", admin_tenant_id, config_id, action="update"))
    block_on(invalidate_proxy_cache(request, "resource_group", admin_tenant_id, group_id, action="update"))

    logger.info("Server config removed from group", context={
        "group_id": group_id,
        "group_name": group.name,
        "config_id": config_id,
        "tenant_id": admin_tenant_id
    })

    audit.log(
        action="resource_group_remove_server_config",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type="resource_group",
        resource_id=group_id,
        details={
            "group_id": group_id,
            "group_name": group.name,
            "config_id": config_id
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )

    return None



def set_media_global_limits(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    update: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Set the group's media limits; returns the `MediaGlobalLimitsResponse`."""
    admin_tenant_id = tenant_id
    check_global_limits(db, group, 'media_global_limits', update.media_global_limits)

    old_limits = group.media_global_limits
    group.media_global_limits = update.media_global_limits
    db.flush()
    audit.log(
        action="resource_group_update_media_global_limits",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={
            "group_name": group.name,
            "old_limits": old_limits,
            "new_limits": group.media_global_limits,
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )
    return MediaGlobalLimitsResponse(
        group_id=group.id,
        group_name=group.name,
        media_global_limits=group.media_global_limits,
        effective_media_limits=group.get_effective_media_limits() or None,
        inherited_media_limits=_compute_inherited_limits(group, 'media_global_limits'),
        capacity=_compute_capacity_info(group, 'media_global_limits', db),
    )


def set_media_global_governance(
    request: Any,
    db: Session,
    admin: Any,
    admin_type: Any,
    tenant_id: str,
    group: ResourceGroup,
    update: Any,
    audit: Any,
    logger: BrutorLogger,
) -> Any:
    """Set the group's media governance; returns the `MediaGlobalGovernanceResponse`."""
    admin_tenant_id = tenant_id
    check_global_governance(group, 'media_global_governance', update.media_global_governance)

    old_governance = group.media_global_governance
    group.media_global_governance = update.media_global_governance
    db.flush()
    audit.log(
        action="resource_group_update_media_global_governance",
        admin=admin,
        admin_type=admin_type,
        tenant_id=admin_tenant_id,
        success=True,
        resource_type=TenantResourceTypes.RESOURCE_GROUPS.value,
        resource_id=group.id,
        details={
            "group_name": group.name,
            "old_governance": old_governance,
            "new_governance": group.media_global_governance,
        },
        ip_address=client_ip(request),
        user_agent=request.headers.get('user-agent'),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db
    )
    return MediaGlobalGovernanceResponse(
        group_id=group.id,
        group_name=group.name,
        media_global_governance=group.media_global_governance,
        effective_media_governance=group.get_effective_media_governance() or None,
        inherited_media_governance=_compute_inherited_media_governance(group),
    )
