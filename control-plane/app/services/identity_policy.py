# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# The identity policy: what credentials a group's traffic must present

A call is judged by the **effective** identity policy of the group it acts
in. That policy is resolved from contributions, field by field, the
stricter value winning:

1. the development default (audit, any key);
2. the tenant's identity default, when one is set;
3. for every group of the acting group's ancestor chain, root first:
   its explicit policy; the production floor when it is an AI System in a
   production stage (enforce, workload identity, no personal keys); the
   high-risk floor when its risk tier is high or unacceptable (enforce, no
   personal keys);
4. workload identity with proof of possession when the chain holds a
   high-risk group and an AI System in production.

Two members are not levels: `network_findings_include_workload` (true, more
detection, beats false) and `key_refused_network_classes` (the network
classes an API key may not be used from; combined by union, so a class any
contribution refuses is refused). Neither floor sets them.

So the production floor binds the system itself as well as everything
below it: no explicit or tenant policy relaxes it. Two things lower its
level to `bound_key` (a network-bound API key with an expiry), never for a
high-risk chain: an active exception to the system's workload-identity gate
requirement, and the tenant's setting "network-bound keys accepted in
production". A lowered floor also caps an API key's lifetime at 90 days,
and its source names what lowered it.

The core runs the same algorithm on every call (its resolver and this one
share the cases the core keeps, `tests/test_identity_policy_resolver.py`).
This plane resolves to show an administrator where each value comes from,
to refuse a write that would relax what a group inherits, to refuse keys
the policy would refuse at use, and for the lifecycle gate.

Policies are plain dicts in their stored JSON shape. A stored value that is
not a valid policy is read as the strictest policy (a writer bug must not
open the floor), and the error is logged.
"""

from __future__ import annotations

import copy
import ipaddress
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from app.core.refusal import Refusal
from app.constants.identity import (
    CREDENTIAL_LEVELS,
    LADDER_KINDS,
    NETWORK_CLASSES,
    POLICY_FIELDS,
    POLICY_MODES,
    PRODUCTION_STAGES,
)
from app.constants.risk_tier import high_risk_classification, is_high_risk_tier

logger = logging.getLogger(__name__)

TOKEN_LIFETIME_CEILING_S = 3600
DEFAULT_MAX_USER_KEY_TTL_DAYS = 90
MAX_ALLOWED_ISSUERS = 50
TTL_DAYS_RANGE = (1, 3650)
LIFETIME_RANGE = (60, TOKEN_LIFETIME_CEILING_S)

DEVELOPMENT_DEFAULT: Dict[str, Any] = {
    "mode": "audit",
    "min_assurance": "key",
    "allow_user_keys": True,
    "allowed_issuers": None,
    "max_token_lifetime_s": TOKEN_LIFETIME_CEILING_S,
    "max_key_ttl_days": None,
    "network_findings_include_workload": False,
    "key_refused_network_classes": [],
}

#: What an invalid stored policy is read as.
STRICTEST: Dict[str, Any] = {
    "mode": "enforce",
    "min_assurance": "workload_pop",
    "allow_user_keys": False,
    "allowed_issuers": [],
    "max_token_lifetime_s": 60,
    "max_key_ttl_days": 1,
    "network_findings_include_workload": True,
    "key_refused_network_classes": sorted(NETWORK_CLASSES),
}

#: The member combined by union, not by "the stricter value wins".
REFUSED_CLASSES = "key_refused_network_classes"

PRODUCTION_FLOOR: Dict[str, Any] = {"mode": "enforce", "min_assurance": "workload", "allow_user_keys": False}
HIGH_RISK_FLOOR: Dict[str, Any] = {"mode": "enforce", "allow_user_keys": False}
HIGH_RISK_PRODUCTION_FLOOR: Dict[str, Any] = {"min_assurance": "workload_pop"}

#: The level a lowered production floor requires (an exception to the
#: workload-identity requirement, or the tenant setting).
EXCEPTION_LEVEL = "bound_key"
#: The longest an API key may live under a lowered production floor.
LOWERED_FLOOR_KEY_TTL_DAYS = 90
#: The narrowest network a bound key's range must be under a lowered floor
#: when the tenant setting does not say otherwise: a /28 (16 IPv4
#: addresses) and a /64 (one IPv6 subnet).
DEFAULT_MIN_PREFIX: Dict[str, int] = {"ipv4": 28, "ipv6": 64}


class InvalidIdentityPolicy(ValueError):
    """A value that is not a valid identity policy; `field` names the member."""

    def __init__(self, field: str, problem: str):
        super().__init__(f"{field}: {problem}" if field else problem)
        self.field = field
        self.problem = problem


# ---------------------------------------------------------------------------
# Levels
# ---------------------------------------------------------------------------


def level_rank(level: str) -> int:
    return CREDENTIAL_LEVELS.index(level)


def levels_below(level: str) -> List[str]:
    """The levels ranked below `level`, weakest first."""
    return list(CREDENTIAL_LEVELS[: level_rank(level)])


def judged_kind(kind: str) -> bool:
    """Whether an identity policy judges a credential of this kind. A
    person's session and the platform's own credential are outside the
    ladder; anonymous is below every level."""
    return kind in LADDER_KINDS or kind == "anonymous"


# ---------------------------------------------------------------------------
# The writer's rules
# ---------------------------------------------------------------------------


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _members(value: Any, allowed: Sequence[str]) -> Dict[str, Any]:
    if not isinstance(value, Mapping):
        raise InvalidIdentityPolicy("", "an identity policy is a JSON object")
    for name in value:
        if name not in allowed:
            raise InvalidIdentityPolicy(str(name), "not a member of an identity policy")

    def member(name: str) -> Any:
        if name not in value:
            raise InvalidIdentityPolicy(name, "missing")
        return value[name]

    mode = member("mode")
    if mode not in POLICY_MODES:
        raise InvalidIdentityPolicy("mode", "must be audit or enforce")
    level = member("min_assurance")
    if level not in CREDENTIAL_LEVELS:
        raise InvalidIdentityPolicy("min_assurance", "must be a credential level")
    allow_user_keys = member("allow_user_keys")
    if not isinstance(allow_user_keys, bool):
        raise InvalidIdentityPolicy("allow_user_keys", "must be a JSON boolean")
    issuers = member("allowed_issuers")
    if issuers is not None:
        if not isinstance(issuers, list) or not all(isinstance(i, str) and i for i in issuers):
            raise InvalidIdentityPolicy("allowed_issuers", "an array of IdP ids, or null")
        if len(set(issuers)) != len(issuers):
            raise InvalidIdentityPolicy("allowed_issuers", "entries must be distinct")
        if not 1 <= len(issuers) <= MAX_ALLOWED_ISSUERS:
            raise InvalidIdentityPolicy("allowed_issuers", "1 to 50 IdP ids, or null")
        issuers = sorted(issuers)
    lifetime = member("max_token_lifetime_s")
    if not _is_int(lifetime) or not LIFETIME_RANGE[0] <= lifetime <= LIFETIME_RANGE[1]:
        raise InvalidIdentityPolicy("max_token_lifetime_s", "an integer from 60 to 3600")
    ttl = member("max_key_ttl_days")
    if ttl is not None and (not _is_int(ttl) or not TTL_DAYS_RANGE[0] <= ttl <= TTL_DAYS_RANGE[1]):
        raise InvalidIdentityPolicy("max_key_ttl_days", "an integer from 1 to 3650, or null")
    include_workload = member("network_findings_include_workload")
    if not isinstance(include_workload, bool):
        raise InvalidIdentityPolicy("network_findings_include_workload", "must be a JSON boolean")
    classes = member(REFUSED_CLASSES)
    if not isinstance(classes, list) or not all(isinstance(c, str) and c in NETWORK_CLASSES for c in classes):
        raise InvalidIdentityPolicy(REFUSED_CLASSES, "an array of network classes: " + ", ".join(NETWORK_CLASSES))
    if len(set(classes)) != len(classes):
        raise InvalidIdentityPolicy(REFUSED_CLASSES, "entries must be distinct")
    return {
        "mode": mode,
        "min_assurance": level,
        "allow_user_keys": allow_user_keys,
        "allowed_issuers": issuers,
        "max_token_lifetime_s": lifetime,
        "max_key_ttl_days": ttl,
        "network_findings_include_workload": include_workload,
        REFUSED_CLASSES: sorted(classes),
    }


def validate_policy(value: Any) -> Dict[str, Any]:
    """A group's identity policy: exactly the eight members, each of its
    type and in its range. Returns it normalised (issuers and refused
    network classes sorted)."""
    return _members(value, POLICY_FIELDS)


def validate_policy_default(value: Any) -> Dict[str, Any]:
    """The tenant default: a policy plus `max_user_key_ttl_days`."""
    policy = _members(value, POLICY_FIELDS + ("max_user_key_ttl_days",))
    ceiling = value.get("max_user_key_ttl_days")
    if not _is_int(ceiling) or not TTL_DAYS_RANGE[0] <= ceiling <= TTL_DAYS_RANGE[1]:
        raise InvalidIdentityPolicy("max_user_key_ttl_days", "an integer from 1 to 3650")
    policy["max_user_key_ttl_days"] = ceiling
    return policy


def _stored_policy(value: Any, owner: str) -> Dict[str, Any]:
    try:
        return validate_policy(value)
    except InvalidIdentityPolicy as invalid:
        logger.error(
            "stored identity policy of %s is invalid (%s); read as the strictest policy", owner, invalid
        )
        return copy.deepcopy(STRICTEST)


def _stored_default(value: Any) -> Dict[str, Any]:
    try:
        return validate_policy_default(value)
    except InvalidIdentityPolicy as invalid:
        logger.error("stored tenant identity default is invalid (%s); read as the strictest policy", invalid)
        return dict(copy.deepcopy(STRICTEST), max_user_key_ttl_days=1)


# ---------------------------------------------------------------------------
# Resolution
# ---------------------------------------------------------------------------


def _source(kind: str, **members: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {"kind": kind}
    out.update({k: v for k, v in members.items() if v is not None and v is not False})
    return out


def _in_production(node: Mapping[str, Any]) -> bool:
    return bool(node.get("is_ai_system")) and node.get("lifecycle_stage") in PRODUCTION_STAGES


def _high_risk(node: Mapping[str, Any]) -> bool:
    return is_high_risk_tier(node.get("risk_tier"), node.get("frameworks"))


def _risk_source(node: Mapping[str, Any]) -> Dict[str, Any]:
    """`risk_tier` names what made the group high risk: its EU AI Act tier,
    or another framework's classification (Korea's `high_impact`)."""
    return _source(
        "risk_floor",
        group_id=node["id"],
        risk_tier=high_risk_classification(node.get("risk_tier"), node.get("frameworks")),
    )


def _contributions(
    tenant_default: Optional[Dict[str, Any]],
    chain: Sequence[Mapping[str, Any]],
    network_bound_keys_in_production: bool = False,
) -> List[tuple]:
    """(members set, source) in resolution order."""
    out: List[tuple] = [(dict(DEVELOPMENT_DEFAULT), _source("default"))]
    if tenant_default is not None:
        out.append(({f: tenant_default[f] for f in POLICY_FIELDS}, _source("tenant_default")))
    any_high_risk = any(_high_risk(n) for n in chain)
    for node in chain:
        policy = node.get("identity_policy")
        if policy is not None:
            out.append((_stored_policy(policy, f"group {node['id']}"), _source("explicit", group_id=node["id"])))
        if _in_production(node):
            by_exception = bool(node.get("gate_exception")) and not any_high_risk
            by_setting = bool(network_bound_keys_in_production) and not any_high_risk
            members = dict(PRODUCTION_FLOOR)
            if by_exception or by_setting:
                members["min_assurance"] = EXCEPTION_LEVEL
                members["max_key_ttl_days"] = LOWERED_FLOOR_KEY_TTL_DAYS
            out.append((
                members,
                _source(
                    "lifecycle",
                    group_id=node["id"],
                    stage=node.get("lifecycle_stage"),
                    lowered_by_exception=by_exception,
                    lowered_by_tenant_setting=by_setting,
                ),
            ))
        if _high_risk(node):
            out.append((dict(HIGH_RISK_FLOOR), _risk_source(node)))
    first_high = next((n for n in chain if _high_risk(n)), None)
    if first_high is not None and any(_in_production(n) for n in chain):
        out.append((dict(HIGH_RISK_PRODUCTION_FLOOR), _risk_source(first_high)))
    return out


def _stricter_than(field: str, a: Any, b: Any) -> bool:
    """Whether value `a` of `field` is stricter than `b`."""
    if field == "mode":
        return POLICY_MODES.index(a) > POLICY_MODES.index(b)
    if field == "min_assurance":
        return level_rank(a) > level_rank(b)
    if field == "allow_user_keys":
        return (not a) and b
    if field == "max_token_lifetime_s":
        return a < b
    if field == "max_key_ttl_days":
        if a is None:
            return False
        return b is None or a < b
    if field == "network_findings_include_workload":
        return bool(a) and not b
    raise KeyError(field)


def _union(contributions: List[tuple]) -> tuple:
    """`key_refused_network_classes` of the contributions: the union of
    what they refuse; its source is the one contribution that refuses
    something, `union` when several do, else the first that carries it."""
    carried = [(m[REFUSED_CLASSES], s) for m, s in contributions if REFUSED_CLASSES in m]
    refusing = [(set(v), s) for v, s in carried if v]
    if not refusing:
        return [], dict(carried[0][1]) if carried else _source("default")
    if len(refusing) == 1:
        return sorted(refusing[0][0]), dict(refusing[0][1])
    union: set = set()
    for classes, _ in refusing:
        union |= classes
    return sorted(union), _source("union")


def _combine(contributions: List[tuple]) -> tuple:
    effective: Dict[str, Any] = {}
    sources: Dict[str, Dict[str, Any]] = {}
    for field in POLICY_FIELDS:
        if field in ("allowed_issuers", REFUSED_CLASSES):
            continue
        best = None
        for members, source in contributions:
            if field not in members:
                continue
            if best is None or _stricter_than(field, members[field], best[0]):
                best = (members[field], source)
        effective[field], sources[field] = best[0], dict(best[1])

    lists = [(m["allowed_issuers"], s) for m, s in contributions if m.get("allowed_issuers") is not None]
    if not lists:
        first_null = next((s for m, s in contributions if "allowed_issuers" in m), _source("default"))
        effective["allowed_issuers"], sources["allowed_issuers"] = None, dict(first_null)
    elif len(lists) == 1:
        effective["allowed_issuers"], sources["allowed_issuers"] = sorted(lists[0][0]), dict(lists[0][1])
    else:
        acc = set(lists[0][0])
        for issuers, _ in lists[1:]:
            acc &= set(issuers)
        effective["allowed_issuers"], sources["allowed_issuers"] = sorted(acc), _source("intersection")
    effective[REFUSED_CLASSES], sources[REFUSED_CLASSES] = _union(contributions)

    ordered = {f: effective[f] for f in POLICY_FIELDS}
    return ordered, {f: sources[f] for f in POLICY_FIELDS}


def stricter(a: Mapping[str, Any], b: Mapping[str, Any]) -> Dict[str, Any]:
    """Field by field, the stricter of two policies."""
    out: Dict[str, Any] = {}
    for field in POLICY_FIELDS:
        if field == "allowed_issuers":
            x, y = a[field], b[field]
            if x is None or y is None:
                out[field] = sorted(x if y is None else y) if (x is not None or y is not None) else None
            else:
                out[field] = sorted(set(x) & set(y))
        elif field == REFUSED_CLASSES:
            out[field] = sorted(set(a[field]) | set(b[field]))
        else:
            out[field] = a[field] if _stricter_than(field, a[field], b[field]) else b[field]
    return out


def looser_fields(own: Mapping[str, Any], floor: Mapping[str, Any]) -> List[str]:
    """The members in which `own` is looser than `floor`, in member order."""
    out: List[str] = []
    for field in POLICY_FIELDS:
        if field == "allowed_issuers":
            if _issuers_looser(own[field], floor[field]):
                out.append(field)
        elif field == REFUSED_CLASSES:
            if not set(floor[field]) <= set(own[field]):
                out.append(field)
        elif _stricter_than(field, floor[field], own[field]):
            out.append(field)
    return out


def _issuers_looser(a: Optional[Sequence[str]], b: Optional[Sequence[str]]) -> bool:
    """Whether issuer list `a` admits an issuer `b` does not (null = any issuer)."""
    if a is None:
        return b is not None
    return b is not None and not set(a) <= set(b)


def field_changes(before: Any, after: Any) -> List[Tuple[str, str]]:
    """How a group's stored policy moved, field by field in member order:
    `(field, "looser" | "stricter")` per member that differs.

    Each side is read as resolution reads it: no explicit policy contributes
    the development default, an invalid one the strictest policy. An issuer
    list that admits an issuer the other did not is looser, even if it also
    drops one."""
    b = _stored_policy(before, "a contract") if before is not None else DEVELOPMENT_DEFAULT
    a = _stored_policy(after, "a contract") if after is not None else DEVELOPMENT_DEFAULT
    out: List[Tuple[str, str]] = []
    for field in POLICY_FIELDS:
        if field == "allowed_issuers":
            if _issuers_looser(a[field], b[field]):
                out.append((field, "looser"))
            elif _issuers_looser(b[field], a[field]):
                out.append((field, "stricter"))
        elif field == REFUSED_CLASSES:
            # A class the new policy no longer refuses admits keys: looser.
            if not set(b[field]) <= set(a[field]):
                out.append((field, "looser"))
            elif not set(a[field]) <= set(b[field]):
                out.append((field, "stricter"))
        elif _stricter_than(field, b[field], a[field]):
            out.append((field, "looser"))
        elif _stricter_than(field, a[field], b[field]):
            out.append((field, "stricter"))
    return out


def resolve(
    *,
    tenant_default: Optional[Mapping[str, Any]],
    chain: Sequence[Mapping[str, Any]],
    attributed_ai_system_id: Optional[str] = None,
    network_bound_keys_in_production: bool = False,
) -> Dict[str, Any]:
    """The effective identity policy of a group.

    `chain`: the acting group's ancestors, root first, the acting group
    last; each node `{id, is_ai_system, lifecycle_stage, risk_tier,
    identity_policy, frameworks?, gate_exception?}` (`frameworks`: the
    group's profile framework blocks, when it has a profile;
    `gate_exception` set while an exception is active). `network_bound_keys_in_production`: whether the
    tenant setting is on. Returns `{effective, sources, inherited_floor,
    put_refused_fields, max_user_key_ttl_days}`.
    """
    default = _stored_default(tenant_default) if tenant_default is not None else None
    setting = bool(network_bound_keys_in_production)
    effective, sources = _combine(_contributions(default, chain, setting))

    if attributed_ai_system_id is not None:
        at = next((i for i, n in enumerate(chain) if n["id"] == attributed_ai_system_id), None)
        if at is not None:
            cut, _ = _combine(_contributions(default, chain[: at + 1], setting))
            effective = stricter(effective, cut)

    own = chain[-1].get("identity_policy") if chain else None
    without_own = [dict(n) for n in chain]
    if without_own:
        without_own[-1]["identity_policy"] = None
    inherited_floor, _ = _combine(_contributions(default, without_own, setting))
    refused = looser_fields(_stored_policy(own, f"group {chain[-1]['id']}"), inherited_floor) if own is not None else []

    return {
        "effective": effective,
        "sources": sources,
        "inherited_floor": inherited_floor,
        "put_refused_fields": refused,
        "max_user_key_ttl_days": default["max_user_key_ttl_days"] if default else DEFAULT_MAX_USER_KEY_TTL_DAYS,
    }


# ---------------------------------------------------------------------------
# A group's policy, read from the database
# ---------------------------------------------------------------------------


def is_ai_system(group: Any) -> bool:
    from app.database.models.resource_group import GroupType

    kind = getattr(group, "group_type", None)
    return kind == GroupType.AI_SYSTEM or str(getattr(kind, "value", kind) or "").lower() == "ai_system"


def group_chain(group: Any) -> List[Any]:
    """The group's ancestors, root first, the group last."""
    return group.get_ancestors(include_self=True)


def chain_nodes(
    groups: Sequence[Any],
    *,
    frameworks: Mapping[str, Mapping[str, Any]],
    stage_of: Optional[Dict[str, Optional[str]]] = None,
    exceptions: Optional[Mapping[str, Any]] = None,
) -> List[Dict[str, Any]]:
    """Resolver nodes for `groups` (root first). `frameworks`: the profile
    framework blocks of each group that has a profile
    (`compliance.profile.frameworks_of`), which the high-risk decision reads
    with the EU tier. `stage_of` replaces the lifecycle stage of the named
    groups (the gate resolves a system at the stage it is moving to).
    `exceptions`: the active gate exception of each group that has one
    (`active_exceptions`)."""
    stage_of = stage_of or {}
    exceptions = exceptions or {}
    nodes = []
    for g in groups:
        node = {
            "id": g.id,
            "is_ai_system": is_ai_system(g),
            "lifecycle_stage": stage_of.get(g.id, g.lifecycle_stage),
            "risk_tier": g.eu_ai_act_risk_tier,
            "identity_policy": g.identity_policy,
        }
        if frameworks.get(g.id):
            node["frameworks"] = dict(frameworks[g.id])
        exception = exceptions.get(g.id)
        if exception is not None:
            node["gate_exception"] = {
                "requirement": exception.requirement,
                "granted_level": exception.granted_level,
            }
        nodes.append(node)
    return nodes


def _aware(value: Any) -> Any:
    if value is not None and getattr(value, "tzinfo", None) is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def exception_is_active(exception: Any, now: Optional[datetime] = None) -> bool:
    """Not revoked, and not yet expired."""
    now = now or datetime.now(timezone.utc)
    return exception.revoked_at is None and _aware(exception.expires_at) > now


def gate_exception_view(row: Any, now: Optional[datetime] = None) -> Dict[str, Any]:
    """A gate exception as the admin API and the gate's evidence show it."""
    def iso(value: Any) -> Optional[str]:
        return _aware(value).isoformat() if value is not None else None

    return {
        "id": row.id,
        "ai_system_id": row.ai_system_id,
        "requirement": row.requirement,
        "granted_level": row.granted_level,
        "justification": row.justification,
        "granted_by": row.granted_by,
        "granted_at": iso(row.granted_at),
        "expires_at": iso(row.expires_at),
        "active": exception_is_active(row, now),
        "revoked_at": iso(row.revoked_at),
        "revoked_by": row.revoked_by,
    }


def active_exceptions(
    db: Any, tenant_id: str, group_ids: Sequence[str], *, now: Optional[datetime] = None
) -> Dict[str, Any]:
    """The active gate exception of each of `group_ids` that has one (at
    most one per system: the grant route holds that under a row lock)."""
    if not group_ids:
        return {}
    from app.database.models.ai_system_gate_exception import AISystemGateException

    rows = (
        db.query(AISystemGateException)
        .filter(
            AISystemGateException.tenant_id == tenant_id,
            AISystemGateException.ai_system_id.in_(list(group_ids)),
            AISystemGateException.revoked_at.is_(None),
        )
        .all()
    )
    now = now or datetime.now(timezone.utc)
    out: Dict[str, Any] = {}
    for row in rows:
        if exception_is_active(row, now):
            current = out.get(row.ai_system_id)
            if current is None or _aware(row.expires_at) > _aware(current.expires_at):
                out[row.ai_system_id] = row
    return out


def tenant_default_of(db: Any, tenant_id: str) -> Optional[Dict[str, Any]]:
    from app.database.models.tenant import Tenant

    row = db.query(Tenant.identity_policy_default).filter(Tenant.id == tenant_id).first()
    return row[0] if row else None


def network_bound_setting_of(db: Any, tenant_id: str) -> Optional[Dict[str, Any]]:
    """The tenant's stored "network-bound keys accepted in production"
    setting, or None when it is off."""
    from app.database.models.tenant import Tenant

    row = db.query(Tenant.network_bound_keys_in_production).filter(Tenant.id == tenant_id).first()
    return row[0] if row else None


def resolve_chain(
    db: Any,
    tenant_id: str,
    groups: Sequence[Any],
    *,
    stage_of: Optional[Dict[str, Optional[str]]] = None,
    without_own_policy: bool = False,
) -> Dict[str, Any]:
    """`resolve` over `groups` (root first) with everything the database
    holds for them: the tenant default, the tenant setting and the active
    gate exceptions. `without_own_policy` resolves as if the last group had
    no explicit policy (the floor a write is held to). The resolution also
    carries `network_bound_keys_in_production` (the stored setting) and
    `min_prefix` (the narrowest range a bound key needs under a lowered
    floor)."""
    from app.services.compliance.profile import frameworks_of

    setting = network_bound_setting_of(db, tenant_id)
    nodes = chain_nodes(
        groups,
        frameworks=frameworks_of(db, tenant_id, [g.id for g in groups]),
        stage_of=stage_of,
        exceptions=active_exceptions(db, tenant_id, [g.id for g in groups]),
    )
    if without_own_policy and nodes:
        nodes[-1]["identity_policy"] = None
    resolution = resolve(
        tenant_default=tenant_default_of(db, tenant_id),
        chain=nodes,
        network_bound_keys_in_production=setting_is_on(setting),
    )
    resolution["network_bound_keys_in_production"] = setting
    resolution["min_prefix"] = setting_min_prefix(setting) or dict(DEFAULT_MIN_PREFIX)
    return resolution


def resolve_group(db: Any, group: Any, *, to_stage: Optional[str] = None) -> Dict[str, Any]:
    """The resolution of `group`'s effective policy, with `group_name` on
    every source that names a group. `to_stage` replaces the group's own
    lifecycle stage."""
    groups = group_chain(group)
    stage_of = {group.id: to_stage} if to_stage is not None else None
    resolution = resolve_chain(db, group.tenant_id, groups, stage_of=stage_of)
    names = {g.id: g.name for g in groups}
    resolution["sources"] = named_sources(resolution["sources"], names)
    resolution["attributed_to_ai_system"] = any(is_ai_system(g) for g in groups)
    return resolution


def resolve_ungrouped(db: Any, tenant_id: str) -> Dict[str, Any]:
    """The policy of a caller no group governs (an empty chain)."""
    resolution = resolve_chain(db, tenant_id, [])
    resolution["attributed_to_ai_system"] = False
    return resolution


def lowered_by(resolution: Mapping[str, Any]) -> List[str]:
    """What lowered the effective `min_assurance` to `bound_key`:
    `gate_exception`, `tenant_setting`, both (in that order) or neither."""
    source = resolution["sources"]["min_assurance"]
    return [
        name
        for name, flag in (("gate_exception", "lowered_by_exception"), ("tenant_setting", "lowered_by_tenant_setting"))
        if source.get(flag)
    ]


def named_sources(sources: Mapping[str, Mapping[str, Any]], names: Mapping[str, str]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for field, source in sources.items():
        named = dict(source)
        if "group_id" in named:
            named["group_name"] = names.get(named["group_id"])
        out[field] = named
    return out


def unknown_issuers(db: Any, tenant_id: str, issuers: Optional[Sequence[str]]) -> List[str]:
    """The entries of `issuers` that are not workload issuers of the tenant
    (an OIDC or AWS IAM identity provider with a workload kind), sorted."""
    if not issuers:
        return []
    from app.database.models.idp_server import IdPServer

    known = {
        row[0]
        for row in db.query(IdPServer.id)
        .filter(
            IdPServer.tenant_id == tenant_id,
            IdPServer.protocol.in_(WORKLOAD_ISSUER_PROTOCOLS),
            IdPServer.workload_kind.isnot(None),
            IdPServer.id.in_(list(issuers)),
        )
        .all()
    }
    return sorted(set(issuers) - known)


#: The admin audit action of a change of the tenant's "network-bound keys
#: accepted in production" setting.
NETWORK_BOUND_AUDIT_ACTION = "tenant.network_bound_keys_in_production.update"

#: The identity protocols whose providers can be workload issuers.
WORKLOAD_ISSUER_PROTOCOLS = ("oidc", "aws_iam")


# ---------------------------------------------------------------------------
# Network-bound keys: the allowed ranges, the tenant setting, the level
# ---------------------------------------------------------------------------

MAX_ALLOWED_CIDRS = 20
#: The widest and narrowest range a key may be bound to, per IP version.
CIDR_PREFIX_RANGE = {4: (8, 32), 6: (32, 128)}


class InvalidAllowedCidrs(ValueError):
    """`allowed_cidrs` the writer refuses; `problems` lists why."""

    def __init__(self, problems: List[Dict[str, Any]]):
        super().__init__("allowed_cidrs: " + ", ".join(p["problem"] for p in problems))
        self.problems = problems


def _cidr_problem(entry: Any) -> Tuple[Optional[str], Any]:
    """(problem or None, the parsed network)."""
    if not isinstance(entry, str) or "/" not in entry:
        return "not_a_cidr", None
    try:
        network = ipaddress.ip_network(entry, strict=False)
        address = ipaddress.ip_interface(entry).ip
    except ValueError:
        return "not_a_cidr", None
    if network.version == 6 and network.network_address.ipv4_mapped is not None:
        return "ipv4_mapped", None
    low, high = CIDR_PREFIX_RANGE[network.version]
    if not low <= network.prefixlen <= high:
        return "prefix_out_of_range", None
    if address != network.network_address:
        return "host_bits_set", None
    return None, network


def allowed_cidrs_problems(value: Any) -> List[Dict[str, Any]]:
    """Why the writer refuses `value` as a key's `allowed_cidrs` (empty: it
    accepts it). Each problem is `{index, value, problem}`; the list-level
    `empty` and `too_many` carry no index or value."""
    if not isinstance(value, list):
        return [{"index": None, "value": None, "problem": "not_a_cidr"}]
    if not value:
        return [{"index": None, "value": None, "problem": "empty"}]
    if len(value) > MAX_ALLOWED_CIDRS:
        return [{"index": None, "value": None, "problem": "too_many"}]
    problems: List[Dict[str, Any]] = []
    seen = set()
    for index, entry in enumerate(value):
        problem, network = _cidr_problem(entry)
        if problem is None and network in seen:
            problem = "duplicate"
        if problem is not None:
            problems.append({"index": index, "value": entry, "problem": problem})
        else:
            seen.add(network)
    return problems


def normalize_allowed_cidrs(value: Any) -> List[str]:
    """`value` as it is stored (each entry's canonical text), or
    `InvalidAllowedCidrs`."""
    problems = allowed_cidrs_problems(value)
    if problems:
        raise InvalidAllowedCidrs(problems)
    return [str(ipaddress.ip_network(entry)) for entry in value]


def wider_entries(allowed_cidrs: Optional[Sequence[Any]], min_prefix: Mapping[str, int]) -> List[Any]:
    """The entries wider than the minimum prefix lengths (an entry that
    does not parse counts as wide)."""
    out = []
    for entry in allowed_cidrs or []:
        try:
            network = ipaddress.ip_network(entry, strict=False)
        except (TypeError, ValueError):
            out.append(entry)
            continue
        if network.prefixlen < min_prefix["ipv4" if network.version == 4 else "ipv6"]:
            out.append(entry)
    return out


class InvalidNetworkBoundSetting(ValueError):
    code = "network_bound_setting_invalid"


#: The members of the tenant setting a request may send: the IP version
#: each is for and its range (only narrower than the default).
NETWORK_BOUND_LENGTHS = {
    "min_ipv4_prefix_length": ("ipv4", 28, 32),
    "min_ipv6_prefix_length": ("ipv6", 64, 128),
}


def validate_network_bound_setting(value: Any) -> Optional[Dict[str, int]]:
    """The tenant setting as a request sends it: null (off) or an object of
    the two minimum prefix lengths, each optional. Returns it with both
    lengths written out."""
    if value is None:
        return None
    if not isinstance(value, Mapping):
        raise InvalidNetworkBoundSetting("network_bound_keys_in_production is null or an object")
    for name in value:
        if name not in NETWORK_BOUND_LENGTHS:
            raise InvalidNetworkBoundSetting(f"{name} is not a member of the setting")
    out: Dict[str, int] = {}
    for name, (family, low, high) in NETWORK_BOUND_LENGTHS.items():
        length = value.get(name, DEFAULT_MIN_PREFIX[family])
        if not _is_int(length) or not low <= length <= high:
            raise InvalidNetworkBoundSetting(f"{name} is an integer from {low} to {high}")
        out[name] = length
    return out


def setting_is_on(stored: Any) -> bool:
    return isinstance(stored, Mapping)


def setting_min_prefix(stored: Any) -> Optional[Dict[str, int]]:
    """The minimum prefix lengths of a stored setting, or None when it is
    off. A stored length out of its range reads as the narrowest."""
    if not setting_is_on(stored):
        return None
    out: Dict[str, int] = {}
    for name, (family, low, high) in NETWORK_BOUND_LENGTHS.items():
        length = stored.get(name, DEFAULT_MIN_PREFIX[family])
        if not _is_int(length) or not low <= length <= high:
            logger.error("stored network-bound setting member %s is invalid; read as %s", name, high)
            length = high
        out[family] = length
    return out


def is_lowered(resolution: Mapping[str, Any]) -> bool:
    """Whether the effective `min_assurance` comes from a lowered floor."""
    return bool(lowered_by(resolution))


def reachable_level(
    *,
    allowed_cidrs: Optional[Sequence[Any]],
    expires_at: Any,
    effective: Mapping[str, Any],
    lowered: bool,
    min_prefix: Mapping[str, int],
    now: datetime,
) -> str:
    """The highest level a key can be recorded at: `bound_key` when it is
    bound to networks and expires within the effective key lifetime ceiling
    (and, under a lowered floor, every range is at least as narrow as the
    minimum prefix lengths); `key` otherwise. No client address is read:
    this is what the key reaches from inside its ranges."""
    if not allowed_cidrs or expires_at is None:
        return "key"
    ceiling = effective.get("max_key_ttl_days")
    if ceiling is not None and _aware(expires_at) > now + timedelta(days=ceiling):
        return "key"
    if lowered and wider_entries(allowed_cidrs, min_prefix):
        return "key"
    return EXCEPTION_LEVEL


def credential_attribution(level: Optional[str]) -> Optional[str]:
    """What a credential level attributes a call to: `possession` (a key),
    `network` (a network-bound key), `workload` (workload identity); None
    outside the ladder."""
    return {
        "key": "possession",
        "bound_key": "network",
        "workload": "workload",
        "workload_pop": "workload",
    }.get(level)


# ---------------------------------------------------------------------------
# API keys the policy would refuse
# ---------------------------------------------------------------------------


class KeyRefused(Exception):
    """A key mint or edit the effective policy of the key's group refuses."""

    def __init__(self, code: str, message: str, resolution: Dict[str, Any], **extra: Any):
        super().__init__(message)
        self.code = code
        self.message = message
        self.resolution = resolution
        self.extra = extra

    def refusal(self) -> Refusal:
        return Refusal(
            422,
            self.code,
            self.message,
            effective_policy=self.resolution["effective"],
            sources=self.resolution["sources"],
            **self.extra,
        )


def check_key(
    resolution: Dict[str, Any],
    *,
    personal: bool,
    expires_at: Any,
    creating: bool,
    expiry_changed: bool,
    now: Any,
    allowed_cidrs: Optional[Sequence[str]] = None,
    cidrs_changed: bool = False,
) -> None:
    """Raise `KeyRefused` when the effective policy refuses this key.

    `creating`: a new key (the level and personal-key checks apply only
    then; a rotation's successor is one). `expires_at` and `allowed_cidrs`:
    the key's values after the write. `expiry_changed` / `cidrs_changed`:
    the request sets or clears them (always true for a new key). The
    platform service key never comes here."""
    effective = resolution["effective"]
    enforced = effective["mode"] == "enforce"
    if creating and enforced and level_rank(effective["min_assurance"]) > level_rank(EXCEPTION_LEVEL):
        raise KeyRefused(
            "key_refused_by_identity_policy",
            f"The identity policy of this group requires credential level {effective['min_assurance']} "
            "and refuses calls below it; an API key reaches bound_key at most. Use workload identity.",
            resolution,
        )
    if creating and personal and not effective["allow_user_keys"]:
        raise KeyRefused(
            "user_key_not_allowed",
            "The identity policy of this group does not accept personal API keys.",
            resolution,
        )
    clears = (cidrs_changed and not allowed_cidrs) or (expiry_changed and expires_at is None)
    if (
        enforced
        and effective["min_assurance"] == EXCEPTION_LEVEL
        and (creating or clears)
        and (not allowed_cidrs or expires_at is None)
    ):
        raise KeyRefused(
            "key_network_binding_required",
            "The identity policy of this group requires bound_key: an API key here needs allowed_cidrs "
            "(the networks it may be used from) and an expiry.",
            resolution,
        )
    if allowed_cidrs and (creating or cidrs_changed) and is_lowered(resolution):
        min_prefix = resolution.get("min_prefix") or DEFAULT_MIN_PREFIX
        wide = wider_entries(allowed_cidrs, min_prefix)
        if wide:
            raise KeyRefused(
                "allowed_cidrs_too_wide",
                f"Under a lowered production floor every range must be at least a /{min_prefix['ipv4']} "
                f"(IPv4) or a /{min_prefix['ipv6']} (IPv6): " + ", ".join(str(w) for w in wide),
                resolution,
                entries=list(wide),
                min_ipv4_prefix_length=min_prefix["ipv4"],
                min_ipv6_prefix_length=min_prefix["ipv6"],
            )
    if not expiry_changed:
        return
    ceilings = [c for c in (effective["max_key_ttl_days"],) if c is not None]
    if personal:
        ceilings.append(resolution["max_user_key_ttl_days"])
    if not ceilings:
        return
    ceiling = min(ceilings)
    if expires_at is None:
        raise KeyRefused(
            "key_expiry_required",
            f"This key needs an expiry: it may live at most {ceiling} days.",
            resolution,
        )
    if _aware(expires_at) > now + timedelta(days=ceiling):
        raise KeyRefused(
            "key_expiry_exceeds_ceiling",
            f"This key may live at most {ceiling} days; the expiry requested is later.",
            resolution,
        )


# ---------------------------------------------------------------------------
# SQL shared by the gate and the identity routes
# ---------------------------------------------------------------------------

#: The CTE the aggregations over an AI System read through: the system and
#: every group below it, in the tenant.
SUBTREE_CTE = """
WITH RECURSIVE subtree AS (
    SELECT id FROM resource_groups WHERE tenant_id = :tenant_id AND id = :ai_system_id
  UNION ALL
    SELECT rg.id FROM resource_groups rg JOIN subtree s ON rg.parent_group_id = s.id
     WHERE rg.tenant_id = :tenant_id
)
"""


def since_clause(db: Any, column: str, days: int) -> Tuple[str, Dict[str, Any]]:
    """`<column> >= <days ago>`, on the database clock where the database
    has one worth the name (Postgres); SQLite (the unit tests) is handed the
    process clock."""
    if db.get_bind().dialect.name == "postgresql":
        return f"{column} >= now() - make_interval(days => :lookback_days)", {"lookback_days": days}
    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
    # SQLite holds a timestamp as text in this format (SQLAlchemy's).
    return f"{column} >= :since", {"since": since.strftime("%Y-%m-%d %H:%M:%S.%f")}


def since_datetime_clause(db: Any, column: str, since: datetime) -> Tuple[str, Dict[str, Any]]:
    """`<column> >= <since>`: a bound timestamp (SQLite is handed it in its
    stored text format)."""
    if db.get_bind().dialect.name == "postgresql":
        return f"{column} >= :since", {"since": since}
    naive = since.astimezone(timezone.utc).replace(tzinfo=None) if since.tzinfo else since
    return f"{column} >= :since", {"since": naive.strftime("%Y-%m-%d %H:%M:%S.%f")}


def now_clause(db: Any) -> Tuple[str, Dict[str, Any]]:
    """The current time in SQL: the database clock on Postgres, the process
    clock (in SQLite's stored format) on SQLite."""
    if db.get_bind().dialect.name == "postgresql":
        return "now()", {}
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    return ":now_ts", {"now_ts": now.strftime("%Y-%m-%d %H:%M:%S.%f")}


#: Between a Brutor token's own id and the credential it was exchanged from,
#: in its reference (`brutor_token:<jti>←<parent>`).
BRUTOR_TOKEN_PARENT_SEPARATOR = "←"


def credential_group_sql(db: Any, alias: str) -> str:
    """The reference a credential is listed under: a Brutor token's parent
    reference (the text after the separator), every other reference as it
    is."""
    ref, kind = f"{alias}.credential_ref", f"{alias}.credential_kind"
    sep = BRUTOR_TOKEN_PARENT_SEPARATOR
    if db.get_bind().dialect.name == "postgresql":
        parent = f"split_part({ref}, '{sep}', 2)"
        has_parent = f"strpos({ref}, '{sep}') > 0"
    else:
        parent = f"substr({ref}, instr({ref}, '{sep}') + 1)"
        has_parent = f"instr({ref}, '{sep}') > 0"
    return f"(CASE WHEN {kind} = 'brutor_token' AND {has_parent} THEN {parent} ELSE {ref} END)"


def credential_call_counts(
    db: Any, window: str, params: Mapping[str, Any]
) -> Tuple[Dict[str, int], Dict[str, int]]:
    """Calls of an AI System's subtree inside `window` (a condition on
    `pl.timestamp`) by credential level and by the policy's verdict. A
    credential exchange (a token exchange, an MCP OAuth proxy or
    service-token grant) is not one of its calls (`is_identity_call_sql`).
    `params` carries `tenant_id`, `ai_system_id` and the window's own."""
    from sqlalchemy import text

    from app.constants.identity import CREDENTIAL_POLICY_OUTCOMES
    from app.services.governed_calls import is_identity_call_sql

    rows = db.execute(
        text(
            SUBTREE_CTE
            + f"""
            SELECT pl.credential_assurance, pl.credential_policy_outcome, COUNT(*) AS calls
              FROM proxy_logs pl
             WHERE pl.tenant_id = :tenant_id
               AND pl.resource_group_id IN (SELECT id FROM subtree)
               AND {window}
               AND pl.credential_kind IS NOT NULL
               AND {is_identity_call_sql("pl")}
             GROUP BY pl.credential_assurance, pl.credential_policy_outcome
            """
        ),
        dict(params),
    ).fetchall()
    by_level = {level: 0 for level in CREDENTIAL_LEVELS}
    by_level["outside_ladder"] = 0
    outcomes = {o: 0 for o in CREDENTIAL_POLICY_OUTCOMES}
    for level, outcome, n in rows:
        by_level[level if level in by_level else "outside_ladder"] += int(n)
        if outcome in outcomes:
            outcomes[outcome] += int(n)
    return by_level, outcomes


def network_attributed_share(by_level: Mapping[str, int]) -> Optional[float]:
    """Calls at `bound_key` over the calls on the ladder; None without any."""
    on_ladder = sum(int(by_level.get(level, 0)) for level in CREDENTIAL_LEVELS)
    if not on_ladder:
        return None
    return int(by_level.get(EXCEPTION_LEVEL, 0)) / on_ladder


# ---------------------------------------------------------------------------
# Refused network classes: the core's request-path rule, decided here too
# ---------------------------------------------------------------------------
#
# The core judges an API key used from a network class its effective policy
# refuses (`key_refused_network_classes`) by the policy's mode: in audit mode
# a matching call is recorded as "would refuse", in enforce mode it is
# refused. The
# four classes decided from the address alone need nothing else; `cloud` and
# `other` are told apart only by the published cloud IP ranges, so a rule
# naming either fails closed while the ranges are missing, incomplete or
# stale. This plane decides the same cases (the shared resolver fixture) to
# tell an administrator whether such a rule can be enforced right now.

#: The only credential kind the rule judges.
KEY_RULE_KINDS: Tuple[str, ...] = ("api_key",)
#: Classes decided from the address alone.
CLASSES_WITHOUT_RANGE_DATA: Tuple[str, ...] = ("loopback", "private", "cgnat", "link_local")
#: Classes only the cloud IP ranges tell apart.
CLASSES_NEEDING_RANGE_DATA: Tuple[str, ...] = ("cloud", "other")
#: A range file fetched longer ago than this is stale.
RANGES_STALE_AFTER_DAYS = 30
#: Older than this, the core raises its range-age alert at `medium`.
RANGES_WARNING_AFTER_DAYS = 14
#: Older than this, the alert is `critical`.
RANGES_CRITICAL_AFTER_DAYS = 25
#: A fetch time further ahead of the clock than this is stale.
RANGES_FUTURE_SLACK_S = 24 * 3600
#: A range file's age levels, freshest first (the core's status `level`).
RANGE_AGE_LEVELS: Tuple[str, ...] = ("fresh", "warning", "critical", "stale")
#: The rule's outcome for a call it would refuse, per policy mode. A mode
#: that is neither is `enforce` (fail closed).
KEY_RULE_OUTCOMES: Tuple[Tuple[str, str], ...] = (("enforce", "refused"), ("audit", "would_refuse"))
REASON_NETWORK_CLASS_REFUSED = "network_class_refused"
REASON_NETWORK_CLASS_UNVERIFIED = "network_class_unverified"
CODE_NETWORK_CLASS_REFUSED = "API_KEY_NETWORK_CLASS_REFUSED"
CODE_NETWORK_CLASS_UNVERIFIED = "API_KEY_NETWORK_CLASS_UNVERIFIED"


def range_age(age_seconds: int) -> Dict[str, Any]:
    """`{level, usable, alert_severity}` of a range file fetched
    `age_seconds` ago (negative: ahead of the clock), as the core judges it.
    Each threshold is "older than": a file exactly 14 days old is fresh."""
    day = 24 * 3600
    if age_seconds < -RANGES_FUTURE_SLACK_S or age_seconds > RANGES_STALE_AFTER_DAYS * day:
        level = "stale"
    elif age_seconds > RANGES_CRITICAL_AFTER_DAYS * day:
        level = "critical"
    elif age_seconds > RANGES_WARNING_AFTER_DAYS * day:
        level = "warning"
    else:
        level = "fresh"
    severity = {"fresh": None, "warning": "medium", "critical": "critical", "stale": "critical"}[level]
    return {"level": level, "usable": level != "stale", "alert_severity": severity}


def _provider_usable(provider: Mapping[str, Any]) -> bool:
    """A listed provider counts when it loaded, is not stale, and its age
    level (when the status carries one) is a known level short of `stale`."""
    if not provider.get("loaded") or provider.get("stale"):
        return False
    if "level" not in provider:
        return True
    level = provider.get("level")
    return level in RANGE_AGE_LEVELS and level != "stale"


def ranges_usable(classification: Optional[Mapping[str, Any]]) -> bool:
    """Whether the core's classification status lets it tell `cloud` from
    `other`: the range directory configured and readable, at least one
    provider listed, and every listed provider loaded and not stale."""
    ranges = (classification or {}).get("cloud_ranges") or {}
    providers = ranges.get("providers") or []
    return bool(
        ranges.get("configured")
        and ranges.get("error") is None
        and providers
        and all(_provider_usable(p) for p in providers)
    )


def key_network_class_decision(
    *,
    credential_kind: str,
    mode: str,
    refused_classes: Sequence[str],
    network_class: Optional[str],
    classification: Optional[Mapping[str, Any]],
) -> Dict[str, Optional[str]]:
    """`{outcome: allowed | refused | would_refuse, code, reason}` for one
    call under a policy of `mode`: what `enforce` refuses, `audit` serves and
    records as `would_refuse`, with the same code and reason. A mode that is
    neither decides as `enforce`."""
    outcome = "would_refuse" if mode == "audit" else "refused"
    allowed: Dict[str, Optional[str]] = {"outcome": "allowed", "code": None, "reason": None}
    refused: Dict[str, Optional[str]] = {
        "outcome": outcome, "code": CODE_NETWORK_CLASS_REFUSED, "reason": REASON_NETWORK_CLASS_REFUSED,
    }
    unverified: Dict[str, Optional[str]] = {
        "outcome": outcome, "code": CODE_NETWORK_CLASS_UNVERIFIED, "reason": REASON_NETWORK_CLASS_UNVERIFIED,
    }
    if credential_kind not in KEY_RULE_KINDS or not refused_classes:
        return allowed
    if network_class is None:
        return unverified
    if network_class in CLASSES_WITHOUT_RANGE_DATA:
        return refused if network_class in refused_classes else allowed
    if not set(refused_classes) & set(CLASSES_NEEDING_RANGE_DATA):
        return allowed
    if not ranges_usable(classification):
        return unverified
    return refused if network_class in refused_classes else allowed
    if not set(refused_classes) & set(CLASSES_NEEDING_RANGE_DATA):
        return allowed
    if not ranges_usable(classification):
        return unverified
    return refused if network_class in refused_classes else allowed


# --- the write (the REST endpoint's and configuration as code's) -------------

#: The audit action of a group's identity policy write.
AUDIT_ACTION = "resource_group.identity_policy.update"


def normalize_policy(policy: Any) -> Optional[Dict[str, Any]]:
    """An explicit identity policy as it is stored (every field with its
    value; None clears). A dict is validated as the admin API's body is;
    a validation error is raised as pydantic raises it."""
    if policy is None:
        return None
    from app.api.v1.models.admin.identity_policy import IdentityPolicyModel

    if not isinstance(policy, IdentityPolicyModel):
        policy = IdentityPolicyModel.model_validate(policy)
    return policy.model_dump()


def refuse_unknown_issuers(db: Any, tenant_id: str, issuers: Optional[Sequence[str]]) -> None:
    """422 `identity_policy_unknown_issuer` when `issuers` names an identity
    provider that is not a workload issuer of the tenant."""
    unknown = unknown_issuers(db, tenant_id, issuers)
    if unknown:
        raise Refusal(
            422,
            "identity_policy_unknown_issuer",
            "allowed_issuers names identity providers that are not workload issuers of this tenant",
            issuers=unknown,
        )


def check_group_policy(db: Any, tenant_id: str, chain: Sequence[Any], policy: Optional[Mapping[str, Any]]) -> None:
    """The save-time checks of a group's explicit `policy` (stored form):
    its issuers are workload issuers of the tenant (422
    `identity_policy_unknown_issuer`), and it relaxes nothing the group
    inherits (422 `identity_policy_below_floor`, every field named).

    `chain` is the group's chain, root first, the group last: for a stored
    group `group_chain(group)`; for a group not created yet, its parent's
    chain and a transient group (not added to the session) with the
    attributes it will have (`group_type`, `lifecycle_stage`,
    `eu_ai_act_risk_tier`, `system_kind`; any id)."""
    if policy is None:
        return
    refuse_unknown_issuers(db, tenant_id, policy.get("allowed_issuers"))
    groups = list(chain)
    names = {g.id: g.name for g in groups}
    floor = resolve_chain(db, tenant_id, groups, without_own_policy=True)
    refused = looser_fields(policy, floor["effective"])
    if refused:
        sources = named_sources(floor["sources"], names)
        problems = [
            {"field": field, "requested": policy[field], "floor": floor["effective"][field], "source": sources[field]}
            for field in refused
        ]
        raise Refusal(
            422,
            "identity_policy_below_floor",
            "The policy relaxes what this group inherits: " + ", ".join(refused),
            problems=problems,
        )


def set_group_policy(request: Any, db: Any, admin: Any, admin_type: Any, tenant_id: str, group: Any,
                     policy: Any, audit: Any, logger: Any) -> Optional[Dict[str, Any]]:
    """Store the group's explicit identity policy (None clears it) after its
    save-time checks, audited, the gateway told at the commit. The caller
    commits. Answers the stored policy."""
    from app.core.sync_bridge import block_on
    from app.middleware.trusted_proxies import client_ip
    from app.services.cache_invalidation import invalidate_proxy_cache

    new = normalize_policy(policy)
    check_group_policy(db, tenant_id, group_chain(group), new)
    before = group.identity_policy
    group.identity_policy = new
    db.flush()
    block_on(invalidate_proxy_cache(request, "resource_group", tenant_id, group.id, action="update"))
    audit.log(
        action=AUDIT_ACTION,
        admin=admin,
        admin_type=admin_type,
        tenant_id=tenant_id,
        success=True,
        resource_type="resource_group",
        resource_id=group.id,
        details={"group_name": group.name, "before": before, "after": new},
        ip_address=client_ip(request),
        user_agent=request.headers.get("user-agent"),
        request_method=request.method,
        request_path=str(request.url.path),
        db=db,
    )
    logger.info("Identity policy updated", context={"group_id": group.id, "cleared": new is None})
    return new
