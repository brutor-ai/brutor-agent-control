# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Behaviour hooks.

A behaviour hook is a place where Community Edition code hands over to an
Enterprise Edition behaviour that used to be written inline in it. The
Community code names the point and says what it does when nobody is
registered there; the Enterprise side registers the behaviour. The Community
module then imports nothing of the Enterprise feature.

The points are a closed list, defined here with their contracts:

`MCP_SERVER_DEPLOYMENT_TEARDOWN` — called as `hook(server=..., logger=...)`
by MCP server delete, before the row is deleted. Every registered hook is
called. A hook that raises does not stop the delete (the caller logs it).
With none registered nothing is torn down: the composition has no
deployments.

`MCP_CATALOG_CONTAINER_GATE` and `MCP_CATALOG_CONTAINER_INSTALL` — the
containerised step of a catalog import, asked for with `deploy_container`.
One hook each. The gate is called as `gate(db=..., tenant_id=..., logger=...)`
before anything is written and refuses by raising `HTTPException`. The
install is called as `install(db=..., entry=..., mcp_server=...,
tenant_id=..., env_values=..., logger=...)` after the rows exist and returns
an object with `deployed` (bool), `deployment_id` and `diagnose` (a callable
for the capability probe's `diagnose`, or None); it does not raise. With
either missing, the import refuses a containerised install by name
(`enterprise_edition_feature`) and writes nothing.

`SYSTEM_OPS_DEPENDENCY_PROBES` — called as `await hook()` by the System
Operations overview, beside its own probes; returns a card or None. Every
registered hook is called; with none, only the Community dependencies are
probed.

`SYSTEM_OPS_CONNECTION_POOLS` — called as `hook(db=..., tenant_id=...)` by
the connections page; returns a list of entries, shown after the Community
infrastructure entries and before the model providers.

`LLM_PROVIDER_CATALOG_ROW` — called as `hook(obj=..., key=...)` by the
provider-catalog seed for every row it inserts or refreshes, before the
flush; `obj` is the `llm_provider_catalog` row and `key` its provider key.
Every registered hook is called, and one that raises fails the seed. With
none registered the row keeps the columns the seed itself wrote: no provider
advertises a usage import.

`TENANT_QUOTA_COUNTS` — called as `hook(db=..., tenant_id=...)` by the tenant
quota check (`TenantService.check_quota`); returns a mapping of resource type
to a function of no arguments that counts the tenant's rows of that type.
Every registered hook is called; a type the Community check counts itself is
not replaced. With none registered only the Community resource types are
counted, and a quota on any other type has nothing to count: the composition
has no such resource.

`TENANT_QUOTA_CEILINGS` — called as `hook(db=..., tenant=...,
resource_type=..., count=...)` by the tenant quota check, for a resource type
it can count, before it compares the count with the tenant's own quota;
`count` is the function of no arguments that counts the tenant's rows of that
type. Every registered hook is called; one refuses the creation by raising
`HTTPException`. With none registered the tenant's own quota is the only
bound: the Community Edition has nothing above a tenant.

`TENANT_STATUS_CHECKS` — called as `hook(tenant=...)` by
`TenantService.validate_tenant` for a tenant that exists, is active and is
not suspended. Every registered hook is called; one refuses the tenant by
raising `HTTPException`. With none registered such a tenant is valid: the
Community Edition has one tenant and no trial.

`TENANT_REQUEST_CHECKS` — called as `hook(db=..., tenant_id=..., does=...,
request=...)` by `app/services/tenant/standing.py`, its one caller, for a
request of a tenant's own credential. `does` is what the request does
(`read`, `session`, `write`) where the caller knows it; else None, and
`request` is the request, not yet routed. Every registered hook is called; one
refuses the request by raising `Refusal`. With none registered a tenant that is
valid may do everything its administrators may.

`TENANT_WORK_HOLDS` — called as `hook(work=...)` by
`app/services/tenant/standing.py`, its one caller, where a scheduler picks what
is due; `work` is the class of the job (that module's words). Returns the
condition on `tenants` under which that work of a tenant waits, or None. Every
registered hook is called and each condition holds work back. With none
registered no work waits for a reason of the installation's.

`TENANT_COUNTED_WRITES` — called as `hook(db=...)` by
`app/services/tenant/counted_writes.py`, its one caller, before a session
writes resource groups or identity providers, whoever writes them. For a count
that a change of a row can raise as well as a new row (an AI System that goes
into production), so that no route has to ask. Every registered hook is called,
with what is about to be written in `db.new`, `db.dirty` and `db.deleted`; one
refuses the write by raising `Refusal`. With none registered nothing is asked.

`LLM_MODEL_SAVE_CHECKS` — called as `hook(provider=..., row=...)` by the
model create and update endpoints, before anything is written; `provider` is
the key of the provider the row will have and `row` a mapping of the fields
the hook may ask about as they will be (`supports_batch`). Every registered
hook is called; one refuses the save by raising `HTTPException`. With none
registered nothing more is asked of a row: the Community gateway has no
batch API, and `supports_batch` says only what the provider offers.

`TENANT_SETTINGS_KEPT_KEYS` — called as `hook()` by the tenant update
(`PATCH /admin/tenants/current` and tenant management's update of any
tenant), when the update names `settings`; returns the keys of
`tenants.settings` that have a route of their own. Every registered hook is
called. Those keys are left as they are stored, whatever the update says of
them, for every caller. With none registered every key of `settings` is the
administrator's to write: the Community Edition keeps nothing there.

`PORTAL_ADDRESS` — one hook, called as `hook()` where Community code
writes an address of the User Portal: the OAuth redirect URI of an MCP
server (seeded, or imported from the catalog) and the sign-in link of the
welcome email. Returns the Portal's base URL as a browser reaches it,
without a trailing slash, or None when none is configured. With none
registered there is no Portal: the Community Edition has none, and reads no
setting for one (`portal_public_url()` below is how the three places ask).

`TENANT_ADDRESS` — one hook, called as `hook(tenant_id=..., surface=...,
db=...)` by `app/services/tenant/address.py`, its one caller, where an address
is written down for a tenant: `surface` is `console`, `gateway` or `portal`,
`db` a session or None. Returns the tenant's own base URL for it, or None when
the tenants of this installation have no addresses of their own. With none
registered none has: the installation's one address is written.

`OWN_AUDIENCES` — one hook, called as `hook(db=..., tenant_id=...)` by
`app/services/workload_audience.py`, its one caller, when an identity provider
or a partner's credential is saved and when a partner's token is used. Returns
what the tenant's outside identities have to be made for (`OwnAudiences`
there), or None when the tenants of this installation have no addresses of
their own. With none registered none has: any audience may be written.

`TENANT_ADMINS_NEED_SECOND_FACTOR` — one hook, called as `hook()` by
`app/services/mfa/policy.py`, its one caller. Returns whether this installation
demands a second factor of the administrators of every tenant, whatever the
tenant chose. With none registered the tenant's own policy is the rule.

`TENANT_ADMIN_CREATION_CHECKS` — called as `hook(tenant_id=...)` by the route
that makes a tenant's administrator with a password that the caller chose
(`POST /v1/admin/users/tenant`), before it makes one. Every registered hook is
called; one refuses by raising `Refusal`, where a new administrator chooses
the password (they are invited). With none registered the caller chooses it.

`TENANT_ADMIN_PASSWORD_CHECKS` — called as `hook(tenant_id=...)` by the route
that changes a tenant's administrator (`PATCH /v1/admin/users/tenant/{id}`)
before it sets a password for somebody else. Every registered hook is called;
one refuses by raising `Refusal`, where administrators choose their own
password. With none registered the caller sets it.

`TENANT_ADMIN_PASSWORD_CHANGED` — called as `hook(db=..., admin=...)` after an
administrator changed their own password and it was committed
(`POST /v1/admin/users/me/change-password`). With none registered nothing more
happens.

`TENANT_ADMIN_ADDRESS_CHANGED` — called as `hook(db=..., admin=..., before=...,
by=...)` after the e-mail address of a tenant's administrator was changed
(`PATCH /v1/admin/users/tenant/{id}`) and it was committed: `before` is the
address it had, `by` the administrator who changed it. With none registered
nothing more happens.

`TENANT_PLAN` — one hook, called as `hook(db=..., tenant_id=...)` wherever
Community code writes or names a part of an Enterprise feature for one tenant
(`app/services/tenant/plan.py`, the one caller). Returns None when the
tenants of this installation have no plan: nothing more is asked. Otherwise
it returns the tenant's plan (`TenantPlan` there): what it gives of each
feature, and the refusal of what it does not. With none registered no tenant
has a plan: the Community Edition has no Enterprise feature to ask about.

`TENANT_MAIL` — one hook, called as `hook()` by `app/services/tenant/mails.py`,
before a mail goes that a tenant's own action causes. Returns what counts the
tenants' mails (`may_send`, `may_tell`, `may_notify`), or None where nobody
counts them. With none registered every mail goes.

`TENANT_OUTGOING` — one hook, called as `hook()` by
`app/services/tenant/outgoing.py`, before the control plane calls an address
that a tenant typed. Returns what counts those calls (`place`, `more`), or
None where nobody does. With none registered every call goes.

`TENANT_OUTBOUND` — one hook, called as `hook(tenant_id=...)` by
`app/services/outbound_policy.py`, its one caller, before anything is connected
to that a tenant's setting names; `tenant_id` is None for work of no tenant.
Returns None when the setting `BRUTOR_OUTBOUND_ALLOW_HOSTS` is everybody's.
Otherwise a `TenantOutbound` (that module): what is allowed this tenant besides
public addresses, and what nobody is. It does not raise: what cannot be read
allows nothing. With none registered the setting holds.

`TENANT_NETWORKS` — one hook, called as `hook(tenant_id=...)` by
`app/services/tenant_networks.py`, before anything is connected to and when an
address is saved; `tenant_id` is None for work of no tenant. Returns None where
no address belongs to a private network, else a `Networks` (that module): where
each address leads. It does not raise: rules that cannot be read stop every
call. With none registered there are no private networks.

**Value points.** Five points add values to a vocabulary the Community
Edition owns: names that are stored in the one schema and that an Enterprise
feature writes beside the Community ones. Every registered hook is called,
and what they return is added after the Community values. The Community
values are the Community modules' own constants; this module holds none of
an Enterprise feature's. `vocabulary(point)` answers both halves apart:

* `community` is what every Community request validator, `Literal` and
  picker accepts, whatever is registered. A value an extension adds is
  written only through that extension's own routes.
* `all` is the Community values and the registered ones: what a model's
  validator accepts (an extension writes through the models), and what a
  Community response that echoes stored rows must be able to carry.

A registered value must be a lower-case name (`[a-z][a-z0-9_]*`), may not be
a Community value, and may not be added twice: a hook that breaks this is an
error when its point is read, as is a hook that returns something of
another shape.

`GRANT_ACTION_TYPES` — called as `hook()`; returns an iterable of action
types an agent grant may have beyond the Community ones (`llm_call`,
`mcp_tool`, `a2a_call`, `skill_exec`). With none registered a grant has
the Community action types only.

`ARGUMENT_POLICY_SURFACES` — called as `hook()`; returns an iterable of
`(surface, severities)` pairs: a surface an argument policy may be on beyond
the Community ones, with the policy severities that surface can carry out
(a non-empty subset of `deny`, `approval_required`, `warn`). With none
registered a policy has the Community surfaces only.

`GUARDRAIL_SURFACES` — called as `hook()`; returns an iterable of surface
tokens a guardrail check may name beyond the ones the gateway asks for on
Community traffic (`app.constants.guardrail_surfaces`), in a check's surface
list and as a key of its per-surface overrides. With none registered a check
names the Community surfaces only.

`ASSURANCE_REPORT_SECTIONS` — the sections an extension adds to an AI
System's Assurance Report (`extension_sections`). Each hook is a
`ReportSection` (below): the section's key, title and feature, declared
when the extension is composed, and `build`, called as `build(db=...,
tenant_id=..., system=..., period=...)` for one report, where `period` is
`{"start", "end", "hours"}` (aware datetimes and the period's length).
`build` returns the section, a mapping of the report schema's
`extension_sections` item with the declared key and feature, or None when it
has nothing to say for that system. Every registered hook is called
(`assurance_report_sections()` below). A declaration of another shape, a key
given twice or more than `MAX_REPORT_SECTIONS` sections is refused when the
extension is composed. What `build` returns is the report's to check: a
hook that raises, or a section the report refuses, never breaks the report
(`app/services/ai_system_assurance.py`). With none registered the report has
its Community sections only.

`RUN_POLICY_PROVENANCES` — called as `hook()`; returns an iterable of
`(provenance, action_prefix)` pairs: where a run step was recorded from
beyond the Community provenances (`gateway_observed`, `delegate_reported`),
with the prefix (`<name>:`) of the action names steps of that provenance
carry. With none registered a run step has a Community provenance.

`RUN_POLICY_FACT_SOURCE_TRUST` — called as `hook(db=..., tenant_id=...,
ai_system_id=..., action=...)` for the action of a registered family (an
action prefix of `RUN_POLICY_PROVENANCES`); returns True when the AI System
declares that action a trusted fact source now, False when it does not, and
None when the action is not of the hook's family. The fact-extractor test
panel reads it (`app/api/v1/endpoints/admin/ai_system_run_policies.py`); the
gateway reads the declaration itself. With none registered, or none that
answers a boolean, the source is not trusted.

`RUN_POLICY_SESSION_PATHS` — called as `hook(db=..., tenant_id=...,
system=...)` for one AI System; returns True when a human session can act
in the system (an end-user surface serves it), False when it cannot. Every
registered hook is called; a session path exists when one answers True. A
provider that cannot tell answers True; one that raises or returns
something other than a boolean counts as True too (a path nobody can rule
out is a path). With none registered no session can act in a system: a
Community gateway serves no end-user session surface. The save-time checks
of run policies read it (`app/services/run_policy_checks.py`).

`HOOKS` is process-wide, as the other registries read inside a request are
(`composition/extensions.py`). It starts empty: this package defines the
points and no behaviour. The Enterprise Edition's extension registers its
behaviours (`Extension.hooks`); a Community Edition has none, and
`tests/test_behaviour_hooks.py` holds what each point does then.

A behaviour that an extension registered and that fails is an error where
the point's contract says so; none is skipped because its module could not
be imported.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from app.composition.features import ENTERPRISE_FEATURES

MCP_SERVER_DEPLOYMENT_TEARDOWN = "mcp_server.deployment_teardown"
MCP_CATALOG_CONTAINER_GATE = "mcp_catalog.container_install_gate"
MCP_CATALOG_CONTAINER_INSTALL = "mcp_catalog.container_install"
SYSTEM_OPS_DEPENDENCY_PROBES = "system_ops.dependency_probes"
SYSTEM_OPS_CONNECTION_POOLS = "system_ops.connection_pools"
LLM_PROVIDER_CATALOG_ROW = "llm_provider_catalog.row"
TENANT_QUOTA_COUNTS = "tenant.quota_counts"
TENANT_QUOTA_CEILINGS = "tenant.quota_ceilings"
TENANT_STATUS_CHECKS = "tenant.status_checks"
TENANT_REQUEST_CHECKS = "tenant.request_checks"
TENANT_WORK_HOLDS = "tenant.work_holds"
TENANT_COUNTED_WRITES = "tenant.counted_writes"
LLM_MODEL_SAVE_CHECKS = "llm_model.save_checks"
TENANT_SETTINGS_KEPT_KEYS = "tenant.settings_kept_keys"
PORTAL_ADDRESS = "portal.address"
TENANT_ADDRESS = "tenant.address"
GRANT_ACTION_TYPES = "grant.action_types"
ARGUMENT_POLICY_SURFACES = "argument_policy.surfaces"
GUARDRAIL_SURFACES = "guardrail.surfaces"
ASSURANCE_REPORT_SECTIONS = "assurance_report.sections"
RUN_POLICY_PROVENANCES = "run_policy.provenances"
RUN_POLICY_FACT_SOURCE_TRUST = "run_policy.fact_source_trust"
RUN_POLICY_SESSION_PATHS = "run_policy.session_paths"
TENANT_PLAN = "tenant.plan"
OWN_AUDIENCES = "tenant.own_audiences"
TENANT_OUTBOUND = "tenant.outbound"
TENANT_NETWORKS = "tenant.networks"
TENANT_MAIL = "tenant.mail"
TENANT_OUTGOING = "tenant.outgoing"
TENANT_ADMINS_NEED_SECOND_FACTOR = "tenant.admins_need_second_factor"
TENANT_ADMIN_CREATION_CHECKS = "tenant.admin_creation_checks"
TENANT_ADMIN_PASSWORD_CHECKS = "tenant.admin_password_checks"
TENANT_ADMIN_PASSWORD_CHANGED = "tenant.admin_password_changed"
TENANT_ADMIN_ADDRESS_CHANGED = "tenant.admin_address_changed"

# point -> does it take one hook only?
HOOK_POINTS: Dict[str, bool] = {
    MCP_SERVER_DEPLOYMENT_TEARDOWN: False,
    MCP_CATALOG_CONTAINER_GATE: True,
    TENANT_ADMINS_NEED_SECOND_FACTOR: True,
    TENANT_ADMIN_CREATION_CHECKS: False,
    TENANT_ADMIN_PASSWORD_CHECKS: False,
    TENANT_ADMIN_PASSWORD_CHANGED: False,
    TENANT_ADMIN_ADDRESS_CHANGED: False,
    MCP_CATALOG_CONTAINER_INSTALL: True,
    SYSTEM_OPS_DEPENDENCY_PROBES: False,
    SYSTEM_OPS_CONNECTION_POOLS: False,
    LLM_PROVIDER_CATALOG_ROW: False,
    TENANT_QUOTA_COUNTS: False,
    TENANT_QUOTA_CEILINGS: False,
    TENANT_STATUS_CHECKS: False,
    TENANT_REQUEST_CHECKS: False,
    TENANT_WORK_HOLDS: False,
    TENANT_COUNTED_WRITES: False,
    LLM_MODEL_SAVE_CHECKS: False,
    TENANT_SETTINGS_KEPT_KEYS: False,
    PORTAL_ADDRESS: True,
    TENANT_ADDRESS: True,
    GRANT_ACTION_TYPES: False,
    ARGUMENT_POLICY_SURFACES: False,
    GUARDRAIL_SURFACES: False,
    ASSURANCE_REPORT_SECTIONS: False,
    RUN_POLICY_PROVENANCES: False,
    RUN_POLICY_FACT_SOURCE_TRUST: False,
    RUN_POLICY_SESSION_PATHS: False,
    TENANT_PLAN: True,
    OWN_AUDIENCES: True,
    TENANT_OUTBOUND: True,
    TENANT_NETWORKS: True,
    TENANT_MAIL: True,
    TENANT_OUTGOING: True,
}


@dataclass(frozen=True)
class HookSpec:
    """One behaviour registered at a hook point.

    `name` is unique and stable. `point` is one of `HOOK_POINTS`. `call` is
    the behaviour, with the signature the point's contract gives. `feature`
    is the Enterprise Edition feature the behaviour belongs to, or None.
    """

    name: str
    point: str
    call: Callable[..., Any]
    feature: Optional[str] = None


class HookRegistry:
    """The behaviours registered at each hook point, in registration order."""

    def __init__(self, specs: Iterable[HookSpec] = ()) -> None:
        self._specs: Dict[str, HookSpec] = {}
        self.register(specs)

    def register(self, specs: Iterable[HookSpec]) -> None:
        """Add hooks. All of them, or none.

        Refuses a name that is empty or padded, an unknown point, a `call`
        that is not callable, a feature that is not an Enterprise Edition
        feature, a different hook under a name already taken, and a second
        hook at a point that takes one. The same hook registered again is
        skipped (the same extension composed into a second application).
        """
        merged = dict(self._specs)
        for spec in specs:
            if not isinstance(spec.name, str) or not spec.name or spec.name != spec.name.strip():
                raise ValueError(f"hooks: name is empty or padded: {spec.name!r}")
            if spec.point not in HOOK_POINTS:
                raise ValueError(f"hooks: unknown hook point: {spec.point!r}")
            if not callable(spec.call):
                raise ValueError(f"hooks: {spec.name} is not callable")
            if spec.feature is not None and spec.feature not in ENTERPRISE_FEATURES:
                raise ValueError(f"hooks: {spec.name}: not an Enterprise Edition feature: {spec.feature!r}")
            present = merged.get(spec.name)
            if present is not None:
                if present == spec:
                    continue
                raise ValueError(f"hooks: a different hook is already registered as {spec.name}")
            if HOOK_POINTS[spec.point] and any(other.point == spec.point for other in merged.values()):
                raise ValueError(f"hooks: {spec.point} takes one hook, and has one")
            if spec.point == ASSURANCE_REPORT_SECTIONS:
                _check_report_section(spec, merged.values())
            merged[spec.name] = spec
        self._specs = merged

    def specs(self) -> Tuple[HookSpec, ...]:
        return tuple(self._specs.values())

    def all(self, point: str) -> Tuple[Callable[..., Any], ...]:
        """Every behaviour registered at `point`; empty when there is none."""
        if point not in HOOK_POINTS:
            raise ValueError(f"hooks: unknown hook point: {point!r}")
        return tuple(spec.call for spec in self._specs.values() if spec.point == point)

    def one(self, point: str) -> Optional[Callable[..., Any]]:
        """The behaviour registered at a point that takes one, or None."""
        if not HOOK_POINTS.get(point, False):
            raise ValueError(f"hooks: not a point that takes one hook: {point!r}")
        found = self.all(point)
        return found[0] if found else None


# The registry the application reads. It starts empty: every behaviour is
# registered by an extension (`Extension.hooks`).
HOOKS = HookRegistry()


# ---------------------------------------------------------------------------
# Value points: the shared vocabulary
# ---------------------------------------------------------------------------

# Where a run step was recorded from, in the Community Edition: the gateway
# saw it, or the agent's delegate reported it.
COMMUNITY_RUN_PROVENANCES: Tuple[str, ...] = ("gateway_observed", "delegate_reported")

_NAME = re.compile(r"[a-z][a-z0-9_]*")
_ACTION_PREFIX = re.compile(r"[a-z][a-z0-9_]*:")


# Value point -> the shape of one item its hooks return: a name alone, or a
# pair whose first element is the name.
_VALUE_POINT_ITEMS: Dict[str, str] = {
    GRANT_ACTION_TYPES: "value",
    ARGUMENT_POLICY_SURFACES: "(surface, severities) pair",
    GUARDRAIL_SURFACES: "value",
    RUN_POLICY_PROVENANCES: "(provenance, action_prefix) pair",
}
VALUE_POINTS: Tuple[str, ...] = tuple(_VALUE_POINT_ITEMS)


def community_values(point: str) -> Tuple[str, ...]:
    """The Community values of a value point: the Community modules' own
    lists, imported when asked (the models import this package). What a
    Community request validator accepts; no hook is asked."""
    if point not in HOOK_POINTS:
        raise ValueError(f"hooks: unknown hook point: {point!r}")
    if point not in _VALUE_POINT_ITEMS:
        raise ValueError(f"hooks: not a value point: {point!r}")
    if point == GRANT_ACTION_TYPES:
        from app.database.models.agent_identity import GRANT_ACTION_TYPES as action_types

        return tuple(sorted(action_types))
    if point == ARGUMENT_POLICY_SURFACES:
        from app.database.models.argument_policy import ALLOWED_SURFACES

        return tuple(ALLOWED_SURFACES)
    if point == GUARDRAIL_SURFACES:
        from app.constants.guardrail_surfaces import GUARDRAIL_CHECK_SURFACES

        return tuple(GUARDRAIL_CHECK_SURFACES)
    return COMMUNITY_RUN_PROVENANCES


@dataclass(frozen=True)
class Vocabulary:
    """One value point's names: the Community ones, then the registered
    ones, each in order."""

    community: Tuple[str, ...]
    registered: Tuple[str, ...]

    @property
    def all(self) -> Tuple[str, ...]:
        return self.community + self.registered


def _name(point: str, value: Any) -> str:
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise ValueError(f"hooks: {point}: {value!r} is not a lower-case name")
    return value


def _registered_items(point: str) -> Tuple[Tuple[str, Any], ...]:
    """Every item the hooks at a value point return, as `(name, rest)`,
    checked against the point's contract (module docstring)."""
    community = set(community_values(point))
    shape = _VALUE_POINT_ITEMS[point]
    items: List[Tuple[str, Any]] = []
    seen = set()
    for hook in HOOKS.all(point):
        returned = hook()
        if returned is None or isinstance(returned, (str, bytes, dict)) or not isinstance(returned, Iterable):
            raise ValueError(f"hooks: {point}: a hook returned {returned!r}, not an iterable of values")
        for item in returned:
            if shape == "value":
                name, rest = _name(point, item), None
            else:
                if not isinstance(item, tuple) or len(item) != 2:
                    raise ValueError(f"hooks: {point}: {item!r} is not a {shape}")
                name, rest = _name(point, item[0]), item[1]
            if name in community:
                raise ValueError(f"hooks: {point}: {name!r} is already a Community value")
            if name in seen:
                raise ValueError(f"hooks: {point}: {name!r} is added twice")
            seen.add(name)
            items.append((name, rest))
    return tuple(items)


def vocabulary(point: str) -> Vocabulary:
    """The names of a value point: its Community values and the ones the
    registered hooks add."""
    items = _registered_items(point)
    if point == ARGUMENT_POLICY_SURFACES:
        _severities(items)
    elif point == RUN_POLICY_PROVENANCES:
        _action_prefixes(items)
    return Vocabulary(community=community_values(point), registered=tuple(name for name, _ in items))


def _severities(items: Tuple[Tuple[str, Any], ...]) -> Dict[str, Tuple[str, ...]]:
    from app.database.models.argument_policy import ALLOWED_SEVERITIES

    found: Dict[str, Tuple[str, ...]] = {}
    for surface, severities in items:
        if isinstance(severities, (str, bytes)) or not isinstance(severities, Iterable):
            raise ValueError(f"hooks: {ARGUMENT_POLICY_SURFACES}: {surface}: {severities!r} is not a list of severities")
        severities = tuple(severities)
        if not severities:
            raise ValueError(f"hooks: {ARGUMENT_POLICY_SURFACES}: {surface} has no severity")
        for severity in severities:
            if severity not in ALLOWED_SEVERITIES:
                raise ValueError(f"hooks: {ARGUMENT_POLICY_SURFACES}: {surface}: {severity!r} is not a policy severity")
        if len(set(severities)) != len(severities):
            raise ValueError(f"hooks: {ARGUMENT_POLICY_SURFACES}: {surface}: a severity is named twice")
        found[surface] = severities
    return found


def argument_policy_surface_severities() -> Dict[str, Tuple[str, ...]]:
    """Each registered argument-policy surface with the severities a
    policy on it may have; empty with none registered."""
    return _severities(_registered_items(ARGUMENT_POLICY_SURFACES))


def _action_prefixes(items: Tuple[Tuple[str, Any], ...]) -> Dict[str, str]:
    found: Dict[str, str] = {}
    for provenance, prefix in items:
        if not isinstance(prefix, str) or not _ACTION_PREFIX.fullmatch(prefix):
            raise ValueError(f"hooks: {RUN_POLICY_PROVENANCES}: {provenance}: {prefix!r} is not an action prefix (`<name>:`)")
        if prefix in found.values():
            raise ValueError(f"hooks: {RUN_POLICY_PROVENANCES}: the action prefix {prefix!r} is given twice")
        found[provenance] = prefix
    return found


def run_policy_action_prefixes() -> Dict[str, str]:
    """Each registered run-step provenance with the prefix of the action
    names its steps carry; empty with none registered."""
    return _action_prefixes(_registered_items(RUN_POLICY_PROVENANCES))


# ---------------------------------------------------------------------------
# Report sections
# ---------------------------------------------------------------------------

#: At most this many sections in one report (the schema's `maxItems`).
MAX_REPORT_SECTIONS = 16
#: A section's key and its feature (the schema's pattern).
REPORT_SECTION_NAME = re.compile(r"[a-z][a-z_]{1,63}")
#: The longest title a section may have (the schema's `maxLength`).
REPORT_SECTION_TITLE_MAX = 120


@dataclass(frozen=True)
class ReportSection:
    """One section an extension adds to the Assurance Report.

    `key` names the section in the report (unique), `title` is what a
    reader sees, `feature` the feature that measures it; all three are
    known before the section is built, so a report can say which section
    could not be produced. `build` is called for each report (module
    docstring).
    """

    key: str
    title: str
    feature: str
    build: Callable[..., Optional[Dict[str, Any]]]

    def __call__(self, **kwargs: Any) -> Optional[Dict[str, Any]]:
        return self.build(**kwargs)


def _check_report_section(spec: HookSpec, registered: Iterable[HookSpec]) -> None:
    section = spec.call
    where = f"hooks: {ASSURANCE_REPORT_SECTIONS}: {spec.name}"
    if not isinstance(section, ReportSection):
        raise ValueError(f"{where}: a report section is a ReportSection, not {type(section).__name__}")
    if not isinstance(section.key, str) or not REPORT_SECTION_NAME.fullmatch(section.key):
        raise ValueError(f"{where}: the key {section.key!r} is not 2 to 64 lower-case letters and _")
    if not isinstance(section.feature, str) or not REPORT_SECTION_NAME.fullmatch(section.feature):
        raise ValueError(f"{where}: the feature {section.feature!r} is not 2 to 64 lower-case letters and _")
    if spec.feature is not None and section.feature != spec.feature:
        raise ValueError(f"{where}: the section's feature {section.feature!r} is not the hook's ({spec.feature!r})")
    title = section.title
    if (
        not isinstance(title, str)
        or not title.strip()
        or title != title.strip()
        or len(title) > REPORT_SECTION_TITLE_MAX
    ):
        raise ValueError(f"{where}: the title is empty, padded or longer than {REPORT_SECTION_TITLE_MAX} characters")
    others = [other.call for other in registered if other.point == ASSURANCE_REPORT_SECTIONS and other is not spec]
    if any(other.key == section.key for other in others):
        raise ValueError(f"{where}: the section {section.key!r} is given twice")
    if len(others) >= MAX_REPORT_SECTIONS:
        raise ValueError(f"{where}: a report holds at most {MAX_REPORT_SECTIONS} extension sections")


@dataclass(frozen=True)
class SectionOutcome:
    """What one section hook gave for one report: what it returned, or the
    error it raised."""

    section: ReportSection
    returned: Any = None
    error: Optional[Exception] = None


def assurance_report_sections(*, db: Any, tenant_id: str, system: Any, period: Any) -> List[SectionOutcome]:
    """Ask every section hook for one AI System's report, in registration
    order. A hook that returns None has nothing to say and is left out; one
    that raises is an outcome with its error, so the report can say the
    section could not be produced. Empty with none registered."""
    outcomes: List[SectionOutcome] = []
    for spec in HOOKS.specs():
        if spec.point != ASSURANCE_REPORT_SECTIONS:
            continue
        section: ReportSection = spec.call
        try:
            returned = section(db=db, tenant_id=tenant_id, system=system, period=period)
        except Exception as exc:  # noqa: BLE001 - the report states it; see the module docstring
            outcomes.append(SectionOutcome(section=section, error=exc))
            continue
        if returned is not None:
            outcomes.append(SectionOutcome(section=section, returned=returned))
    return outcomes


# Where the Portal's OAuth callback is when no Portal address is known: the
# Portal's development address.
DEFAULT_PORTAL_URL = "http://localhost:3001"


def portal_public_url(tenant_id: Optional[str] = None, db: Any = None) -> Optional[str]:
    """The User Portal's base URL as a browser reaches it, without a
    trailing slash: the tenant's own where tenants have one; None when the
    composition has no Portal or none is configured."""
    from app.services.tenant import address

    own = address.public_url(tenant_id, address.PORTAL, db)
    if own:
        return own
    hook = HOOKS.one(PORTAL_ADDRESS)
    url = hook() if hook is not None else None
    return url.rstrip("/") if url else None


def portal_oauth_callback_url(tenant_id: Optional[str] = None, db: Any = None) -> str:
    """The OAuth redirect URI an MCP server's client is registered with:
    the Portal's `/callback`."""
    return f"{portal_public_url(tenant_id, db) or DEFAULT_PORTAL_URL}/callback"
