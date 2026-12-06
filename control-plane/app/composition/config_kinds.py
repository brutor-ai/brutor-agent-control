# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The registry of configuration kinds (the Declarative Configuration API,
`/v1/admin/config`).

A kind is a handler class (`app/services/config_as_code/kinds/base.py`)
registered here under its name with its apply order: creates and updates
run down the order, deletes up it, and a document may reference only kinds
earlier in the order (so references never form a cycle). The Community
kinds are built in; a later feature adds its kinds to the built-in list, and
the Enterprise extension registers its own (`Extension.config_kinds`), which
exist only in the Enterprise composition.

A **reference target** is a kind other kinds may reference by name before a
handler applies it (`applies=False`): its `resolve` answers the ids of a
name in a tenant. A kind registered later under the same name in the
built-in list replaces it.

The rules:

* a name is `[A-Z][A-Za-z0-9]{0,63}`, never a reserved one (the CLI's own
  document kinds and those reserved for other products' commands);
* a name is registered once; the same spec again is a no-op, a different
  one is refused; a registration is all or none;
* an order is an integer from 1 to 1000. Order 0 is the built-in `Stack`
  kind's alone (`STACK_SPEC`): a stack's own document, before every kind
  whose documents the stack owns; no other kind may be named `Stack`;
* a kind names its Enterprise feature, or none for a Community kind.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

from app.composition.features import ENTERPRISE_FEATURES

_NAME = re.compile(r"[A-Z][A-Za-z0-9]{0,63}")

#: Names no kind may take: the documents of the API and of the CLI, and the
#: kinds reserved for other products' commands (their schemas are theirs).
RESERVED_KINDS = frozenset({
    "Plan", "ApplyResult", "Export", "Error", "List",
    "AgentRun", "AgentRunList", "EvalResult", "Promotion",
})


@dataclass(frozen=True)
class ConfigKindSpec:
    """One kind. `handler` builds its handler (imported lazily, so the
    registry costs nothing at import); for a reference target it is None and
    `resolve(db, tenant_id, name) -> [ids]` and `name_of(db, tenant_id, id)`
    answer lookups."""

    kind: str
    order: int
    handler: Optional[Callable[[], Any]] = None
    feature: Optional[str] = None
    resolve: Optional[Callable[[Any, str, str], List[str]]] = None
    name_of: Optional[Callable[[Any, str, str], Optional[str]]] = None

    @property
    def applies(self) -> bool:
        return self.handler is not None


def _check(spec: Any) -> None:
    kind = getattr(spec, "kind", None)
    if not isinstance(kind, str) or not _NAME.fullmatch(kind):
        raise ValueError(f"config kinds: a kind's name is [A-Z][A-Za-z0-9]{{0,63}}: {kind!r}")
    if kind in RESERVED_KINDS:
        raise ValueError(f"config kinds: {kind} is a reserved name")
    if kind == "Stack" or spec.order == 0:
        if spec != STACK_SPEC:
            raise ValueError("config kinds: Stack, of order 0, is the built-in kind of a stack's own document")
        return
    order = spec.order
    if type(order) is not int or not 1 <= order <= 1000:
        raise ValueError(f"config kinds: {kind}: the order is an integer from 1 to 1000, not {order!r}")
    if spec.handler is None and (spec.resolve is None or spec.name_of is None):
        raise ValueError(f"config kinds: {kind}: a reference target has `resolve` and `name_of`")
    if spec.feature is not None and spec.feature not in ENTERPRISE_FEATURES:
        raise ValueError(f"config kinds: {kind}: not an Enterprise Edition feature: {spec.feature!r}")


class ConfigKindRegistry:
    """The kinds, by name."""

    def __init__(self, specs: Iterable[ConfigKindSpec] = ()) -> None:
        self._specs: Dict[str, ConfigKindSpec] = {}
        self._handlers: Dict[str, Any] = {}
        self.register(specs)

    def register(self, specs: Iterable[ConfigKindSpec]) -> None:
        """Add kinds, all of them or none."""
        merged = dict(self._specs)
        seen = set()
        for spec in specs:
            _check(spec)
            if spec.kind in seen:
                raise ValueError(f"config kinds: registered twice in one call: {spec.kind}")
            seen.add(spec.kind)
            present = merged.get(spec.kind)
            if present is not None:
                if present == spec:
                    continue
                raise ValueError(f"config kinds: a different kind is already registered as {spec.kind}")
            merged[spec.kind] = spec
        self._specs = merged

    def get(self, kind: Any) -> Optional[ConfigKindSpec]:
        return self._specs.get(kind) if isinstance(kind, str) else None

    def specs(self) -> Tuple[ConfigKindSpec, ...]:
        """Every kind, in apply order (then by name)."""
        return tuple(sorted(self._specs.values(), key=lambda s: (s.order, s.kind)))

    def applied(self) -> Tuple[ConfigKindSpec, ...]:
        """The kinds a handler applies, in apply order."""
        return tuple(s for s in self.specs() if s.applies)

    def handler(self, kind: str) -> Any:
        """The handler of an applied kind (built once)."""
        spec = self._specs[kind]
        if spec.handler is None:
            raise KeyError(kind)
        if kind not in self._handlers:
            self._handlers[kind] = spec.handler()
        return self._handlers[kind]


# ── The built-in kinds ──────────────────────────────────────────────────────


def _stack():
    from app.services.config_as_code.kinds.stack import StackKind

    return StackKind()


#: A stack's own document: first in the apply order (`kinds/stack.py`).
STACK_SPEC = ConfigKindSpec("Stack", 0, handler=_stack)


def _guardrail():
    from app.services.config_as_code.kinds.guardrail import GuardrailKind

    return GuardrailKind()


def _argument_policy():
    from app.services.config_as_code.kinds.argument_policy import ArgumentPolicyKind

    return ArgumentPolicyKind()


def _semantic_policy():
    from app.services.config_as_code.kinds.semantic_policy import SemanticPolicyKind

    return SemanticPolicyKind()


def _provider():
    from app.services.config_as_code.kinds.provider import ProviderKind

    return ProviderKind()


def _model():
    from app.services.config_as_code.kinds.model import ModelKind

    return ModelKind()


def _mcp_server():
    from app.services.config_as_code.kinds.mcp_server import MCPServerKind

    return MCPServerKind()


def _resource_group():
    from app.services.config_as_code.kinds.resource_group import ResourceGroupKind

    return ResourceGroupKind()


def _ai_system():
    from app.services.config_as_code.kinds.ai_system import AISystemKind

    return AISystemKind()


def _fact_extractor():
    from app.services.config_as_code.kinds.fact_extractor import FactExtractorKind

    return FactExtractorKind()


def _run_policy():
    from app.services.config_as_code.kinds.run_policy import RunPolicyKind

    return RunPolicyKind()


def _skill():
    from app.services.config_as_code.kinds.skill import SkillKind

    return SkillKind()


def _routing_group():
    from app.services.config_as_code.kinds.routing_group import RoutingGroupKind

    return RoutingGroupKind()


def _agent_identity():
    from app.services.config_as_code.kinds.agent_identity import AgentIdentityKind

    return AgentIdentityKind()


def _idp_ids(db, tenant_id, name):
    from app.database.models.idp_server import IdPServer

    return [i for (i,) in db.query(IdPServer.id).filter(IdPServer.tenant_id == tenant_id, IdPServer.name == name)]


def _end_user_ids(db, tenant_id, name):
    from app.database.models.end_user import EndUser
    from app.database.names import same_name

    return [str(i) for (i,) in db.query(EndUser.id).filter(EndUser.tenant_id == tenant_id,
                                                           same_name(EndUser.username, name))]


def _end_user_name(db, tenant_id, resource_id):
    from app.database.models.end_user import EndUser

    try:
        key = int(resource_id)
    except (TypeError, ValueError):
        return None
    row = db.query(EndUser.username).filter(EndUser.tenant_id == tenant_id, EndUser.id == key).first()
    return row[0] if row else None


def _idp_name(db, tenant_id, resource_id):
    from app.database.models.idp_server import IdPServer

    row = db.query(IdPServer.name).filter(IdPServer.tenant_id == tenant_id, IdPServer.id == resource_id).first()
    return row[0] if row else None


def _agent_card():
    from app.services.config_as_code.kinds.agent_card import AgentCardKind

    return AgentCardKind()


def _virtual_server_ids(db, tenant_id, name):
    from app.database.models.virtual_server import VirtualServer

    return [i for (i,) in db.query(VirtualServer.id).filter(VirtualServer.tenant_id == tenant_id,
                                                           VirtualServer.name == name)]


def _virtual_server_name(db, tenant_id, resource_id):
    from app.database.models.virtual_server import VirtualServer

    row = db.query(VirtualServer.name).filter(VirtualServer.tenant_id == tenant_id,
                                              VirtualServer.id == resource_id).first()
    return row[0] if row else None


def _ai_asset():
    from app.services.config_as_code.kinds.ai_asset import AIAssetKind

    return AIAssetKind()


#: The Community kinds, in the order of the format.
BUILTIN_KINDS = (
    STACK_SPEC,
    ConfigKindSpec("Provider", 1, handler=_provider),
    # Before Model: a model names the routing group it is a member of.
    ConfigKindSpec("RoutingGroup", 1, handler=_routing_group),
    # A reference target (configured in the console, never applied): an
    # agent identity's credential issuer, by name.
    ConfigKindSpec("IdentityProvider", 1, resolve=_idp_ids, name_of=_idp_name),
    # A reference target: an agent identity's owner, an end user by username.
    ConfigKindSpec("EndUser", 1, resolve=_end_user_ids, name_of=_end_user_name),
    # A reference target (configured in the console): a virtual MCP server a
    # group binds (`mcpServers[].virtualServerRef`), by its name, unique in
    # the tenant.
    ConfigKindSpec("VirtualServer", 1, resolve=_virtual_server_ids, name_of=_virtual_server_name),
    ConfigKindSpec("Model", 2, handler=_model),
    ConfigKindSpec("MCPServer", 3, handler=_mcp_server),
    ConfigKindSpec("Guardrail", 4, handler=_guardrail),
    ConfigKindSpec("ArgumentPolicy", 5, handler=_argument_policy),
    ConfigKindSpec("SemanticPolicy", 5, handler=_semantic_policy),
    ConfigKindSpec("Skill", 6, handler=_skill),
    # After Skill, before the groups that bind it and the identities whose
    # grants name it.
    ConfigKindSpec("AgentCard", 7, handler=_agent_card),
    ConfigKindSpec("ResourceGroup", 8, handler=_resource_group),
    ConfigKindSpec("AISystem", 9, handler=_ai_system),
    # Before RunPolicy: a run policy reads the facts its system's extractors declare.
    ConfigKindSpec("FactExtractor", 10, handler=_fact_extractor),
    # After the AI Systems and groups it is a member of, before RunPolicy.
    ConfigKindSpec("AgentIdentity", 10, handler=_agent_identity),
    ConfigKindSpec("RunPolicy", 11, handler=_run_policy),
    # Last: an asset's governance names a resource of any kind before it.
    ConfigKindSpec("AIAsset", 50, handler=_ai_asset),
)

CONFIG_KINDS = ConfigKindRegistry(BUILTIN_KINDS)
