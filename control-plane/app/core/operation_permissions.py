# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""What a caller needs to call each operation of the Admin API.

Every operation of the OpenAPI document carries the extension
`x-brutor-permission`, an object whose `requires` says what the caller must
hold, in one of these forms:

* **permission**: an administrator holding one of the permissions `any_of`
  names (an administrator's role grants them):

      {"requires": "permission", "any_of": ["llm:read"]}

  An operation that needs several permissions at once lists each group:
  `{"requires": "permission", "all_of": [{"any_of": [...]}, ...]}`.
* **system_administrator**: the system administrator (an installation-wide
  principal; the Enterprise Edition's only).
* **platform_administrator**: the administrator of what every tenant shares
  (the global catalogs): the system administrator where one exists; in a
  single-tenant installation, the tenant administrator holding
  `platform:catalog:manage`.
* **administrator**: any signed-in administrator, for what concerns the
  administrator itself (its session, its profile, its second factor).
  `"session": "console"` when only a session of the Admin Console will do.
* **credential**: no administrator; the caller presents the credential
  `credential` names (a password at sign-in, a partner's integration
  credential, a signature, a capability token).
* **none**: anyone (health, the public keys, icons).

A requirement is the same in both editions. Where the Enterprise Edition
admits more callers to a Community operation (the Declarative Configuration
API, `/v1/admin/config`, also admits a holder of a permission of an
Enterprise configuration kind), its document carries a second extension
beside the first, `x-brutor-permission-enterprise`, and never a different
`x-brutor-permission`:

    {"per_kind": {"CacheConfig": {"any_of": ["gateway:config:read"]}, ...}}

A caller holding one of a kind's permissions may call the operation too (for
documents of that kind). It comes from the same dependency
(`enterprise_permissions`, by kind, beside `required_permissions`), only
with a single permission group, and a Community composition registers no
such kind, so its document never carries it: the Enterprise document only
adds to the Community one (`enterprise/tests/test_community_openapi_snapshot.py`).

The extension is never written by hand where it can be read: the first four
come from the route's own dependencies, which declare what they require
(`required_permissions`, set by `require_permission` and its kin, and
`REQUIRES`, set by the administrator dependencies), so the document says
what the code enforces. Only a route that no such dependency guards declares
its requirement, a `credential` or `none`, through `credential()` or
`PUBLIC` in its `openapi_extra`; a route that does both, or neither, is a
problem `problems()` reports. `install()` puts the extension into an
application's document; `tests/test_operation_permissions.py` holds every
operation of both editions to these rules, and the CLI's docs generator
(`cli/xtask`, `cargo xtask docs`) shows each command's permission from it.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Tuple

EXTENSION = "x-brutor-permission"

#: What the Enterprise Edition adds to an operation's requirement.
ENTERPRISE_EXTENSION = "x-brutor-permission-enterprise"

#: The attribute a permission dependency declares, by configuration kind,
#: the permissions the Enterprise Edition's kinds add to its own.
ENTERPRISE_PERMISSIONS = "enterprise_permissions"

#: The attribute an authorization dependency declares its requirement in
#: (a requirement object without permissions).
REQUIRES = "brutor_requires"

#: The requirements a dependency may declare, from the most specific (the
#: one an operation's extension names when several guard it) down.
DEPENDENCY_REQUIREMENTS = ("system_administrator", "platform_administrator", "administrator")

#: The requirements a route declares itself: no dependency guards it.
DECLARED_REQUIREMENTS = ("credential", "none")

#: Anyone may call the operation.
PUBLIC: Dict[str, Any] = {EXTENSION: {"requires": "none"}}


def credential(what: str) -> Dict[str, Any]:
    """The `openapi_extra` of a route no administrator calls: the caller
    presents `what` (one phrase, e.g. "a partner's integration credential"),
    which the route itself checks."""
    if not what or not what.strip():
        raise ValueError("name the credential the caller presents")
    return {EXTENSION: {"requires": "credential", "credential": what}}


def declare(dependency: Callable, requires: str, **extra: Any) -> Callable:
    """Marks an authorization dependency with what it requires; returns it."""
    if requires not in DEPENDENCY_REQUIREMENTS:
        raise ValueError(f"a dependency requires one of {DEPENDENCY_REQUIREMENTS}, not {requires!r}")
    setattr(dependency, REQUIRES, {"requires": requires, **extra})
    return dependency


def _calls(dependant: Any) -> Iterator[Callable]:
    stack = list(dependant.dependencies)
    while stack:
        dep = stack.pop()
        if dep.call is not None:
            yield dep.call
        stack.extend(dep.dependencies)


def derived(dependant: Any) -> Optional[Dict[str, Any]]:
    """What the route's dependencies require, or `None` when none of them
    declares anything (the route must then declare its requirement)."""
    groups: List[Tuple[str, ...]] = []
    declared: List[Dict[str, Any]] = []
    for call in _calls(dependant):
        permissions = getattr(call, "required_permissions", None)
        if permissions is not None:
            group = tuple(sorted({str(p) for p in permissions}))
            if not group:
                raise ValueError(f"{getattr(call, '__qualname__', call)!r} declares no permission")
            if group not in groups:
                groups.append(group)
        requirement = getattr(call, REQUIRES, None)
        if requirement is not None:
            declared.append(requirement)
    if groups:
        groups.sort()
        if len(groups) == 1:
            return {"requires": "permission", "any_of": list(groups[0])}
        return {"requires": "permission", "all_of": [{"any_of": list(g)} for g in groups]}
    for name in DEPENDENCY_REQUIREMENTS:
        found = [r for r in declared if r["requires"] == name]
        if found:
            # The narrowest of a kind: a console session over any session.
            return max(found, key=len)
    return None


def addition(dependant: Any) -> Optional[Dict[str, Any]]:
    """What the route's dependencies add in the Enterprise Edition
    (`ENTERPRISE_EXTENSION`), or `None` when they add nothing."""
    per_kind: Dict[str, set] = {}
    groups = set()
    for call in _calls(dependant):
        permissions = getattr(call, "required_permissions", None)
        if permissions is not None:
            groups.add(tuple(sorted({str(p) for p in permissions})))
        for kind, added in (getattr(call, ENTERPRISE_PERMISSIONS, None) or {}).items():
            names = {str(p) for p in added}
            if not names:
                raise ValueError(f"{getattr(call, '__qualname__', call)!r} adds no permission for {kind}")
            per_kind.setdefault(str(kind), set()).update(names)
    if not per_kind:
        return None
    if len(groups) != 1:
        raise ValueError(f"an Enterprise addition needs one permission group to add to, not {len(groups)}")
    return {"per_kind": {kind: {"any_of": sorted(per_kind[kind])} for kind in sorted(per_kind)}}


def malformed_addition(added: Any) -> Optional[str]:
    """Why `added` is not an Enterprise addition of the form above, or `None`
    when it is one."""
    if not isinstance(added, dict) or set(added) != {"per_kind"}:
        return "an addition is an object with `per_kind` alone"
    per_kind = added["per_kind"]
    if not isinstance(per_kind, dict) or not per_kind:
        return "`per_kind` names one kind or more"
    for kind, group in per_kind.items():
        if not isinstance(kind, str) or not kind[:1].isupper():
            return f"`per_kind` is by kind name, not {kind!r}"
        names = group.get("any_of") if isinstance(group, dict) and set(group) == {"any_of"} else None
        if not (isinstance(names, list) and names and names == sorted(set(names))
                and all(isinstance(p, str) and p for p in names)):
            return f"{kind}: `any_of` alone, sorted distinct permission names"
    return None


def malformed(requirement: Any) -> Optional[str]:
    """Why `requirement` is not a requirement object of the forms above, or
    `None` when it is one."""
    if not isinstance(requirement, dict):
        return "a requirement is an object"
    requires = requirement.get("requires")
    members = set(requirement) - {"requires"}

    def permission_group(group: Any) -> bool:
        return (isinstance(group, list) and bool(group) and group == sorted(set(group))
                and all(isinstance(p, str) and p for p in group))

    if requires == "permission":
        if members == {"any_of"} and permission_group(requirement["any_of"]):
            return None
        groups = requirement.get("all_of")
        if (members == {"all_of"} and isinstance(groups, list) and len(groups) > 1
                and all(isinstance(g, dict) and set(g) == {"any_of"} and permission_group(g["any_of"])
                        for g in groups)):
            return None
        return "a permission requirement has `any_of` (sorted, distinct names) or `all_of` (two or more such groups)"
    if requires in ("system_administrator", "platform_administrator", "none"):
        return None if not members else f"`{requires}` has no other member"
    if requires == "administrator":
        if not members or (members == {"session"} and requirement["session"] == "console"):
            return None
        return "`administrator` has at most `session: console`"
    if requires == "credential":
        what = requirement.get("credential")
        if members == {"credential"} and isinstance(what, str) and what.strip():
            return None
        return "`credential` names the credential (a non-empty `credential`)"
    return f"`requires` is one of permission, {', '.join(DEPENDENCY_REQUIREMENTS)}, credential or none"


@dataclass(frozen=True)
class Operation:
    method: str
    path: str
    derived: Optional[Dict[str, Any]]
    declared: Optional[Dict[str, Any]]
    added: Optional[Dict[str, Any]] = None

    @property
    def requirement(self) -> Optional[Dict[str, Any]]:
        return self.derived if self.derived is not None else self.declared


def operations(routes: Iterable[Any]) -> Iterator[Operation]:
    """Every operation the routes publish, with what its dependencies
    require and what it declares."""
    from fastapi.routing import APIRoute, iter_route_contexts

    for route in iter_route_contexts(list(routes)):
        if not isinstance(route.original_route, APIRoute) or not route.include_in_schema:
            continue
        extra = route.openapi_extra or {}
        declared = extra.get(EXTENSION)
        requirement = derived(route.dependant)
        added = addition(route.dependant)
        for method in sorted(route.methods or ()):
            yield Operation(method=method.lower(), path=route.path_format, derived=requirement, declared=declared,
                            added=added)


def problems(routes: Iterable[Any]) -> List[str]:
    """Every operation whose requirement cannot be published as it is."""
    out = []
    for op in operations(routes):
        where = f"{op.method.upper()} {op.path}"
        if op.derived is not None and op.declared is not None:
            out.append(f"{where}: declares {EXTENSION} although its dependencies say what it requires "
                       f"({op.derived}); remove the declaration")
        elif op.derived is None and op.declared is None:
            out.append(f"{where}: no dependency says what a caller needs; guard it with a permission "
                       f"dependency, or declare `credential(...)` or `PUBLIC` in its openapi_extra")
        elif op.declared is not None:
            requires = op.declared.get("requires") if isinstance(op.declared, dict) else None
            if requires not in DECLARED_REQUIREMENTS:
                out.append(f"{where}: declares {op.declared!r}; a route declares only "
                           f"{' or '.join(DECLARED_REQUIREMENTS)} (a permission or an administrator is read "
                           f"from its dependencies)")
            elif malformed(op.declared) is not None:
                out.append(f"{where}: {malformed(op.declared)}")
    return out


def annotate(document: Dict[str, Any], routes: Iterable[Any]) -> Dict[str, Any]:
    """Writes each operation's derived requirement, and what the Enterprise
    Edition adds to it, into `document`."""
    paths = document.get("paths", {})
    for op in operations(routes):
        operation = paths.get(op.path, {}).get(op.method)
        if operation is not None and op.derived is not None:
            operation[EXTENSION] = op.derived
            if op.added is not None:
                operation[ENTERPRISE_EXTENSION] = op.added
    return document


def install(app: Any) -> None:
    """The application's document (`app.openapi()`, `/openapi.json`)
    carries every operation's requirement."""
    generate = app.openapi

    def openapi() -> Dict[str, Any]:
        cached = app.openapi_schema
        document = generate()
        if document is not cached:
            annotate(document, app.routes)
        return document

    app.openapi = openapi
