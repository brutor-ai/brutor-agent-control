# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The admin routes the application mounts, and what their code reaches.

`admin_routes(app)` walks the router the way the application serves it:
(method, path, route) for every admin route.

`reaches_audit(fn)` answers whether a route's code files an admin audit
record: whether `fn`, or any function of the application it calls or hands
on (a callback, a helper, a service function), calls one of the writers of
the audit trail:

* `app.services.admin_audit.record`, the admin change event;
* `UnifiedAdminAuditLogger.log`, which `record` writes through: a `.log(...)`
  call with an `action=` argument (the logger's signature; no other logger
  of the application takes one), unless it passes `success=False`: that is
  the record of a refusal, not of the change;
* `write_system_operation`, the System Console's operation trail.

It reads the code, not a run of it, and only the bodies of functions: a
route's signature holds its dependencies (the permission check, which
records refusals), not its work. A function is followed when its name
resolves in the scope it is called from (a module function, a closure, a
function of an imported module). A method of an object built at run time is
not followed; a route whose audit happens there names the writer in its own
code or is not found.
"""

from __future__ import annotations

import ast
import functools
import inspect
import types
from typing import Any, Callable, Iterator, Optional, Set, Tuple

MUTATING = frozenset({"POST", "PUT", "PATCH", "DELETE"})
ADMIN_PREFIX = "/v1/admin"
APP_PACKAGES = ("app.", "brutor_enterprise.")


def every_route(app) -> Iterator[Tuple[str, Any]]:
    """(path, route) for every route `app` serves."""

    def walk(routes, prefix=""):
        for route in routes:
            included = getattr(route, "original_router", None)
            if included is not None:
                yield from walk(included.routes, prefix + route.include_context.prefix)
            elif getattr(route, "dependant", None) is not None and getattr(route, "methods", None):
                yield prefix + route.path, route

    yield from walk(app.routes)


def admin_routes(app) -> Iterator[Tuple[str, str, Any]]:
    """(method, path, route) for every admin route `app` serves."""
    for path, route in every_route(app):
        if path == ADMIN_PREFIX or path.startswith(ADMIN_PREFIX + "/"):
            for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
                yield method, path, route


def _writers(structured: bool) -> Set[int]:
    from app.services import admin_audit
    from app.services.system_ops.audit_row import write_system_operation
    from app.core.admin_user.services.audit_logger import UnifiedAdminAuditLogger

    found = {id(admin_audit.record), id(write_system_operation)}
    return found if structured else found | {id(UnifiedAdminAuditLogger.log)}


def _ours(obj: Any) -> bool:
    module = getattr(obj, "__module__", None) or ""
    return module.startswith(APP_PACKAGES)


@functools.lru_cache(maxsize=None)
def _definitions(filename: str) -> dict:
    """Every function definition of a source file, by the line its code
    object starts on (its first decorator's, when it has one)."""
    try:
        with open(filename, encoding="utf-8") as f:
            tree = ast.parse(f.read(), filename)
    except (OSError, SyntaxError):
        return {}
    out = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            first = min([node.lineno] + [d.lineno for d in node.decorator_list])
            out[first] = node
            out.setdefault(node.lineno, node)
    return out


def _body(fn: Callable) -> list:
    """The statements of `fn`'s body: not its signature, whose defaults
    (`Depends(...)`) are the route's dependencies, not its work."""
    code = getattr(fn, "__code__", None)
    filename = inspect.getsourcefile(fn) if code is not None else None
    if not filename:
        return []
    node = _definitions(filename).get(code.co_firstlineno)
    return node.body if node is not None else []


def _is_success_record(call: ast.Call) -> bool:
    """A `.log(action=...)` call that records a success: a record written
    only with `success=False` is of a refusal, not of the change."""
    if not (isinstance(call.func, ast.Attribute) and call.func.attr == "log"):
        return False
    keywords = {k.arg: k.value for k in call.keywords}
    if "action" not in keywords:
        return False
    success = keywords.get("success")
    return not (isinstance(success, ast.Constant) and success.value is False)


def _scope(fn: Callable) -> dict:
    scope = dict(getattr(fn, "__globals__", {}) or {})
    code = getattr(fn, "__code__", None)
    closure = getattr(fn, "__closure__", None) or ()
    if code is not None:
        for name, cell in zip(code.co_freevars, closure):
            try:
                scope[name] = cell.cell_contents
            except ValueError:  # an empty cell: defined later in the enclosing scope
                pass
    return scope


def _resolve(node: ast.AST, scope: dict) -> Any:
    if isinstance(node, ast.Name):
        return scope.get(node.id)
    if isinstance(node, ast.Attribute):
        base = _resolve(node.value, scope)
        if base is None:
            return None
        if isinstance(base, (types.ModuleType, type)):
            return getattr(base, node.attr, None)
    return None


def _functions_of(obj: Any) -> Iterator[Callable]:
    if isinstance(obj, (staticmethod, classmethod)):
        obj = obj.__func__
    if isinstance(obj, types.MethodType):
        obj = obj.__func__
    if isinstance(obj, types.FunctionType):
        yield inspect.unwrap(obj)


def reaches_audit(fn: Callable, _seen: Optional[Set[int]] = None, *, structured: bool = False) -> bool:
    """True when `fn`'s code, or code it reaches, writes the audit trail.

    `structured`: only a writer that records the target's state before and
    after the change counts (`admin_audit.record`, `write_system_operation`),
    not a `.log(...)` with details of the caller's own making."""
    writers = _writers(structured)
    seen: Set[int] = set() if _seen is None else _seen
    todo = list(_functions_of(fn))
    while todo:
        current = todo.pop()
        if id(current) in seen:
            continue
        seen.add(id(current))
        if id(current) in writers:
            return True
        scope = _scope(current)
        for node in (n for statement in _body(current) for n in ast.walk(statement)):
            if not structured and isinstance(node, ast.Call) and _is_success_record(node):
                return True
            if isinstance(node, (ast.Name, ast.Attribute)) and isinstance(getattr(node, "ctx", None), ast.Load):
                target = _resolve(node, scope)
                for found in _functions_of(target):
                    if id(found) in writers:
                        return True
                    if _ours(found) and id(found) not in seen:
                        todo.append(found)
    return False
