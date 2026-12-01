# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A run handle is opened in one place of the Control Plane, and sealed in none.

The handle hides its run, principal and AI System from everyone but the
gateway and the audited support route. Reading one anywhere else would be a
decoder nobody audits; sealing one here would mint handles the gateway
accepts. So, over every module of both editions:

* only `app/services/run_handle.py` imports the XChaCha20-Poly1305 primitive
  or names the keyring's `run-handle` purpose (the purpose table itself
  aside);
* only `app/api/v1/endpoints/admin/run_handles.py` calls `inspect_handle`
  (or `open_handle`);
* `run_handle.py` defines no function that issues or seals, and imports no
  encryption.
"""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Iterator, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
TREES = (ROOT / "app", ROOT / "enterprise" / "brutor_enterprise")

SERVICE = "app/services/run_handle.py"
ROUTE = "app/api/v1/endpoints/admin/run_handles.py"
PURPOSE_TABLE = "app/services/keyring/purpose.py"

#: Names that are the AEAD primitive, in any of its spellings.
PRIMITIVE_NEEDLES = ("xchacha20poly1305", "xchacha20_poly1305")
#: How the purpose is named.
PURPOSE_NEEDLES = ("RUN_HANDLE", "run-handle")
CALLS = ("inspect_handle", "open_handle")
#: What a function that makes a handle would be called.
MINTING_WORDS = ("issue", "seal", "encrypt", "mint", "stamp")


def modules() -> Iterator[Tuple[str, ast.Module]]:
    for tree in TREES:
        if not tree.is_dir():
            continue
        for path in sorted(tree.rglob("*.py")):
            rel = path.relative_to(ROOT).as_posix()
            yield rel, ast.parse(path.read_text(encoding="utf-8"), filename=rel)


def _imported_names(tree: ast.Module) -> List[str]:
    names: List[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            names += [f"{node.module or ''}.{a.name}" for a in node.names]
    return names


def _identifiers(tree: ast.Module) -> Iterator[str]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            yield node.id
        elif isinstance(node, ast.Attribute):
            yield node.attr
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            yield node.value
        elif isinstance(node, ast.alias):
            yield node.name


def test_only_the_service_imports_the_primitive_or_names_the_purpose():
    offenders = []
    for rel, tree in modules():
        if rel == SERVICE:
            continue
        for name in _imported_names(tree):
            if any(n in name.lower() for n in PRIMITIVE_NEEDLES):
                offenders.append(f"{rel} imports {name}")
        if rel == PURPOSE_TABLE:
            continue
        for ident in _identifiers(tree):
            if ident in PURPOSE_NEEDLES:
                offenders.append(f"{rel} names the run-handle purpose ({ident})")
    assert not offenders, offenders


def test_only_the_support_route_opens_a_handle():
    offenders = []
    for rel, tree in modules():
        if rel in (ROUTE, SERVICE):
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                func = node.func
                name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)
                if name in CALLS:
                    offenders.append(f"{rel}:{node.lineno} calls {name}")
    assert not offenders, offenders


def test_the_service_opens_and_never_makes_a_handle():
    tree = dict(modules())[SERVICE]
    defined = [n.name for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    minting = [name for name in defined if any(w in name.lower() for w in MINTING_WORDS)]
    assert not minting, f"{SERVICE} defines {minting}"
    imported = _imported_names(tree)
    assert any(name.endswith("_decrypt") for name in imported if "xchacha20poly1305" in name)
    encrypting = [name for name in imported if "encrypt" in name.lower() and not name.endswith("_decrypt")]
    assert not encrypting, f"{SERVICE} imports {encrypting}"
