# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The one shape of a coded refusal (`app/core/refusal.py`), pinned three ways:

1. **The source.** No route of either edition builds a refusal's dictionary by
   hand: an `HTTPException` is given a sentence or a `Refusal` is raised, and a
   refusing `JSONResponse` is given `refusal_body(...)` (or, for the
   validation answer, its list). Every code a `Refusal` names in the source is
   lower-case words joined by `_`.
2. **Every refusal the suites provoke.** `tests/refusal_guard.py` watches each
   `HTTPException` and refusing `JSONResponse` built while a test runs; the
   test fails on one of another shape. The guard is proven here against a
   plant of each older shape.
3. **The wire.** A `Refusal` raised by a route is answered exactly
   `{"detail": {"code", "message", ...context}}`.
"""

from __future__ import annotations

import ast
import pathlib
from typing import Iterator, List, Optional, Tuple

import pytest
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from app.core.refusal import (
    CODE_PATTERN,
    MalformedRefusal,
    Refusal,
    coded,
    detail_problems,
    refusal_body,
)
from tests import refusal_guard

ROOT = pathlib.Path(__file__).resolve().parent.parent
SHIPPED = [ROOT / "app", ROOT / "enterprise" / "brutor_enterprise"]

#: The protocol endpoints whose error body a standard fixes
#: (`{"error", "error_description"}`, RFC 6749 section 5.2 and RFC 7591
#: section 3.2.2): their clients are OAuth clients, not the console.
PROTOCOL_BODIES = {"app/api/v1/endpoints/auth/dcr.py"}


def _sources(root: pathlib.Path = ROOT, bases: Optional[List[pathlib.Path]] = None) -> Iterator[Tuple[str, ast.AST]]:
    for base in bases if bases is not None else SHIPPED:
        for path in sorted(base.rglob("*.py")):
            rel = path.relative_to(root).as_posix()
            if "/tests/" in rel:
                continue
            yield rel, ast.parse(path.read_text(), filename=rel)


def _callee(node: ast.Call) -> str:
    return ast.unparse(node.func).split(".")[-1]


def _argument(node: ast.Call, keyword: str, position: int):
    for kw in node.keywords:
        if kw.arg == keyword:
            return kw.value
    return node.args[position] if len(node.args) > position else None


def _is_dict(node) -> bool:
    return isinstance(node, (ast.Dict, ast.DictComp)) or (
        isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "dict"
    )


def hand_built_refusals(root: pathlib.Path = ROOT, bases: Optional[List[pathlib.Path]] = None) -> List[str]:
    """Every place of the shipped source that builds a refusal's dictionary by hand."""
    found: List[str] = []
    for rel, tree in _sources(root, bases):
        if rel in PROTOCOL_BODIES:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _callee(node)
            if name == "HTTPException":
                detail = _argument(node, "detail", 1)
                if _is_dict(detail) or isinstance(detail, (ast.List, ast.ListComp)):
                    found.append(f"{rel}:{node.lineno}: HTTPException(detail={ast.unparse(detail)[:80]})")
            elif name == "JSONResponse":
                content = _argument(node, "content", 0)
                if isinstance(content, ast.Dict):
                    keys = [k.value for k in content.keys if isinstance(k, ast.Constant)]
                    if "detail" in keys and (keys != ["detail"] or _is_dict(content.values[0])):
                        found.append(f"{rel}:{node.lineno}: JSONResponse(content={ast.unparse(content)[:80]})")
    return found


def literal_codes() -> List[Tuple[str, str]]:
    """(place, code) for every `Refusal(...)`, `coded(...)` and `refusal_body(...)`
    of the shipped source that names its code as a literal."""
    codes: List[Tuple[str, str]] = []
    for rel, tree in _sources():
        imported = {
            alias.asname or alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.ImportFrom) and node.module == "app.core.refusal"
            for alias in node.names
        }
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            name = _callee(node)
            position = {"Refusal": 1, "coded": 0, "refusal_body": 0}.get(name)
            if position is None or name not in imported:
                continue
            code = _argument(node, "code", position)
            if isinstance(code, ast.Constant) and isinstance(code.value, str):
                codes.append((f"{rel}:{node.lineno}", code.value))
    return codes


# ---------------------------------------------------------------------------
# 1. The source
# ---------------------------------------------------------------------------


def test_no_route_builds_a_refusal_by_hand():
    found = hand_built_refusals()
    assert not found, (
        "refusals built by hand; raise Refusal(status, code, message, **context) "
        "or answer refusal_body(...) instead:\n  " + "\n  ".join(found)
    )


def test_every_code_named_in_the_source_is_lower_case_words():
    codes = literal_codes()
    assert codes, "the scan found no Refusal at all: it is not reading the source"
    bad = [f"{place}: {code!r}" for place, code in codes if not CODE_PATTERN.fullmatch(code)]
    assert not bad, "codes that are not lower-case words joined by _:\n  " + "\n  ".join(bad)


def test_the_scan_sees_a_hand_built_refusal(tmp_path):
    planted = tmp_path / "app" / "planted.py"
    planted.parent.mkdir()
    planted.write_text(
        "from fastapi import HTTPException\n"
        "from fastapi.responses import JSONResponse\n"
        "def a():\n"
        "    raise HTTPException(status_code=409, detail={'error': 'x', 'message': 'y'})\n"
        "def b():\n"
        "    return JSONResponse(status_code=423, content={'detail': 'locked', 'reason': 'timed_lock'})\n"
        "def c():\n"
        "    raise HTTPException(422, [{'msg': 'no'}])\n"
    )
    found = hand_built_refusals(tmp_path, [tmp_path / "app"])
    assert [line.split(":")[1] for line in found] == ["4", "6", "8"], found


# ---------------------------------------------------------------------------
# 2. The guard
# ---------------------------------------------------------------------------


def test_the_guard_is_installed_for_the_suites():
    assert refusal_guard.installed()


@pytest.mark.builds_malformed_refusal
@pytest.mark.parametrize(
    "detail",
    [
        {"error": "enterprise_edition_feature", "message": "An Enterprise feature."},
        {"message": "In use.", "used_by": {}},
        {"code": "Not-A-Code", "message": "x"},
        {"code": "in_use", "message": ""},
        {"code": "evidence_failed", "message": "x", "detail": "nested"},
        [{"field": "outcomes", "message": "a list built by hand"}],
        42,
    ],
)
def test_the_guard_records_an_http_exception_of_another_shape(detail):
    before = len(refusal_guard.MALFORMED)
    HTTPException(status_code=409, detail=detail)
    assert len(refusal_guard.MALFORMED) == before + 1
    assert "tests/test_refusal_envelope.py" in refusal_guard.MALFORMED[-1]
    del refusal_guard.MALFORMED[before:]


@pytest.mark.builds_malformed_refusal
@pytest.mark.parametrize(
    "content",
    [
        {"detail": "locked", "reason": "timed_lock"},
        {"detail": "read-only", "maintenance_mode": "drain"},
        {"detail": {"error": "no_records", "detail": "nothing"}},
    ],
)
def test_the_guard_records_a_refusing_json_response_of_another_shape(content):
    before = len(refusal_guard.MALFORMED)
    JSONResponse(status_code=423, content=content)
    assert len(refusal_guard.MALFORMED) == before + 1
    del refusal_guard.MALFORMED[before:]


@pytest.mark.parametrize(
    "detail",
    ["Agent identity not found", None, [{"loc": ["outcomes", 0, "id"], "msg": "required"}]],
)
def test_the_guard_lets_a_sentence_and_the_validation_list_through(detail):
    before = len(refusal_guard.MALFORMED)
    HTTPException(status_code=404, detail=detail)
    JSONResponse(status_code=422, content={"detail": [{"loc": ["body", "name"], "msg": "required", "type": "missing"}]})
    JSONResponse(status_code=200, content={"detail": {"anything": 1}})
    raise_coded = Refusal(409, "agent_identity_in_use", "The agent identity is in use.", runs=["run-1"])
    JSONResponse(status_code=409, content=refusal_body("in_use", "In use.", used_by={}))
    assert raise_coded.detail["code"] == "agent_identity_in_use"
    assert len(refusal_guard.MALFORMED) == before


# ---------------------------------------------------------------------------
# 3. The shape and the wire
# ---------------------------------------------------------------------------


def test_coded_is_code_message_and_the_context():
    assert coded("in_use", "It is in use.", used_by={"agents": []}) == {
        "code": "in_use",
        "message": "It is in use.",
        "used_by": {"agents": []},
    }
    assert detail_problems(coded("a1_b2", "x")) == []


@pytest.mark.parametrize(
    "code, message, context",
    [
        ("InUse", "x", {}),
        ("in-use", "x", {}),
        ("_in_use", "x", {}),
        ("in_use", "", {}),
        ("in_use", "   ", {}),
        ("in_use", "x", {"error": "y"}),
        ("in_use", "x", {"detail": "y"}),
    ],
)
def test_coded_refuses_another_shape(code, message, context):
    with pytest.raises(MalformedRefusal):
        coded(code, message, **context)


def test_a_refusal_is_answered_in_the_one_shape():
    app = FastAPI()

    @app.get("/refused")
    def refused():
        raise Refusal(409, "agent_identity_in_use", "The agent identity has open runs.", runs=["run-1"], headers={"X-A": "1"})

    response = TestClient(app).get("/refused")
    assert response.status_code == 409
    assert response.headers["X-A"] == "1"
    assert response.json() == {
        "detail": {"code": "agent_identity_in_use", "message": "The agent identity has open runs.", "runs": ["run-1"]}
    }


@pytest.mark.builds_malformed_refusal
def test_a_venv_inside_the_repository_is_not_taken_for_its_source(tmp_path):
    """A virtual environment created inside the repository (`.venv/`) holds
    FastAPI under `site-packages`: its frame is the library's, never the place
    the refusal was built. Planted: a package inside a `.venv` of this root
    that builds the refusal on the test's behalf."""
    import importlib.util
    import shutil
    import uuid

    root = pathlib.Path(refusal_guard.__file__).resolve().parents[1]
    venv = root / f".venv-plant-{uuid.uuid4().hex[:8]}"
    package = venv / "lib" / "python3.13" / "site-packages" / "plantpkg"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text(
        "from fastapi import HTTPException\n"
        "def refuse():\n"
        "    return HTTPException(status_code=409, detail={'message': 'In use.'})\n"
    )
    try:
        spec = importlib.util.spec_from_file_location("plantpkg", package / "__init__.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        before = len(refusal_guard.MALFORMED)
        module.refuse()
        assert len(refusal_guard.MALFORMED) == before + 1
        where = refusal_guard.MALFORMED[-1].split(":")[0]
        del refusal_guard.MALFORMED[before:]
        assert where == "tests/test_refusal_envelope.py", where
    finally:
        shutil.rmtree(venv)


def test_only_the_repositorys_source_roots_are_its_source():
    root = pathlib.Path(refusal_guard.__file__).resolve().parents[1]
    assert refusal_guard.is_source(str(root / "app" / "api" / "x.py"))
    assert refusal_guard.is_source(str(root / "enterprise" / "brutor_enterprise" / "x.py"))
    assert refusal_guard.is_source(str(root / "tests" / "test_x.py"))
    assert not refusal_guard.is_source(str(root / ".venv" / "lib" / "python3.13" / "site-packages" / "fastapi" / "exceptions.py"))
    assert not refusal_guard.is_source(str(root / "app" / "site-packages" / "x.py"))
    assert not refusal_guard.is_source(str(root / "tests" / "refusal_guard.py"))
    assert not refusal_guard.is_source("/usr/lib/python3.13/x.py")
