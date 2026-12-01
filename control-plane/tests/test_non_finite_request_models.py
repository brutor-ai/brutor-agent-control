# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
No model of the control plane reads a number JSON has not, however it is written.

JSON has no NaN and no infinity. `NonFiniteNumberGuard` refuses the bare
tokens (`NaN`, `Infinity`, `1e999`), but a float field in lax mode also reads
the TEXT `"nan"`, `"inf"`, `"Infinity"`, `"-inf"`, `"+inf"` (any case) and
`"1e999"` as a non-finite float, and so does a float query parameter. Every
model of both editions is a `BrutorModel` (`app/core/model_base.py`), whose
`allow_inf_nan=False` refuses them; a float parameter says so in its `Query`.

The guard reads what pydantic validates with (each field's core schema), not
the source:

  * every field reachable from a route of either edition's application (its
    body, query, path, header, cookie and form parameters, through every
    dependency, nested model, list, dict, tuple, set, Optional and Union);
  * every pydantic model the two applications have loaded from `app.` or
    `brutor_enterprise.` (a model a route validates by itself, a stored
    document's model, an answer's model);

and fails on any float that allows a non-finite number, and any Decimal that
does. The plants below prove it finds each such position.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple, Union

import pytest
from fastapi import APIRouter, Depends, FastAPI, Form, Header, Query
from fastapi.dependencies.models import Dependant
from fastapi.dependencies.utils import get_dependant
from fastapi.routing import APIRoute, APIWebSocketRoute
from pydantic import BaseModel, ConfigDict, Field, FiniteFloat, TypeAdapter
from starlette.routing import Mount

#: Where the product's own models live.
PRODUCT_MODULES = ("app.", "brutor_enterprise.")

# Keys of a core schema that hold no validation schema: what a value is
# written as (`serialization`), and free data.
_NOT_VALIDATION = frozenset({"serialization", "metadata", "ref", "cls", "config", "custom_error_context"})


def _label(node: Dict[str, Any]) -> Optional[str]:
    if node.get("type") == "model" and isinstance(node.get("cls"), type):
        return node["cls"].__qualname__
    if node.get("type") in ("dataclass", "typed-dict") and isinstance(node.get("cls"), type):
        return node["cls"].__qualname__
    return None


def non_finite_positions(schema: Any, where: str, config: Optional[Dict[str, Any]] = None) -> List[str]:
    """Every position of the core schema `schema` (validated with `config`,
    a `TypeAdapter`'s) that reads a float which may be non-finite, or a
    Decimal which may be NaN or infinite, as a path from `where`.

    What a float allows is its own `allow_inf_nan`, else the configuration
    of the model (dataclass, typed dict) it is a field of, else `config`;
    pydantic's default allows them. A Decimal refuses them unless one of
    those allows them."""
    found: List[str] = []
    seen: Set[Tuple[int, Any]] = set()

    def walk(node: Any, path: str, allows: Optional[bool]) -> None:
        if isinstance(node, (list, tuple)):
            for item in node:
                walk(item, path, allows)
            return
        if not isinstance(node, dict) or (id(node), allows) in seen:
            return
        seen.add((id(node), allows))
        kind = node.get("type")
        label = _label(node)
        if label:
            path = f"{path} -> {label}"
        if isinstance(node.get("config"), dict) and "allow_inf_nan" in node["config"]:
            allows = node["config"]["allow_inf_nan"]
        if kind == "float" and node.get("allow_inf_nan", True if allows is None else allows) is not False:
            found.append(f"{path}: float allows a non-finite number")
        if kind == "decimal" and node.get("allow_inf_nan", bool(allows)) is not False:
            found.append(f"{path}: Decimal allows NaN or an infinity")
        for key, value in node.items():
            if key in _NOT_VALIDATION:
                continue
            if key == "fields" and isinstance(value, dict):
                for name, field in value.items():
                    walk(field, f"{path}.{name}", allows)
            elif isinstance(value, (dict, list, tuple)):
                walk(value, path, allows)

    walk(schema, where, (config or {}).get("allow_inf_nan"))
    return found


def _fields(dependant: Dependant) -> Iterator[Tuple[str, Any]]:
    for kind in ("path_params", "query_params", "header_params", "cookie_params", "body_params"):
        for field in getattr(dependant, kind):
            yield kind.split("_")[0], field
    for sub in dependant.dependencies:
        yield from _fields(sub)


def _routes(routes: List[Any], prefix: str = "", above: Tuple[Any, ...] = ()) -> Iterator[Tuple[str, Any, Tuple[Any, ...]]]:
    """(path, route, the dependencies an including router adds) for every
    route, through every included router and mounted application."""
    for route in routes:
        included = getattr(route, "original_router", None)
        if included is not None:
            context = route.include_context
            yield from _routes(included.routes, prefix + context.prefix,
                               above + tuple(context.dependencies))
        elif isinstance(route, Mount):
            yield from _routes(getattr(route, "routes", []) or [], prefix + route.path, above)
        elif isinstance(route, (APIRoute, APIWebSocketRoute)):
            yield prefix + route.path, route, above


def route_positions(app: FastAPI) -> Tuple[int, List[str]]:
    """How many parameters the routes of `app` take, and every position of
    them that reads a non-finite number."""
    count, found = 0, []
    for path, route, above in _routes(app.router.routes):
        methods = ",".join(sorted(getattr(route, "methods", None) or {"WS"}))
        dependants = [route.dependant] + [get_dependant(path=path, call=d.dependency) for d in above]
        for dependant in dependants:
            for kind, field in _fields(dependant):
                count += 1
                found += non_finite_positions(field._type_adapter.core_schema,
                                              f"{methods} {path} {kind} {field.name}",
                                              getattr(field._type_adapter, "_config", None))
    return count, found


def product_models() -> List[type]:
    """Every loaded pydantic model of the product."""
    out, todo, seen = [], [BaseModel], set()
    while todo:
        for sub in todo.pop().__subclasses__():
            if sub in seen:
                continue
            seen.add(sub)
            todo.append(sub)
            if sub.__module__.startswith(PRODUCT_MODULES):
                out.append(sub)
    return out


def model_positions(models: List[type]) -> List[str]:
    found = []
    for model in models:
        schema = model.__pydantic_core_schema__
        if not isinstance(schema, dict):  # not built yet (a forward reference)
            model.model_rebuild(force=True)
            schema = model.__pydantic_core_schema__
        found += non_finite_positions(schema, f"{model.__module__}.{model.__qualname__}")
    return found


def _apps() -> Dict[str, FastAPI]:
    from tests.app_factory import create_app, create_community_app, edition_under_test

    apps = {"community": create_community_app()}
    if edition_under_test() != "community":
        apps["enterprise"] = create_app()
    return apps


APPS = _apps()


# ---------------------------------------------------------------------------
# The guard
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("edition", sorted(APPS))
def test_no_route_of_the_edition_reads_a_non_finite_number(edition):
    count, found = route_positions(APPS[edition])
    assert count > 500, f"the walk found {count} parameters: it is not walking the routes"
    assert not found, "\n".join(found)


def test_no_model_of_the_product_reads_a_non_finite_number():
    models = product_models()
    assert len(models) > 1000, f"the walk found {len(models)} models: it is not walking them"
    found = model_positions(models)
    assert not found, "\n".join(found)


# ---------------------------------------------------------------------------
# Plants: the guard finds each position that reads one
# ---------------------------------------------------------------------------

class _Plain(BaseModel):
    rate: float


class _Inner(BaseModel):
    weight: Optional[float] = None


class _Nested(BaseModel):
    ok: float = Field(0, allow_inf_nan=False)
    inner: _Inner
    items: List[_Inner] = []
    by_name: Dict[str, float] = {}
    either: Union[str, float] = ""
    pair: Tuple[int, float] = (0, 0.0)
    many: Set[float] = set()


class _Overridden(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)

    loose: float = Field(0, allow_inf_nan=True)
    price: Decimal = Field(Decimal(0), allow_inf_nan=True)


class _Recursive(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)

    children: List["_Recursive"] = []
    score: float = 0


class _Clean(BaseModel):
    model_config = ConfigDict(allow_inf_nan=False)

    a: float = 0
    b: Optional[List[Dict[str, float]]] = None
    c: Decimal = Decimal(0)
    d: Union[str, float] = ""


def test_plant_a_plain_float_body_is_found():
    found = non_finite_positions(_Plain.__pydantic_core_schema__, "plant")
    assert found == ["plant -> _Plain.rate: float allows a non-finite number"]


def test_plant_every_nested_container_is_found():
    found = non_finite_positions(_Nested.__pydantic_core_schema__, "plant")
    joined = "\n".join(found)
    assert "_Inner.weight" in joined
    for name in ("by_name", "either", "pair", "many"):  # dict, Union, tuple, set
        assert f"_Nested.{name}:" in joined, (name, joined)
    assert "_Nested.ok:" not in joined


def test_plant_a_field_overriding_the_default_is_found():
    found = non_finite_positions(_Overridden.__pydantic_core_schema__, "plant")
    assert found == [
        "plant -> _Overridden.loose: float allows a non-finite number",
        "plant -> _Overridden.price: Decimal allows NaN or an infinity",
    ]


def test_a_recursive_model_is_walked_once():
    assert non_finite_positions(_Recursive.__pydantic_core_schema__, "plant") == []


def test_a_type_adapter_s_configuration_is_read():
    assert non_finite_positions(TypeAdapter(float).core_schema, "x") == ["x: float allows a non-finite number"]
    assert non_finite_positions(TypeAdapter(List[float]).core_schema, "x", {"allow_inf_nan": False}) == []


def test_a_clean_model_is_not_found():
    assert non_finite_positions(_Clean.__pydantic_core_schema__, "plant") == []


def _planted_app() -> FastAPI:
    app = FastAPI()

    def dep(limit: float = Query(1.0)) -> float:
        return limit

    @app.post("/body")
    def body(item: _Plain) -> dict:
        return {}

    @app.get("/query")
    def query(cost: Optional[float] = Query(None), ok: int = 0) -> dict:
        return {}

    @app.get("/header")
    def header(x_weight: float = Header(1.0)) -> dict:
        return {}

    @app.post("/form")
    def form(amount: float = Form(...)) -> dict:
        return {}

    @app.get("/dep")
    def dependency(limit: float = Depends(dep)) -> dict:
        return {}

    @app.get("/annotated")
    def annotated(t: FiniteFloat = Query(1.0, gt=0)) -> dict:
        # The framework rebuilds the parameter from its Query: the
        # annotation's constraint is lost (inf is read, and answered: 500).
        return {}

    @app.get("/clean")
    def clean(n: int = 0, s: str = "", t: float = Query(1.0, allow_inf_nan=False),
              u: Optional[float] = Query(None, gt=0, allow_inf_nan=False)) -> dict:
        return {}

    sub = FastAPI()

    @sub.get("/mounted")
    def mounted(rate: float = 0) -> dict:
        return {}

    app.mount("/sub", sub)

    def cap(cap: float = Query(0)) -> None:
        return None

    router = APIRouter()

    @router.get("/inc")
    def included(r: float = 0) -> dict:
        return {}

    outer = APIRouter()
    outer.include_router(router, prefix="/in")
    app.include_router(outer, prefix="/p", dependencies=[Depends(cap)])
    return app


def test_plant_every_parameter_kind_is_found():
    count, found = route_positions(_planted_app())
    joined = "\n".join(found)
    for where in ("POST /body body item -> _Plain.rate", "GET /query query cost",
                  "GET /header header x_weight", "POST /form body amount",
                  "GET /dep query limit", "GET /sub/mounted query rate",
                  "GET /p/in/inc query r", "GET /p/in/inc query cap",
                  "GET /annotated query t"):
        assert where in joined, (where, joined)
    assert "/clean" not in joined and " ok" not in joined
    assert len(found) == 9, joined


def test_plant_a_product_model_is_found(monkeypatch):
    planted = type("PlantedProductModel", (BaseModel,), {
        "__module__": "app.planted", "__annotations__": {"x": float}, "x": 0.0})
    assert planted in product_models()
    found = model_positions([planted])
    assert found == ["app.planted.PlantedProductModel -> PlantedProductModel.x: float allows a non-finite number"]
