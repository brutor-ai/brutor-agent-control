# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A closed block of a kind's spec: a product document a file carries (a
binding's limits, the outcome catalogue, a data scope's keys and rules, a
run policy's rule), validated when the document is read by the product's
own model of it, and published as that model's JSON Schema.

One model gives both, so the schema `GET /config/schema` publishes (and
`brutor validate` checks offline) and the check the plan runs cannot
disagree: a member the model does not have is refused with its path
(`spec.models[0].limits.budget.dailyLimitUsdd`), at plan time and offline.

A block a file writes in camelCase (`camel`) is checked in the file's own
form: each member as the file states it must be the camelCase of a product
member (`monthlyLimitUsd`, never `monthly_limit_usd`), then the product's
form is validated and each problem's path given back in camelCase.
`verbatim` names the members whose own keys are identifiers (a tool's name
under `perTool`), never renamed; `opaque` names the members whose values
are documents of another format kept as written (a JSON Schema document),
whose contents are neither checked for their form nor renamed. A block a
file writes as the product does
(a run policy's rule, the envelope's terms) is validated as it is.

The value stays the JSON the file wrote: what a plan normalizes, compares
and writes is the document, not a model's dump of it.
"""

from __future__ import annotations

from functools import lru_cache
from typing import Annotated, Any, Callable, Dict, FrozenSet, Iterable, List, Optional, Tuple

from pydantic import AfterValidator, TypeAdapter, ValidationError, ValidationInfo, WithJsonSchema
from pydantic_core import InitErrorDetails, PydanticCustomError

from app.core import validation_errors

from app.services.config_as_code.kinds import doc_case

Loc = Tuple[Any, ...]


def inline(schema: Dict[str, Any], rename: Callable[[str], str] = lambda k: k) -> Dict[str, Any]:
    """`schema` with its `$defs` written in place (a block's schema stands
    alone inside its kind's), member names through `rename`, and no OpenAPI
    `discriminator` (its mapping names definitions that are no longer
    there). A map keyed by identifiers is `additionalProperties`: its keys
    are never renamed."""
    defs = schema.get("$defs", {})

    def walk(node: Any, seen: Tuple[str, ...]) -> Any:
        if isinstance(node, list):
            return [walk(n, seen) for n in node]
        if not isinstance(node, dict):
            return node
        ref = node.get("$ref")
        if isinstance(ref, str) and ref.startswith("#/$defs/"):
            name = ref.rsplit("/", 1)[1]
            if name in seen:
                raise ValueError(f"a closed block's schema may not be recursive ({name})")
            return walk({**defs.get(name, {}), **{k: v for k, v in node.items() if k != "$ref"}}, seen + (name,))
        out: Dict[str, Any] = {}
        for key, item in node.items():
            if key in ("$defs", "discriminator"):
                continue
            if key == "properties" and isinstance(item, dict):
                out[key] = {rename(k): walk(v, seen) for k, v in item.items()}
            elif key == "required" and isinstance(item, list):
                out[key] = [rename(k) for k in item]
            else:
                out[key] = walk(item, seen)
        if "patternProperties" in out and "additionalProperties" not in out and "properties" not in out:
            # A map whose keys must match a pattern (a tool's name): a key
            # that does not is refused by the model, so by the schema too.
            out["additionalProperties"] = False
        return out

    return walk(schema, ())


def _error(loc: Loc, kind: str, message: str, value: Any) -> InitErrorDetails:
    return InitErrorDetails(type=PydanticCustomError(kind, "{message}", {"message": message}), loc=loc, input=value)


def _message(detail: InitErrorDetails) -> str:
    error = detail["type"]
    return error.message() if isinstance(error, PydanticCustomError) else str(error)


def _file_members(value: Any, verbatim: FrozenSet[str], loc: Loc, out: List[InitErrorDetails],
                  top_verbatim: bool = False, opaque: FrozenSet[str] = frozenset()) -> None:
    """A problem for each member a file writes in a form that is not the
    camelCase of a product member (`top_verbatim`: the value's own keys are
    identifiers, its members' are not)."""
    if top_verbatim and isinstance(value, dict):
        for key, item in value.items():
            _file_members(item, verbatim, loc + (key,), out, opaque=opaque)
        return
    if isinstance(value, list):
        for i, item in enumerate(value):
            _file_members(item, verbatim, loc + (i,), out, opaque=opaque)
        return
    if not isinstance(value, dict):
        return
    for key, item in value.items():
        product = doc_case.snake(key) if isinstance(key, str) else key
        if isinstance(key, str) and doc_case.camel(product) != key:
            out.append(_error(loc + (key,), "member_form",
                              f"write it as {doc_case.camel(product)!r} (files name members in camelCase)", item))
            continue
        if product in opaque:
            continue
        if product in verbatim and isinstance(item, dict):
            for name, inner in item.items():
                _file_members(inner, verbatim, loc + (key, name), out, opaque=opaque)
        else:
            _file_members(item, verbatim, loc + (key,), out, opaque=opaque)


def _file_loc(loc: Loc, verbatim: FrozenSet[str], top_verbatim: bool = False,
              opaque: FrozenSet[str] = frozenset()) -> Loc:
    """A product-form error location as the file names it."""
    out: List[Any] = []
    raw = top_verbatim
    for i, part in enumerate(loc):
        if isinstance(part, str) and part in opaque and not raw:
            return (*out, part, *loc[i + 1:])
        if isinstance(part, str) and not raw:
            out.append(doc_case.camel(part))
            raw = part in verbatim
        else:
            out.append(part)
            raw = False
    return tuple(out)


#: The error of a union's member that the value is not of the type of: noise
#: beside the error of the member it is.
_SHAPE_ERRORS = frozenset({"list_type", "dict_type", "model_type", "model_attributes_type"})


def _data_loc(value: Any, loc: Loc) -> Loc:
    """An error location through the value itself: a union's tag or member
    label (`requires`, `list[...]`) is not a member of the document."""
    out: List[Any] = []
    node = value
    for i, part in enumerate(loc):
        if isinstance(node, dict) and part in node:
            out.append(part)
            node = node[part]
        elif isinstance(node, list) and isinstance(part, int) and 0 <= part < len(node):
            out.append(part)
            node = node[part]
        elif isinstance(node, dict) and isinstance(part, str) and not part.isidentifier():
            continue  # a union member's label
        elif isinstance(node, dict) and i == len(loc) - 1:
            out.append(part)  # the member that is missing, or not allowed
        elif not isinstance(node, (dict, list)):
            break
    return tuple(out)


def _problems_of(errors: List[Dict[str, Any]], value: Any) -> List[Tuple[Loc, str, str, Any]]:
    """`(location, type, message, input)` of each error (as
    `validation_errors.problems` answered them: never a value sent), located
    in the document, without the noise of a union's other members."""
    found = []
    for err in errors:
        loc = tuple(err["loc"])
        if err["type"] in ("union_tag_invalid", "union_tag_not_found"):
            # The member that tells the union's members apart.
            loc += (str((err.get("ctx") or {}).get("discriminator", "")).strip("'"),)
        found.append((_data_loc(value, loc), err["type"], err["msg"].removeprefix("Value error, "),
                      err.get("input")))
    real = [f for f in found if f[1] not in _SHAPE_ERRORS]
    out = []
    for f in found:
        if f[1] in _SHAPE_ERRORS and any(r[0][:len(f[0])] == f[0] for r in real):
            continue
        if f not in out:
            out.append(f)
    return out


#: The prefix of a closed block's error type: what follows is the code of
#: the plan's problem (`problem_code`).
CODE_PREFIX = "closed:"


def problem_code(error_type: str, default: str = "invalid") -> str:
    """The code of the plan's problem for a validation error of `error_type`."""
    return error_type[len(CODE_PREFIX):] if error_type.startswith(CODE_PREFIX) else default


@lru_cache(maxsize=None)
def _adapter(annotation: Any) -> TypeAdapter:
    return TypeAdapter(annotation)


def check(annotation: Any, value: Any, *, camel: bool, verbatim: FrozenSet[str] = frozenset(),
          top_verbatim: bool = False, title: str = "closed block", code: str = "invalid",
          opaque: FrozenSet[str] = frozenset()) -> Any:
    """`value` if `annotation` (a model or a type) takes it (in the file's
    form), else a ValidationError with one problem per member, each at its path.
    `top_verbatim`: the block's own keys are identifiers (a media mode),
    never renamed; its members' are camelCase."""
    problems: List[InitErrorDetails] = []
    product = value
    if camel:
        _file_members(value, verbatim, (), problems, top_verbatim, opaque)
        problems = [_error(tuple(p["loc"]), CODE_PREFIX + code, _message(p), p["input"]) for p in problems]
        if problems:
            raise ValidationError.from_exception_data(title, problems)
        product = doc_case.to_product(value, verbatim, top_verbatim=top_verbatim, opaque=opaque)
    try:
        _adapter(annotation).validate_python(product)
    except ValidationError as e:
        for loc, _kind, message, given in _problems_of(validation_errors.problems(e, product, annotation), product):
            problems.append(_error(_file_loc(loc, verbatim, top_verbatim, opaque) if camel else loc, CODE_PREFIX + code,
                                   message, given))
        raise ValidationError.from_exception_data(title, problems)
    return value


def block(model: Any, description: str, *, camel: bool, verbatim: Iterable[str] = (), top_verbatim: bool = False,
          nullable: bool = True, schema: Optional[Dict[str, Any]] = None, code: str = "invalid",
          opaque: Iterable[str] = ()) -> Any:
    """The annotation of a closed block whose product model is `model` (a
    model or any type a `TypeAdapter` takes): the JSON the file wrote,
    validated by `model`, published as `model`'s schema (or `schema`, when
    the block's schema is generated from the same vocabulary another way)."""
    adapter = TypeAdapter(model)
    keep = frozenset(verbatim)
    kept_whole = frozenset(opaque)
    published = dict(schema) if schema is not None else inline(
        adapter.json_schema(), doc_case.camel if camel else (lambda k: k))
    if top_verbatim and camel and schema is None:
        # The block's own keys are identifiers: as the product names them.
        own = {doc_case.camel(k): k for k in adapter.json_schema().get("properties", {})}
        published["properties"] = {own.get(k, k): v for k, v in published.get("properties", {}).items()}
    published["description"] = description
    if nullable:
        published = {"anyOf": [published, {"type": "null"}], "description": description}

    def validate(value: Any) -> Any:
        if value is None and nullable:
            return None
        return check(model, value, camel=camel, verbatim=keep, top_verbatim=top_verbatim, code=code,
                     opaque=kept_whole)

    annotation = Optional[Any] if nullable else Any
    return Annotated[annotation, AfterValidator(validate), WithJsonSchema(published)]


def camel_document(description: str, *, verbatim: Iterable[str] = (), code: str = "invalid") -> Any:
    """The annotation of a product document a file writes in camelCase whose
    check is the product's own, at plan time (a model's or a server's
    tenant-wide governance, whose members depend on the model's mode): an
    object whose member names, at every depth, are camelCase (a member in
    another form is refused with the form to write), published as an object
    whose names are camelCase."""
    keep = frozenset(verbatim)
    published = {"anyOf": [{"type": "object", "description": description,
                            "propertyNames": {"pattern": CAMEL_NAME}}, {"type": "null"}],
                 "description": description}

    def validate(value: Any) -> Any:
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ValidationError.from_exception_data(code, [
                _error((), CODE_PREFIX + code, "an object of members in camelCase", value)])
        problems: List[InitErrorDetails] = []
        _file_members(value, keep, (), problems)
        if problems:
            raise ValidationError.from_exception_data(code, [
                _error(tuple(p["loc"]), CODE_PREFIX + code, _message(p), p["input"]) for p in problems])
        return value

    return Annotated[Optional[Any], AfterValidator(validate), WithJsonSchema(published)]


#: A tied block's model for a value of its sibling that takes no block.
NO_BLOCK = None


class Tied:
    """A closed block whose model is chosen by a sibling member of the same
    object (a model's tenant governance by its `mode`, an argument policy's
    analyzer settings by its `analyzer`, a grant's constraints by its
    `actionType`): `models` maps each value of the sibling to its model
    (`NO_BLOCK`: that value takes none), `default` is the model of every
    other value (and of none stated).

    `annotation` is the member's type: validated in the file's form by the
    model its sibling names (the sibling is a member stated before it), and
    published as any of the models. `ties(member, sibling)` are the
    `allOf` entries of the object's schema that tie the member's schema to
    the sibling's value, so `validate` checks offline what the plan checks."""

    def __init__(self, sibling: str, models: Dict[Any, Any], description: str, *, default: Any = NO_BLOCK,
                 camel: bool = True, verbatim: Iterable[str] = (), what: str = "", code: str = "invalid") -> None:
        self.sibling = sibling
        self.models = dict(models)
        self.default = default
        self.camel = camel
        self.verbatim = frozenset(verbatim)
        self.what = what or sibling
        self.description = description
        self._adapters: Dict[int, TypeAdapter] = {}
        rename = doc_case.camel if camel else (lambda k: k)
        self._schemas: Dict[int, Dict[str, Any]] = {}
        variants: List[Dict[str, Any]] = []
        for model in [*self.models.values(), default]:
            if model is NO_BLOCK or id(model) in self._schemas:
                continue
            self._adapters[id(model)] = TypeAdapter(model)
            self._schemas[id(model)] = inline(self._adapters[id(model)].json_schema(), rename)
            variants.append(self._schemas[id(model)])
        published = {"anyOf": [*variants, {"type": "null"}], "description": description}

        def validate(value: Any, info: ValidationInfo) -> Any:
            if value is None:
                return None
            tag = info.data.get(sibling)
            tag = getattr(tag, "value", tag)
            model = self.models.get(tag, default)
            if model is NO_BLOCK:
                if value == {}:
                    return value
                raise ValidationError.from_exception_data(code, [_error(
                    (), CODE_PREFIX + code, f"{self.what} {tag!r} takes none: leave it out", value)])
            return check(model, value, camel=camel, verbatim=self.verbatim, code=code)

        self.annotation = Annotated[Optional[Any], AfterValidator(validate), WithJsonSchema(published)]

    def _then(self, member: str, model: Any) -> Dict[str, Any]:
        schema = {"anyOf": [{"type": "null"}, {"type": "object", "maxProperties": 0, "additionalProperties": False}]} if model is NO_BLOCK else {"anyOf": [self._schemas[id(model)], {"type": "null"}]}
        return {"properties": {member: schema}}

    def ties(self, member: str, sibling: str) -> List[Dict[str, Any]]:
        """The `allOf` entries tying `member` to the value of `sibling` (the
        names as the object's schema writes them)."""
        out: List[Dict[str, Any]] = [
            {"if": {"properties": {sibling: {"const": value}}, "required": [sibling]}, "then": self._then(member, m)}
            for value, m in self.models.items()
        ]
        out.append({"if": {"not": {"properties": {sibling: {"enum": list(self.models)}}, "required": [sibling]}},
                    "then": self._then(member, self.default)})
        return out


#: A member name as files write it: camelCase.
CAMEL_NAME = r"^[a-z][a-zA-Z0-9]*$"


def vocabulary_block(problems_of: Callable[[Any], List[Tuple[Optional[str], str]]], schema: Dict[str, Any],
                     description: str, *, code: str) -> Any:
    """The annotation of a closed block whose check and schema are both
    generated from one vocabulary rather than a model (the envelope's
    terms): `problems_of(value)` answers `(member, sentence)` for each problem,
    the member None for the block itself."""
    published = {"anyOf": [{**schema, "description": description}, {"type": "null"}], "description": description}

    def validate(value: Any) -> Any:
        found = problems_of(value)
        if found:
            raise ValidationError.from_exception_data(code, [
                _error((member,) if member is not None else (), CODE_PREFIX + code, sentence, value)
                for member, sentence in found
            ])
        return value

    return Annotated[Optional[Any], AfterValidator(validate), WithJsonSchema(published)]


__all__ = ["CAMEL_NAME", "CODE_PREFIX", "NO_BLOCK", "Tied", "block", "camel_document", "check", "inline", "problem_code", "vocabulary_block"]
