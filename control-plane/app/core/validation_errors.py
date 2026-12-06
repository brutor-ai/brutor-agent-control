# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
A request that fails validation is refused without repeating anything it sent.

The framework's default answer (422) carries, for every error, the `input`
that failed, and a validator's message may quote it. A short password came
back in `detail[].input`; a sign-in with the user name left out came back with
the WHOLE body as the input of the missing field; a body sent with the wrong
content type came back as one string. A 422 is written to proxy logs, browser
consoles and bug reports, and which submitted value is a secret cannot be told
reliably from its field's name or type. So no submitted value comes back, as
in the core gateway and the Portal.

One mechanism, for every route of both editions (`install` is called by
`create_app`). Each error keeps where it is (`loc`) and what it is (`type`),
and

  * its `input` is `[redacted]`;
  * every value the request submitted (body, query string, path, headers and
    cookies, and every `input`) is cut out of its `msg` and `ctx` (`cut`);

with one exception, the words of a closed vocabulary. A value that EXACTLY
equals a member of the closed vocabulary (an `Enum`, a `Literal`, a `OneOf`
text) of the field it was sent in, and of the field that failed (that field
or a member under it), is no secret: the schema publishes it. It stays, in
`msg`, `ctx` and (when it is the whole `input`) the input. Exactly: a near
miss (another case, a space, a prefix, a lookalike letter, a number for a
string) is not a member, and a value sent anywhere as free text (a text
field, an unknown member, a header) is cut wherever it occurs, even where it
equals a member elsewhere (`Submission`).

Code that validates a value with a model itself and puts the refusal into an
answer, a stored finding or a log goes through this module too: `problems`
gives an exception's errors, sanitized against the value it was given, so the
location and the message may be shown. `tests/test_validation_error_values.py`
walks every operation of the edition and refuses any other reading of a
validation error.

JSON has no NaN and no infinity (RFC 8259, section 6), but Python's parser
reads `NaN`, `Infinity`, `-Infinity` and turns an out-of-range literal such
as `1e999` into an infinity; it reads an integer of any length, which no
double holds and the gateway's parser refuses. A model that accepted one carried it into a
column or an answer that cannot hold it (the answer could not be written:
500), and a refusal holding one in its context could not be written either.
Two layers (the handler by `install`, the guard by `create_app`, in its
middleware stack):

  * `NonFiniteNumberGuard` refuses such a body on every route whose body
    the framework reads as JSON, before the route runs, with the
    framework's own refusal of a body that is not JSON (`json_invalid`,
    located at the offending number). A route that reads its body itself
    reads it with `loads`, and refuses it as it refuses any body that is not
    JSON.
  * the answer of every refusal is written with any non-finite number left
    in it as the text JSON would have needed (`"NaN"`, `"Infinity"`,
    `"-Infinity"`): a refusal is always a 422, never a 500.

`tests/test_validation_error_non_finite.py` walks every operation with a
JSON body and holds this.

YAML has the same numbers (`.nan`, `.inf`, `-.inf` in every case YAML 1.1
reads, `1.0e+999`, an integer of any length), and every import of a YAML
document stores what it reads as JSON. Every import reads its document with
`yaml_load`, which refuses such a number with the same messages, at its
position and path (`NonFiniteYAMLNumber`, a `yaml.YAMLError`, so the import
refuses it as it refuses any document that is not YAML); `yaml_refusal`
writes it in the shape of the JSON refusal, and `yaml_refused` is the error
a route raises to answer it through the one 422 handler. `tests/test_yaml_non_finite.py`
holds this.
"""

from __future__ import annotations

import collections.abc
import email.message
import enum
import json
import math
import re
import types
import typing
from dataclasses import dataclass, field as _dc_field
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Set, Tuple

from fastapi import FastAPI, Request, params
from fastapi.datastructures import DefaultPlaceholder
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute
import yaml
from pydantic import BaseModel, RootModel, ValidationError
from pydantic_core import core_schema
from starlette.types import ASGIApp, Message, Receive, Scope, Send

REDACTED = "[redacted]"
GENERIC_MESSAGE = "Invalid value."

#: A value this long is cut wherever it occurs; a shorter one only where it is
#: quoted (`'ab'`, `"ab"`, `` `ab` ``), since a one-letter value occurs in
#: every sentence. The core gateway's `json_body::BARE_MIN_CHARS`.
BARE_MIN_CHARS = 4

#: Error types whose message is written by a validator of this code base
#: (`raise ValueError(...)`, an `assert`): it may quote a value bare, so a
#: short value found there as a word replaces the message whole.
_VALIDATOR_ERROR_TYPES = frozenset({"value_error", "assertion_error"})


# ---------------------------------------------------------------------------
# What was submitted
# ---------------------------------------------------------------------------


def _add(value: Any, into: Set[str]) -> None:
    """Every scalar inside `value`, as text: what must not come back. Keys are
    the request's field path and stay (as `loc` does); `null` and booleans are
    not values a sentence can repeat."""
    if value is None or isinstance(value, bool):
        return
    if isinstance(value, str):
        if value:
            into.add(value)
            # A body sent as text may still be JSON: its members are values too.
            if value[:1] in "{[":
                try:
                    _add(json.loads(value), into)
                except ValueError:
                    pass
        return
    if isinstance(value, (bytes, bytearray)):
        _add(bytes(value).decode("utf-8", "replace"), into)
        return
    if isinstance(value, dict):
        for item in value.values():
            _add(item, into)
        return
    if isinstance(value, (list, tuple, set, frozenset)):
        for item in value:
            _add(item, into)
        return
    multi_items = getattr(value, "multi_items", None)  # form data, query params
    if callable(multi_items):
        for _, item in multi_items():
            _add(item, into)
        return
    filename = getattr(value, "filename", None)  # an uploaded file: its name was sent
    if filename is not None or hasattr(value, "file"):
        _add(filename, into)
        return
    into.add(str(value))


def submitted(*sources: Any) -> Set[str]:
    """The text of every value inside `sources`."""
    found: Set[str] = set()
    for source in sources:
        _add(source, found)
    return found


# ---------------------------------------------------------------------------
# The words of a closed vocabulary
# ---------------------------------------------------------------------------


class OneOf:
    """A text field's closed vocabulary, checked and declared at once:
    `severity: Annotated[str, OneOf(SEVERITIES, "severity")]` refuses any
    other value with `<name> must be one of [...]` (the words a hand-written
    membership check used), and tells this module that a member sent there
    is a word of the schema, not a secret."""

    def __init__(self, members: Iterable[str], name: str):
        self.members: FrozenSet[str] = frozenset(members)
        self.name = name
        if not self.members or not all(isinstance(m, str) for m in self.members):
            raise TypeError("OneOf takes a non-empty set of strings")

    def __get_pydantic_core_schema__(self, source: Any, handler: Any) -> Any:
        return core_schema.no_info_after_validator_function(self._check, handler(source))

    def _check(self, value: Any) -> Any:
        if value is not None and not (type(value) is str and value in self.members):
            raise ValueError(f"{self.name} must be one of {sorted(self.members)}")
        return value

    def __repr__(self) -> str:
        return f"OneOf({sorted(self.members)!r}, {self.name!r})"


#: A member as compared: its exact type and its value (`1` is not `"1"`,
#: `True` is not `1`).
Member = Tuple[type, Any]
Loc = Tuple[Any, ...]
#: A scalar the request sent, where it sent it, and the closed vocabulary of
#: the field there (`None`: free text).
Position = Tuple[Loc, Any, Optional[FrozenSet[Member]]]

_SCALARS = (str, int, float)


def _member(value: Any) -> Member:
    return (type(value), value)


def _text(value: Any) -> str:
    return value if isinstance(value, str) else str(value)


def _vocabulary(annotation: Any, metadata: Sequence[Any] = ()) -> Optional[FrozenSet[Member]]:
    """The closed vocabulary `annotation` (with field `metadata`) admits for a
    scalar, or `None` when it admits free text."""
    annotation, metadata = _unwrap(annotation, metadata)
    for meta in metadata:
        if isinstance(meta, OneOf):
            return frozenset((str, m) for m in meta.members)
    origin = typing.get_origin(annotation)
    if origin is typing.Literal:
        members: Set[Member] = set()
        for arg in typing.get_args(annotation):
            inner = _vocabulary(typing.Literal[arg]) if typing.get_origin(arg) is typing.Literal else None
            if inner is not None:
                members |= inner
            elif isinstance(arg, enum.Enum):
                members.add(_member(arg.value))
            elif isinstance(arg, _SCALARS) and not isinstance(arg, bool):
                members.add(_member(arg))
        return frozenset(members) or None
    if isinstance(annotation, type) and issubclass(annotation, enum.Enum):
        values = [m.value for m in annotation]
        if values and all(isinstance(v, _SCALARS) and not isinstance(v, bool) for v in values):
            return frozenset(_member(v) for v in values)
    return None


def _unwrap(annotation: Any, metadata: Sequence[Any] = ()) -> Tuple[Any, List[Any]]:
    meta = list(metadata)
    while typing.get_origin(annotation) is typing.Annotated:
        args = typing.get_args(annotation)
        annotation, meta = args[0], meta + list(args[1:])
    return annotation, meta


def _is_union(annotation: Any) -> bool:
    return typing.get_origin(annotation) in (typing.Union, types.UnionType)


def _is_mapping(origin: Any) -> bool:
    return isinstance(origin, type) and issubclass(origin, collections.abc.Mapping)


def _is_collection(origin: Any) -> bool:
    """A list, a set or another sequence of items of one type (not a tuple:
    its items each have their own; not text)."""
    return isinstance(origin, type) and origin not in (str, bytes, bytearray, tuple) and (
        issubclass(origin, (collections.abc.Sequence, collections.abc.Set)))


def _is_root(annotation: Any) -> bool:
    return isinstance(annotation, type) and issubclass(annotation, RootModel)


def _model_field(model: type, key: Any) -> Optional[Any]:
    """The field of `model` that member `key` of a body fills, if exactly one."""
    if not isinstance(key, str):
        return None
    config = model.model_config
    by_name = bool(config.get("validate_by_name") or config.get("populate_by_name"))
    by_alias = config.get("validate_by_alias", True)
    found = []
    for name, info in model.model_fields.items():
        alias = info.validation_alias if info.validation_alias is not None else info.alias
        if alias is not None and not isinstance(alias, str):
            continue  # AliasPath / AliasChoices: not followed, so free text
        keys = set()
        if alias is None or by_name:
            keys.add(name)
        if alias is not None and by_alias:
            keys.add(alias)
        if key in keys:
            found.append(info)
    return found[0] if len(found) == 1 else None


def _free(value: Any, loc: Loc, out: List[Position]) -> None:
    if isinstance(value, dict):
        for k, v in value.items():
            _free(v, loc + (k,), out)
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            _free(v, loc + (i,), out)
    elif value is not None and not isinstance(value, bool):
        out.append((loc, value, None))


def _walk(annotation: Any, value: Any, loc: Loc, out: List[Position], metadata: Sequence[Any] = ()) -> None:
    """Every scalar of `value` (validated as `annotation`) as a `Position`."""
    if value is None or isinstance(value, bool):
        return
    annotation, metadata = _unwrap(annotation, metadata)
    if _is_union(annotation):
        _walk_union(annotation, value, loc, out, metadata)
        return
    if isinstance(value, _SCALARS):
        out.append((loc, value, _vocabulary(annotation, metadata)))
        return
    origin = typing.get_origin(annotation) or annotation
    args = typing.get_args(annotation)
    if isinstance(value, dict):
        if isinstance(annotation, type) and issubclass(annotation, RootModel):
            root = annotation.model_fields["root"]
            _walk(root.annotation, value, loc, out, root.metadata)
        elif isinstance(annotation, type) and issubclass(annotation, BaseModel):
            for key, item in value.items():
                info = _model_field(annotation, key)
                if info is None:
                    _free(item, loc + (key,), out)
                else:
                    _walk(info.annotation, item, loc + (key,), out, info.metadata)
        elif _is_mapping(origin):
            inner = args[1] if len(args) == 2 else Any
            for key, item in value.items():
                _walk(inner, item, loc + (key,), out)
        else:
            _free(value, loc, out)
        return
    if isinstance(value, list):
        if _is_collection(origin):
            inner = args[0] if args else Any
            for i, item in enumerate(value):
                _walk(inner, item, loc + (i,), out)
        elif origin is tuple and args:
            if len(args) == 2 and args[1] is Ellipsis:
                for i, item in enumerate(value):
                    _walk(args[0], item, loc + (i,), out)
            else:
                for i, item in enumerate(value):
                    if i < len(args):
                        _walk(args[i], item, loc + (i,), out)
                    else:
                        _free(item, loc + (i,), out)
        elif isinstance(annotation, type) and issubclass(annotation, RootModel):
            root = annotation.model_fields["root"]
            _walk(root.annotation, value, loc, out, root.metadata)
        else:
            _free(value, loc, out)
        return
    _free(value, loc, out)


def _applies(annotation: Any, value: Any) -> bool:
    """Whether a branch of a union could have taken `value` at all: a model
    whose `Literal` member (its discriminator) refuses what was sent did not."""
    annotation, _ = _unwrap(annotation)
    if annotation is type(None):
        return False
    origin = typing.get_origin(annotation) or annotation
    if isinstance(value, dict):
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            for key, item in value.items():
                info = _model_field(annotation, key)
                if info is not None and typing.get_origin(_unwrap(info.annotation)[0]) is typing.Literal:
                    vocab = _vocabulary(info.annotation, info.metadata)
                    if vocab is not None and _member(item) not in vocab:
                        return False
            return True
        return annotation is Any or _is_mapping(origin) or _is_root(annotation)
    if isinstance(value, list):
        return annotation is Any or _is_collection(origin) or origin is tuple or _is_root(annotation)
    if isinstance(annotation, type) and issubclass(annotation, BaseModel) and not _is_root(annotation):
        return False
    return not (_is_mapping(origin) or _is_collection(origin) or origin is tuple)


def _walk_union(annotation: Any, value: Any, loc: Loc, out: List[Position], metadata: Sequence[Any]) -> None:
    """A union: a scalar is at a closed position only where EVERY branch that
    could have taken the value agrees it is, with the members they share."""
    branches = [b for b in typing.get_args(annotation) if _applies(b, value)]
    if not branches:
        _free(value, loc, out)
        return
    walks: List[Dict[Loc, Position]] = []
    for branch in branches:
        found: List[Position] = []
        _walk(branch, value, loc, found, metadata)
        walks.append({p[0]: p for p in found})
    every: List[Loc] = []
    for walked in walks:
        every += [at for at in walked if at not in every]
    for at in every:
        seen = [w.get(at) for w in walks]
        vocabs = [p[2] for p in seen if p is not None]
        scalar = next(p[1] for p in seen if p is not None)
        if len(vocabs) == len(walks) and all(v is not None for v in vocabs):
            shared = frozenset.intersection(*vocabs)
            out.append((at, scalar, shared or None))
        else:
            out.append((at, scalar, None))


@dataclass
class Submission:
    """What a request (or a value validated by hand) sent, sorted into the
    words of a closed vocabulary and everything else.

    `typed` walks a value with the type it was validated as; `untyped`
    adds values no schema describes (headers, cookies, an unknown query
    parameter), which are free text. A text is `visible_to` an error only if
    every place it was sent is a closed field it is a member of, and it is a
    member of the vocabulary of a field at or under the error's `loc`."""

    positions: List[Position] = _dc_field(default_factory=list)
    roots: List[Tuple[Loc, Any]] = _dc_field(default_factory=list)
    free: Set[str] = _dc_field(default_factory=set)

    def typed(self, annotation: Any, value: Any, loc: Loc = (), metadata: Sequence[Any] = ()) -> "Submission":
        found: List[Position] = []
        _walk(annotation, value, tuple(loc), found, metadata)
        self.positions += found
        self.roots.append((tuple(loc), value))
        for _, scalar, vocab in found:
            if vocab is None or _member(scalar) not in vocab:
                _add(scalar, self.free)
        return self

    def untyped(self, *sources: Any) -> "Submission":
        for source in sources:
            _add(source, self.free)
        return self

    def at(self, loc: Loc) -> Tuple[bool, Any]:
        """(found, value): what was sent at `loc`, by a typed walk."""
        for root, value in self.roots:
            if tuple(loc[: len(root)]) != root:
                continue
            for part in loc[len(root):]:
                if isinstance(value, dict) and part in value:
                    value = value[part]
                elif isinstance(value, list) and isinstance(part, int) and 0 <= part < len(value):
                    value = value[part]
                else:
                    break
            else:
                return True, value
        return False, None

    def covers(self, loc: Loc, value: Any) -> bool:
        """Whether `value` (an error's `input`) is what was sent at `loc`."""
        found, sent = self.at(loc)
        return found and _same(sent, value)

    def visible_to(self, loc: Loc) -> Set[str]:
        loc = tuple(loc)
        scope: Set[str] = set()
        members: Set[str] = set()
        for at, scalar, vocab in self.positions:
            if vocab is None:
                continue
            if _member(scalar) in vocab:
                members.add(_text(scalar))
            if at[: len(loc)] == loc:
                scope |= {_text(v) for _, v in vocab}
        return (members & scope) - self.free

    def visible_input(self, loc: Loc, value: Any) -> bool:
        """Whether an error's `input` is itself a visible member at `loc`."""
        if not isinstance(value, _SCALARS) or isinstance(value, bool) or not self.covers(loc, value):
            return False
        loc = tuple(loc)
        here = [vocab for at, _, vocab in self.positions if at == loc]
        return (len(here) == 1 and here[0] is not None and _member(value) in here[0]
                and _text(value) in self.visible_to(loc))


def _same(a: Any, b: Any) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(_same(x, y) for x, y in zip(a, b))
    return a == b


# ---------------------------------------------------------------------------
# Cutting it out
# ---------------------------------------------------------------------------


def _forms(value: str) -> List[str]:
    """`value` as a message may quote it."""
    return [
        repr(value), json.dumps(value), json.dumps(value, ensure_ascii=False),
        f"'{value}'", f'"{value}"', f"`{value}`",
    ]


def _word(value: str) -> re.Pattern:
    return re.compile(r"(?<![0-9A-Za-z_])" + re.escape(value) + r"(?![0-9A-Za-z_])")


def cut(text: str, values: Iterable[str], *, written_by_a_validator: bool = False) -> str:
    """`text` with every one of `values` cut out: in every quoted form, and
    bare once it is `BARE_MIN_CHARS` long; overlapping cuts become one
    `[redacted]`. A shorter value found as a word of a validator's own
    sentence cannot be cut without mangling it: that sentence is replaced
    whole by `GENERIC_MESSAGE`. A value that only happens to equal a word of
    the sentence costs that word; no submitted value survives."""
    if not isinstance(text, str) or not text:
        return text
    hidden = [False] * len(text)

    def hide(pattern: str) -> None:
        if not pattern:
            return
        at = text.find(pattern)
        while at != -1:
            for i in range(at, at + len(pattern)):
                hidden[i] = True
            at = text.find(pattern, at + 1)

    for value in values:
        if not value:
            continue
        for form in _forms(value):
            hide(form)
        if len(value) >= BARE_MIN_CHARS:
            hide(value)
    out: List[str] = []
    in_cut = False
    for i, ch in enumerate(text):
        if hidden[i]:
            if not in_cut:
                out.append(REDACTED)
                in_cut = True
        else:
            out.append(ch)
            in_cut = False
    result = "".join(out)
    if written_by_a_validator:
        remaining = result.replace(REDACTED, " ")
        if any(len(v) < BARE_MIN_CHARS and _word(v).search(remaining) for v in values if v):
            return GENERIC_MESSAGE
    return result


def _cut_ctx(value: Any, values: Set[str], *, written_by_a_validator: bool) -> Any:
    if isinstance(value, dict):
        return {k: _cut_ctx(v, values, written_by_a_validator=written_by_a_validator) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_cut_ctx(v, values, written_by_a_validator=written_by_a_validator) for v in value]
    if isinstance(value, str):
        out = cut(value, values, written_by_a_validator=written_by_a_validator)
        return REDACTED if out == GENERIC_MESSAGE and value != GENERIC_MESSAGE else out
    if value is None or isinstance(value, bool):
        return value
    # A number (a limit, a length): kept unless it is, as text, a value sent.
    text = str(value)
    return value if cut(text, values, written_by_a_validator=written_by_a_validator) == text else REDACTED


def sanitize_errors(errors: List[dict], sent: Iterable[Any] = (),
                    submission: Optional[Submission] = None) -> List[dict]:
    """`errors` (as the framework encodes them) without any submitted value:
    every `input` is `[redacted]`, and every value of `sent`, of `submission`
    and of every `input` is cut out of every `msg` and `ctx`; except a word of
    a closed vocabulary, which `submission` (the typed walk of what was sent)
    shows to be one (`Submission.visible_to`). Values of `sent` are free text."""
    submission = submission if submission is not None else Submission()
    submission.untyped(*sent)
    values: Set[str] = set()
    for _, scalar, _ in submission.positions:
        _add(scalar, values)
    values |= submission.free
    for error in errors:
        if isinstance(error, dict) and "input" in error:
            _add(error["input"], values)
            # An input that is not what was sent where the error is (a value a
            # validator made, a union branch's location) is free text.
            if not submission.covers(tuple(error.get("loc") or ()), error["input"]):
                submission.untyped(error["input"])
    out: List[dict] = []
    for error in errors:
        error = dict(error)
        own = error.get("type") in _VALIDATOR_ERROR_TYPES
        loc = tuple(error.get("loc") or ())
        shown = submission.visible_to(loc)
        cuts = sorted(values - shown, key=len, reverse=True)
        if "input" in error:
            error["input"] = error["input"] if submission.visible_input(loc, error["input"]) else REDACTED
        if isinstance(error.get("msg"), str):
            error["msg"] = cut(error["msg"], cuts, written_by_a_validator=own)
        if "ctx" in error:
            error["ctx"] = _cut_ctx(error["ctx"], set(cuts), written_by_a_validator=own)
        error.pop("url", None)
        out.append(error)
    return out


def problems(exc: ValidationError, sent: Any, schema: Any) -> List[dict]:
    """The errors of `exc`, raised validating `sent` as `schema` (the model or
    type it was validated as), sanitized: each with its `type`, `loc`, `msg`
    and `ctx`, and `input` `[redacted]`, a word of `schema`'s closed
    vocabularies excepted. The one way code of this code base reads a
    validation error to show, store or log it."""
    return sanitize_errors(jsonable_encoder(exc.errors(include_url=False)), (),
                           Submission().typed(schema, sent))


def dotted(loc: Iterable[Any]) -> str:
    """A location as a dotted path (`body.items.0.name`)."""
    return ".".join(str(part) for part in loc)


def _request_submission(request: Request, body: Any) -> Submission:
    """What the request sent, walked with the types of the route's
    parameters: the body and the query and path parameters. Headers,
    cookies and every value no parameter reads are free text."""
    sub = Submission()
    route = request.scope.get("route")
    dependant = getattr(route, "dependant", None)
    query_items = list(request.query_params.multi_items())
    path_params = dict(request.path_params)
    taken_query: Set[int] = set()
    taken_path: Set[str] = set()
    if dependant is not None:
        try:
            from fastapi.dependencies import utils as fu
            body_params = list(fu._get_flat_body_params(dependant))
            embed = fu._should_embed_body_fields(body_params)
            query_fields, path_fields = [], []
            pending = [dependant]
            while pending:
                current = pending.pop()
                query_fields += current.query_params
                path_fields += current.path_params
                pending += current.dependencies
            query_fields = fu._get_flat_fields_from_params(query_fields)
            path_fields = fu._get_flat_fields_from_params(path_fields)
            alias = fu.get_validation_alias
            sequence = fu.field_annotation_is_sequence
        except (ImportError, AttributeError, TypeError):
            dependant = None
    if dependant is not None:
        if isinstance(body, (dict, list)) and body_params:
            if not embed and len(body_params) == 1:
                info = body_params[0].field_info
                sub.typed(info.annotation, body, ("body",), info.metadata)
            elif isinstance(body, dict):
                fields = {alias(f): f for f in body_params}
                for key, item in body.items():
                    if key in fields:
                        info = fields[key].field_info
                        sub.typed(info.annotation, item, ("body", key), info.metadata)
                    else:
                        sub.untyped(item)
            else:
                sub.untyped(body)
        else:
            sub.untyped(body)
        for f in query_fields:
            name, info = alias(f), f.field_info
            at = [i for i, (k, _) in enumerate(query_items) if k == name]
            if not at:
                continue
            if sequence(info.annotation):
                taken_query.update(at)
                sub.typed(info.annotation, [query_items[i][1] for i in at], ("query", name), info.metadata)
            else:
                taken_query.add(at[-1])
                sub.typed(info.annotation, query_items[at[-1]][1], ("query", name), info.metadata)
        for f in path_fields:
            name, info = alias(f), f.field_info
            if name in path_params:
                taken_path.add(name)
                sub.typed(info.annotation, path_params[name], ("path", name), info.metadata)
    else:
        sub.untyped(body)
    sub.untyped(
        [v for i, (_, v) in enumerate(query_items) if i not in taken_query],
        [v for k, v in path_params.items() if k not in taken_path],
        dict(request.cookies),
        [value for _, value in request.headers.items()],
    )
    # `Authorization: Bearer <credentials>`: the credentials alone too.
    authorization = request.headers.get("authorization") or ""
    scheme, _, credentials = authorization.partition(" ")
    if scheme and credentials.strip():
        sub.untyped(credentials.strip())
    return sub


def json_safe(value: Any) -> Any:
    """`value` with every non-finite number written as the text JSON would
    have needed: the answer can always be written."""
    if isinstance(value, float) and not math.isfinite(value):
        return "NaN" if math.isnan(value) else ("Infinity" if value > 0 else "-Infinity")
    if isinstance(value, dict):
        return {key: json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_safe(item) for item in value]
    return value


async def request_validation_error_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
    submission = _request_submission(request, getattr(exc, "body", None))
    detail = json_safe(sanitize_errors(jsonable_encoder(exc.errors()), (), submission))
    return JSONResponse(status_code=422, content={"detail": detail})


# ---------------------------------------------------------------------------
# Numbers JSON has not
# ---------------------------------------------------------------------------

NON_FINITE_MESSAGE = "NaN and the infinities are not JSON numbers"
OUT_OF_RANGE_MESSAGE = "Number out of range"


class _NotAJSONNumber(Exception):
    pass


def _refuse_constant(name: str) -> Any:
    raise _NotAJSONNumber(name)


def _finite(text: str) -> float:
    value = float(text)
    if math.isinf(value):
        raise _NotAJSONNumber(text)
    return value


def within_a_doubles_range(value: int) -> bool:
    """Whether a double holds the integer `value` (as a finite number)."""
    try:
        float(value)
    except OverflowError:
        return False
    return True


def _finite_int(text: str) -> int:
    # Only an integer of more than 308 digits can be past a double's range.
    if len(text) > 308 and math.isinf(float(text)):
        raise _NotAJSONNumber(text)
    return int(text)


# The JSON tokens a number can hide in: a string (skipped whole, so that a
# "NaN" inside one is text), the constants Python reads, and a number.
JSON_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|(-?Infinity|NaN)|(-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?)')
# Only a number with an exponent, or of more than 308 digits, can be out of
# a double's range.
_MAYBE_OUT_OF_RANGE = re.compile(r"[0-9][eE]|[0-9]{309}")


def non_finite_number(body: bytes) -> Optional[Tuple[int, str, str]]:
    """(position, message, the document as text) of the first number of the
    JSON document `body` that JSON has not, or None: the body holds none,
    or is not a document Python's parser reads at all (the framework, or
    the route, refuses that one itself)."""
    try:
        text = body.decode(json.detect_encoding(body))
        if "NaN" not in text and "Infinity" not in text and not _MAYBE_OUT_OF_RANGE.search(text):
            return None  # the common case, without a second parse
        json.loads(text, parse_constant=_refuse_constant, parse_float=_finite, parse_int=_finite_int)
    except _NotAJSONNumber:
        pass
    except (ValueError, RecursionError):
        return None
    else:
        return None
    for match in JSON_TOKEN.finditer(text):
        if match.group(1):
            return match.start(), NON_FINITE_MESSAGE, text
        number = match.group(2)
        if number and math.isinf(float(number)):
            return match.start(), OUT_OF_RANGE_MESSAGE, text
    # The parser found one; the tokens always do too. Never answer less.
    return 0, NON_FINITE_MESSAGE, text


def loads(raw: Any, **kwargs: Any) -> Any:
    """`json.loads` for a route that reads its body itself: a number JSON
    has not is refused as the parser refuses anything that is not JSON
    (`json.JSONDecodeError`, a `ValueError`), so the route's own refusal of
    a body that is not JSON answers it."""
    found = non_finite_number(raw if isinstance(raw, bytes) else str(raw).encode("utf-8"))
    if found is not None:
        position, why, text = found
        raise json.JSONDecodeError(why, text, position)
    return json.loads(raw, **kwargs)


def _reads_json(scope: Scope) -> bool:
    """Whether the framework reads the body of this request as JSON: the
    route has a body that is not a form, and the content type is JSON (or
    absent, where the route does not insist on one). The same rule as the
    framework's request handler."""
    route = scope.get("route")
    if not isinstance(route, APIRoute) or route.body_field is None:
        return False
    if isinstance(route.body_field.field_info, params.Form):
        return False
    content_type = None
    for name, value in scope.get("headers") or ():
        if name.lower() == b"content-type":
            content_type = value.decode("latin-1")
            break
    if not content_type:
        strict = route.strict_content_type
        return not (strict.value if isinstance(strict, DefaultPlaceholder) else strict)
    message = email.message.Message()
    message["content-type"] = content_type
    subtype = message.get_content_subtype()
    return message.get_content_maintype() == "application" and (subtype == "json" or subtype.endswith("+json"))


class NonFiniteNumberGuard:
    """Refuses a JSON body holding a number JSON has not, on every route
    whose body the framework reads as JSON.

    Pure ASGI: it wraps `receive`. When the route first reads its body the
    route is known (`scope["route"]`); the guard then reads the whole body,
    and either hands it on unchanged or raises the parser's own error, which
    the framework answers as it answers any body that is not JSON (422
    `json_invalid`, through `request_validation_error_handler`). A route
    without such a body (one that reads its body itself) is never touched."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        decided = False

        async def guarded() -> Message:
            nonlocal decided
            if decided:
                return await receive()
            decided = True
            if not _reads_json(scope):
                return await receive()
            chunks: List[bytes] = []
            while True:
                message = await receive()
                if message["type"] != "http.request":
                    return message  # the client went away: nothing to check
                chunks.append(message.get("body", b""))
                if not message.get("more_body", False):
                    break
            body = b"".join(chunks)
            found = non_finite_number(body) if body else None
            if found is not None:
                position, why, text = found
                raise json.JSONDecodeError(why, text, position)
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, guarded, send)


# ---------------------------------------------------------------------------
# YAML: the same numbers
# ---------------------------------------------------------------------------

_FLOAT_TAG = "tag:yaml.org,2002:float"
_INT_TAG = "tag:yaml.org,2002:int"


class NonFiniteYAMLNumber(yaml.constructor.ConstructorError):
    """A number of a YAML document that JSON has not: `why` is the JSON
    refusal's message, `path` the keys and indices that lead to it (a key
    that is not a scalar is `"?"`), `position` its offset in the text and
    `line` / `column` (from 1) where it is written. The value is never
    repeated."""

    def __init__(self, why: str, path: Tuple[Any, ...], mark: Any) -> None:
        super().__init__(None, None, why, mark)
        self.why = why
        self.path = path
        self.position = mark.index
        self.line = mark.line + 1
        self.column = mark.column + 1

    def __str__(self) -> str:
        return f"{self.why} (line {self.line}, column {self.column})"


class FiniteSafeLoader(yaml.SafeLoader):
    """PyYAML's safe loader that refuses a number JSON has not before it
    builds anything: every node of the document is visited once (an alias
    is not walked again), in document order."""

    def construct_document(self, node: yaml.Node) -> Any:
        self.check_numbers(node)
        try:
            return super().construct_document(node)
        except (ValueError, OverflowError, LookupError, TypeError):
            # A constructor's own error (a date that is not one): refused as
            # YAML that cannot be read, never an error of another kind.
            raise yaml.constructor.ConstructorError(
                None, None, "the document holds a value that cannot be read", node.start_mark
            ) from None

    def _not_a_json_number(self, node: yaml.ScalarNode) -> Optional[str]:
        if node.tag == _FLOAT_TAG:
            try:
                value = self.construct_yaml_float(node)
            except (ValueError, IndexError):
                raise yaml.constructor.ConstructorError(
                    None, None, "expected a float", node.start_mark
                ) from None
            if math.isnan(value):
                return NON_FINITE_MESSAGE
            if math.isinf(value):
                # `.inf` is an infinity; `1.0e+999` a number past the range.
                return OUT_OF_RANGE_MESSAGE if any(c.isdigit() for c in node.value) else NON_FINITE_MESSAGE
        elif node.tag == _INT_TAG:
            try:
                value = self.construct_yaml_int(node)
            except (ValueError, IndexError):
                if node.value.lstrip("+-").replace("_", "").isdigit():
                    # More digits than Python's int() reads: far past a double.
                    return OUT_OF_RANGE_MESSAGE
                raise yaml.constructor.ConstructorError(
                    None, None, "expected an integer", node.start_mark
                ) from None
            if not within_a_doubles_range(value):
                return OUT_OF_RANGE_MESSAGE
        return None

    def check_numbers(self, root: yaml.Node) -> None:
        """Raises `NonFiniteYAMLNumber` at the first number under `root`
        that JSON has not."""
        seen: Set[int] = set()
        stack: List[Tuple[yaml.Node, Tuple[Any, ...]]] = [(root, ())]
        while stack:
            node, path = stack.pop()
            if id(node) in seen:
                continue
            seen.add(id(node))
            if isinstance(node, yaml.ScalarNode):
                why = self._not_a_json_number(node)
                if why is not None:
                    raise NonFiniteYAMLNumber(why, path, node.start_mark)
            elif isinstance(node, yaml.SequenceNode):
                stack.extend((child, path + (i,)) for i, child in reversed(list(enumerate(node.value))))
            elif isinstance(node, yaml.MappingNode):
                for key, value in reversed(node.value):
                    token = key.value if isinstance(key, yaml.ScalarNode) else "?"
                    stack.append((value, path + (token,)))
                    stack.append((key, path + (token,)))


def yaml_load(text: Any) -> Any:
    """`yaml.safe_load` for every import of a YAML document: a number JSON
    has not is refused (`NonFiniteYAMLNumber`, a `yaml.YAMLError`), as any
    text that is not YAML is."""
    return yaml.load(text, Loader=FiniteSafeLoader)  # noqa: S506 - the safe loader


def yaml_refusal(error: NonFiniteYAMLNumber) -> Dict[str, Any]:
    """The refusal of a YAML body holding such a number, in the shape of the
    JSON refusal: where (`loc`, the number's offset in the body), what
    (`ctx.error`), and no value sent."""
    return {
        "type": "yaml_invalid", "loc": ["body", error.position], "msg": "YAML decode error",
        "input": REDACTED, "ctx": {"error": error.why},
    }


def yaml_refused(error: NonFiniteYAMLNumber) -> RequestValidationError:
    """The 422 of a YAML body holding such a number: raised by the route, it
    is answered by `request_validation_error_handler`, as the JSON body's is."""
    return RequestValidationError([yaml_refusal(error)])


def json_refused(error: json.JSONDecodeError) -> RequestValidationError:
    """The 422 of a JSON body a route reads itself (`loads`) that is not
    JSON, a number JSON has not included: raised by the route, it is
    answered by `request_validation_error_handler` as the framework answers
    a body it reads (`json_invalid` at the offset, no value sent)."""
    return RequestValidationError([{
        "type": "json_invalid", "loc": ["body", error.pos], "msg": "JSON decode error",
        "input": REDACTED, "ctx": {"error": error.msg},
    }])


def body_refused(found: List[dict]) -> RequestValidationError:
    """The 422 of a body a route validates itself: `found` is what
    `problems` answered for it, located under `body` as the framework
    locates a body's errors."""
    return RequestValidationError([{**err, "loc": ("body", *err["loc"])} for err in found])


def install(app: FastAPI) -> None:
    """Make `app` answer validation failures through this module. (The
    guard is a middleware: `create_app` places it in its stack, next to the
    innermost one.)"""
    app.add_exception_handler(RequestValidationError, request_validation_error_handler)
