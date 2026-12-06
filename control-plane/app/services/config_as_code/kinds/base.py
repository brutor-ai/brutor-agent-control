# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
What a configuration kind is: a handler the engine plans and applies
through.

A handler knows its kind's spec (a Pydantic model whose fields are
camelCase in files: the JSON Schema is the model's), its natural key (the
document's `metadata.name`), what its documents reference, how to read and
normalize the live resource, and how to write, through the service
functions of the kind's REST endpoints, so there is never a second write
path. It never commits: the engine owns the one transaction.

The normalized form of a resource is what a plan compares and a digest is
made of: every field with its effective value (an omitted field is the
server's default, never "leave it as it is"), references by name, and every
secret as `{"fingerprint": "hmac-sha256:..."}`.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Callable, ClassVar, Dict, Iterable, List, Optional, Set, Tuple, Type, Union

from pydantic import BaseModel, ConfigDict, Field
from app.core.model_base import BrutorModel
from pydantic.alias_generators import to_camel

#: The key of a normalized secret.
FINGERPRINT = "fingerprint"


class SpecModel(BrutorModel):
    """A part of a spec: camelCase in files, every other field refused."""

    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=False, extra="forbid", validate_default=True)


class EnvSecret(BrutorModel):
    model_config = ConfigDict(extra="forbid")
    env: str = Field(..., pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,127}$", description="An environment variable of the client")


class FileSecret(BrutorModel):
    model_config = ConfigDict(extra="forbid")
    file: str = Field(..., min_length=1, max_length=4096, description="A file the client reads (as data, never run)")


class SecretRef(SpecModel):
    """A secret, by reference only: `{secretRef: {env: NAME}}` or
    `{secretRef: {file: PATH}}`. A literal value is refused. The client
    resolves it and sends the value beside the documents (`secrets`)."""

    secret_ref: Union[EnvSecret, FileSecret] = Field(..., description="Where the client reads the secret")

    def key(self) -> str:
        ref = self.secret_ref
        return f"env:{ref.env}" if isinstance(ref, EnvSecret) else f"file:{ref.file}"


class NameRef(SpecModel):
    """A reference to another resource, by its name."""

    name: str = Field(..., min_length=1, max_length=255)


@dataclass(frozen=True)
class Reference:
    """A reference a document makes: to `kind`/`name`, at `path`."""

    kind: str
    name: str
    path: str


@dataclass
class Problem:
    """Why a document cannot be planned: at `path` of document `document`."""

    document: str
    path: str
    message: str
    code: str = "invalid"

    def as_dict(self) -> Dict[str, Any]:
        return {"document": self.document, "path": self.path, "code": self.code, "message": self.message}


class Unplannable(Exception):
    """A document whose spec cannot be normalized: the problems, all of them."""

    def __init__(self, problems: List[Problem]):
        self.problems = problems
        super().__init__("; ".join(f"{p.document}: {p.path}: {p.message}" for p in problems))


@dataclass(frozen=True)
class Bundle:
    """An archive a document carries (a Skill's `spec.source`), as the
    server received it: `<name>.zip`, its bytes and their `sha256:<hex>`."""

    filename: str
    data: bytes
    sha256: str

    @property
    def name(self) -> str:
        return self.filename[:-len(".zip")] if self.filename.endswith(".zip") else self.filename


@dataclass
class Context:
    """What a handler works with: the request (for the audit records it
    files), the session, the acting administrator and tenant, the audit
    logger, the logger, the encryption service, the tenant's keys, the
    secrets the client resolved, the key version fingerprints are made
    under, and the ids of resources created earlier in this apply (for
    references to them)."""

    request: Any
    db: Any
    admin: Any
    admin_type: Any
    tenant_id: str
    audit: Any
    logger: Any
    encryption_service: Any
    keys: Any
    secrets: Dict[str, str]
    fingerprint_kid: Optional[str]
    created: Dict[Tuple[str, str], str] = field(default_factory=dict)
    #: The MCP server manager (capability discovery), when the composition has one.
    mcp_server_manager: Any = None
    #: What the documents of this plan state, for the checks of the
    #: documents that read them: by `(kind, name)`, each document's validated
    #: spec (set by the engine before the kinds' checks); by `(part, name)`
    #: (a lowercase part), what a kind records of its normalized document
    #: for a later kind's checks (an AI System's outcomes, its fact
    #: extractors: `KindHandler.contribute`, down the apply's order).
    planned: Dict[Any, Any] = field(default_factory=dict)
    #: The planned field changes of the resource being written (set by the
    #: engine before a kind's `update`).
    changes: List[Any] = field(default_factory=list)
    #: The bundles of the request, by the name of the document they belong
    #: to (`<name>.zip`).
    bundles: Dict[str, Bundle] = field(default_factory=dict)
    #: What the plan deletes, by `(kind, name)` (set by the engine once the
    #: plan's deletes are known): a kind's delete refuses a resource still in
    #: use only by what this apply keeps.
    deleting: Set[Tuple[str, str]] = field(default_factory=set)
    #: The stack manager the caller acts for (`composition/config_stacks.py`):
    #: set by that manager, it may write the stacks the manager keeps.
    stack_manager: Optional[str] = None
    #: The labels (the reserved ones apart) and the `ai.brutor/generated-by`
    #: of the document being written (set by the engine before a kind's
    #: `create` or `update`), for a kind that stores them itself
    #: (`KindHandler.stores_labels`).
    document_labels: Optional[Dict[str, str]] = None
    document_generated_by: Optional[str] = None

    def fingerprint(self, value: str) -> str:
        return self.keys.fingerprint(value, self.fingerprint_kid)


@dataclass(frozen=True)
class KindPermissions:
    read: str
    create: str
    update: str
    delete: str


class KindHandler(ABC):
    """One kind. Subclasses set the class attributes and implement the
    methods; `spec_model` is the spec's model (its JSON Schema is published)."""

    kind: str
    description: str
    spec_model: Type[BaseModel]
    permissions: KindPermissions
    #: The kinds this kind's documents may reference (its own among them
    #: when its resources refer to each other: the engine then orders the
    #: writes and refuses a cycle).
    references_to: Tuple[str, ...] = ()
    #: Kinds AFTER this one in the apply order that its documents may still
    #: reference: the parts naming them are written by `after_writes`, once
    #: every create and update of the apply has run (a routing group's tier
    #: map names its member models, which name the group).
    deferred_references_to: Tuple[str, ...] = ()
    #: Whether a document of this kind carries a bundle (the request's
    #: `<metadata.name>.zip` part): one each, and no bundle without one.
    takes_bundle: bool = False
    #: The fields of the live resource the kind does not manage, by spec
    #: path (camelCase), with why: another writer owns them. A plan shows
    #: their live values (`unmanaged`); an apply never changes them.
    unmanaged_fields: ClassVar[Dict[str, str]] = {}
    #: Parts of the spec another permission family guards, by spec field
    #: (a change to the part needs that family's permission, not the kind's).
    part_permissions: ClassVar[Dict[str, KindPermissions]] = {}
    #: Documents of the kind as a reader writes them, published in the
    #: kind's JSON Schema (`examples`) and shown by the configuration
    #: reference. Every kind has one; each is valid against the schema and
    #: accepted by the server, and the examples of all kinds plan together
    #: on an empty tenant (`tests/test_config_kind_examples.py`), so what a
    #: kind references is another kind's example.
    examples: ClassVar[Tuple[Dict[str, Any], ...]] = ()
    #: The key the engine knows a resource of the kind by, as a template of
    #: the document's fields: what `qualified_name` computes, published by
    #: the kinds listing (`natural_key`). `{path}` is that field (dotted,
    #: camelCase), other text is literal; ` | ` separates alternatives, the
    #: first whose fields the document sets applies. A kind that overrides
    #: `qualified_name` states its key here
    #: (`tests/test_config_kind_natural_keys.py`).
    natural_key: ClassVar[str] = "{metadata.name}"
    #: Whether the resource holds its document's labels itself (the `Stack`
    #: kind: a stack's generator is its own). Its live labels are then the
    #: resource's (`live_labels`), not its ownership's, and a change of
    #: labels alone is written through `update`.
    stores_labels: ClassVar[bool] = False

    # -- documents ---------------------------------------------------------

    def references(self, spec: BaseModel) -> List[Reference]:
        """The references `spec` makes."""
        return []

    def ordering_references(self, spec: BaseModel) -> List[Reference]:
        """For a kind whose resources refer to each other (its own kind in
        `references_to`): of the references to its own kind, those a write
        needs to exist first (a group's parent, a model's fallbacks). They
        order the kind's writes and deletes and may not form a cycle. The
        others (an AI System's accepted callers, which may name each other)
        are written by `after_writes`."""
        return [r for r in self.references(spec) if r.kind == self.kind]

    def live_references(self, ctx: Context) -> Dict[str, List[str]]:
        """For a kind whose resources refer to each other: what every live
        resource of the tenant refers to of its own kind, by name, as
        `ordering_references` counts them."""
        return {}

    def after_writes(self, ctx: Context, written: List[Tuple[str, BaseModel, Any]]) -> None:
        """After every create and update of the apply (before the deletes):
        the parts of the kind's written resources that reference resources
        of the same kind written after them. `written` is `(name, spec, row)`."""

    def qualified_name(self, name: str, spec: BaseModel) -> str:
        """The resource's name in the engine (plans, ownership, references):
        `metadata.name`, or for a kind whose names are unique within another
        resource (a run policy within its AI System) `<scope>/<name>`."""
        return name

    def metadata_name(self, qualified: str) -> str:
        """The `metadata.name` of a qualified name (what an export writes)."""
        return qualified

    def read_permissions(self) -> Tuple[str, ...]:
        """What reading a resource of the kind needs: its read permission and
        its parts'."""
        return (self.permissions.read, *(p.read for p in self.part_permissions.values()))

    def write_permissions(self) -> Tuple[str, ...]:
        out = [self.permissions.create, self.permissions.update, self.permissions.delete]
        for p in self.part_permissions.values():
            out += [p.create, p.update, p.delete]
        return tuple(out)

    def permissions_for(self, action: str, live: Optional[Dict[str, Any]], desired: Optional[Dict[str, Any]],
                        changes: List[Any]) -> List[str]:
        """The permissions a planned write needs, the kind's first. `live` and
        `desired` are the normalized specs (None for a create, a delete);
        `changes` the plan's field changes."""
        if action == "create":
            return [self.permissions.create]
        if action == "delete":
            return [self.permissions.delete]
        if action in ("adopt", "update"):
            return [self.permissions.update]
        return []

    def extra_permissions(self, ctx: Context, name: str, desired: Optional[Dict[str, Any]],
                          live: Optional[Dict[str, Any]]) -> List[str]:
        """The permissions a write from `live` to `desired` (normalized
        specs; None for a create's live side or a delete's desired side)
        needs beyond `permissions_for`: the permission of each other resource
        it changes, as that resource's endpoint asks for it."""
        return []

    def contribute(self, ctx: Context, name: str, normalized: Dict[str, Any]) -> None:
        """After `normalize`: record in `ctx.planned` what a later kind's
        checks read of this document."""

    def annotate(self, ctx: Context, name: str, normalized: Dict[str, Any], row: Optional[Any],
                 planned: Any) -> None:
        """After the plan of one document is made (`planned`, a
        `ConfigPlannedResource` with its action and changes): add what the
        kind's plan states beyond them (`planned.deferred`: changes the apply
        leaves for later; `planned.skill`)."""

    def contract_systems(self, ctx: Context, name: str, spec: Optional[Dict[str, Any]], row: Any) -> List[str]:
        """The AI Systems (by name) whose resolved configuration a write of
        this resource can change: the ones a `contract_mint` follow-up mints
        for."""
        return []

    @abstractmethod
    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: BaseModel) -> Dict[str, Any]:
        """The normalized spec of a validated document (camelCase), every
        secret as its fingerprint. Raises `Unplannable` for what the kind's
        save-time checks refuse."""

    # -- live state --------------------------------------------------------

    @abstractmethod
    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[Any]:
        """The live resource of that name, locked for update when `lock`."""

    @abstractmethod
    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[Any]:
        """The live resource of that id."""

    @abstractmethod
    def list_live(self, ctx: Context) -> List[Any]:
        """Every live resource of the tenant, by name."""

    @abstractmethod
    def live_document(self, ctx: Context, row: Any) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        """`(name, description, normalized spec, warnings)` of a live resource."""

    def resource_id(self, row: Any) -> str:
        return row.id

    def live_labels(self, row: Any) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
        """For a kind that `stores_labels`: the resource's labels (the reserved
        ones apart) and its `ai.brutor/generated-by`."""
        raise NotImplementedError(self.kind)

    def unmanaged(self, ctx: Context, row: Any) -> Dict[str, Any]:
        """The live values of `unmanaged_fields` worth showing (camelCase
        spec path → value): set ones only."""
        return {}

    def dependents(self, ctx: Context, row: Any) -> List[Tuple[str, str]]:
        """What refers to `row`: `(kind, name)` pairs a delete takes along."""
        return []

    def effects(self, ctx: Context, name: str, spec: Dict[str, Any], row: Optional[Any]) -> List[str]:
        """What else a write of `spec` changes."""
        return []

    def delete_effects(self, ctx: Context, row: Any) -> List[str]:
        """What else a delete of `row` changes (a plan states it)."""
        return []

    # -- follow-ups (after the commit, through the product's paths) ---------

    def followups(self, resource: Any) -> List[str]:
        """The follow-ups a planned write of this kind triggers (the kinds of
        `ConfigFollowup`). Default: the core's cache invalidation, which the
        kind's service publishes at the commit."""
        return ["proxy_cache_invalidation"]

    def waiting_followups(self, resource: Any) -> List[str]:
        """Of `followups(resource)`, those that wait on something outside the
        apply (state `pending`: an apply after it changes runs them)."""
        return []

    def run_followup(self, ctx: Context, followup: Any) -> Any:
        """Run a follow-up of this kind's after the commit; answers it with
        its state (`done`, `skipped` or `failed`, with `detail`)."""
        return followup.model_copy(update={"state": "skipped", "detail": "nothing to run for this kind"})

    # -- writes (through the REST endpoints' service functions) ------------

    @abstractmethod
    def create(self, ctx: Context, name: str, description: Optional[str], spec: BaseModel) -> Any:
        """Create the resource; returns it."""

    @abstractmethod
    def update(self, ctx: Context, row: Any, name: str, description: Optional[str], spec: BaseModel) -> Any:
        """Make `row` what the document states (every field)."""

    @abstractmethod
    def delete(self, ctx: Context, row: Any) -> None:
        """Delete `row`."""

    # -- export ------------------------------------------------------------

    def secret_fields(self, spec: Dict[str, Any]) -> List[Tuple[Tuple[Any, ...], str]]:
        """Every secret of a normalized spec: its path and the name of its
        placeholder's field part."""
        out: List[Tuple[Tuple[Any, ...], str]] = []

        def walk(value: Any, path: Tuple[Any, ...]) -> None:
            if isinstance(value, dict):
                if set(value) == {FINGERPRINT}:
                    out.append((path, "_".join(str(p) for p in path)))
                    return
                for k, v in value.items():
                    walk(v, path + (k,))
            elif isinstance(value, list):
                for i, v in enumerate(value):
                    walk(v, path + (i,))

        walk(spec, ())
        return out

    def export_spec(self, ctx: Context, name: str, spec: Dict[str, Any]) -> Dict[str, Any]:
        """The spec an export writes of a live resource's normalized spec
        (before its defaults are left out). Default: the normalized spec."""
        return spec

    def placeholder_part(self, spec: Dict[str, Any], path: Tuple[Any, ...]) -> str:
        """The part of an exported secret's placeholder that names the field
        (after `<KIND>_<NAME>_`). Default: the path."""
        return "_".join(str(p) for p in path)


def resolve_secret(ctx: Context, ref: SecretRef, document: str, path: str, problems: List[Problem]) -> Optional[str]:
    """The value of a secret reference, from what the client sent; a problem
    (and None) when it sent none or an empty one."""
    value = ctx.secrets.get(ref.key())
    if value is None:
        problems.append(Problem(document, path, f"the secret {ref.key()} was not resolved by the client", "secret_unresolved"))
        return None
    if value == "":
        problems.append(Problem(document, path, f"the secret {ref.key()} is empty", "secret_empty"))
        return None
    return value


def fingerprinted(ctx: Context, value: Optional[str]) -> Optional[Dict[str, str]]:
    return None if value is None else {FINGERPRINT: ctx.fingerprint(value)}


def spec_defaults(model: Type[BaseModel]) -> Dict[str, Any]:
    """The defaults of a spec model, camelCase and nested: what an export
    leaves out (a field without a default is always written)."""
    out: Dict[str, Any] = {}
    for name, info in model.model_fields.items():
        alias = info.alias or name
        if info.is_required():
            continue
        default = info.get_default(call_default_factory=True)
        if isinstance(default, BaseModel):
            default = default.model_dump(by_alias=True, mode="json")
        out[alias] = default
    return out


def dump(model: BaseModel) -> Dict[str, Any]:
    return model.model_dump(by_alias=True, mode="json")


def spec_from_request(name: str, request_model: Type[BaseModel], exclude: Iterable[str], doc: str,
                      **extra: Any) -> Type[BaseModel]:
    """A spec model with the fields of an admin request model (their types,
    bounds, defaults and descriptions; camelCase in files) but `exclude`,
    plus `extra` (`name=(annotation, Field(...))`). The request model's own
    validators are not copied: a kind builds the request from the document,
    so they run on it, as on the REST endpoint's."""
    import copy

    from pydantic import create_model

    excluded = set(exclude)
    fields: Dict[str, Any] = {
        field: (info.annotation, copy.copy(info))
        for field, info in request_model.model_fields.items()
        if field not in excluded
    }
    fields.update(extra)
    model = create_model(name, __base__=SpecModel, __doc__=doc, **fields)
    model.model_config["protected_namespaces"] = ()
    return model


def stored_value(table: Any, column: str, value: Any) -> Any:
    """`value` as a row stores it: an unset (None) value of a column with a
    scalar default is that default (the insert fills it in)."""
    if value is not None or column not in table.c:
        return value
    default = table.c[column].default
    return default.arg if default is not None and getattr(default, "is_scalar", False) else value


def camel_path(loc: Iterable[Any], aliases: Optional[Dict[str, str]] = None) -> str:
    """The spec path of a request model's validation error location."""
    path = "spec"
    for part in loc:
        if isinstance(part, int):
            path += f"[{part}]"
        else:
            part = str(part)
            path += "." + ((aliases or {}).get(part) or to_camel(part))
    return path


Builder = Callable[[], KindHandler]


def as_list(value: Optional[Iterable[Any]]) -> List[Any]:
    return list(value or [])

