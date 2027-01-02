# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
ConfigPlan, apply, export and stacks: the engine of the Declarative Configuration
API (`app/api/v1/endpoints/admin/config.py`).

**ConfigPlan.** Every document is checked (its envelope, its metadata and labels,
its spec against the kind's schema, its references, the kind's save-time
checks, the secrets it names), all problems at once (422 `config_invalid`).
The caller must hold the read permission of every kind involved (403
`permissions_missing`). Then each document's live resource and owner are
read and the document gets an action: `create` (no live resource), `adopt`
(a live resource no stack owns), `update` or `noop` (owned by this stack:
the normalized documents differ or not), `conflict` (owned by another
stack). Resources the stack owns that the documents no longer name are
deleted when the plan prunes, else retained and reported. Nothing is
written. The plan is signed: an apply knows a saved plan is the server's,
for this tenant, and unexpired.

**Apply.** Takes the stack's advisory lock (Postgres), refuses a stack a
manager keeps (409 `stack_managed`, `composition/config_stacks.py`; a plan
of one carries a warning), re-plans with the rows locked, refuses a saved plan whose digest the new plan does not have
(409 `stale_plan`), an expired one (409 `plan_expired`), another tenant's,
a conflict (409 `owned_by_other_stack`), an adoption it was not asked for
(409 `unowned_exists`) and a missing write permission (403
`permissions_missing`, every one at once); then writes in dependency order
(creates and updates down the kinds' order, deletes up it) through the
kinds' service functions, records ownership and one `config_apply` audit
record, in the caller's one transaction. Any refusal rolls everything back
and names the document. An empty plan writes nothing and audits nothing.
"""

from __future__ import annotations

from functools import lru_cache
import hashlib
import re
import time
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from fastapi import HTTPException
from pydantic import BaseModel, ValidationError
from pydantic.alias_generators import to_camel
from sqlalchemy.exc import IntegrityError
from ulid import ULID

from app.composition.config_kinds import CONFIG_KINDS
from app.composition.config_stacks import CONFIG_STACK_MANAGERS
from app.composition.features import MULTI_TENANT
from app.composition.principals import PRINCIPALS
from app.core import audit_attribution, validation_errors
from app.core.refusal import Refusal, code_of
from app.database.models.config_ownership import ConfigOwnership
from app.database.models.config_stack import ConfigStack as StoredStack
from app.services import admin_audit
from app.services.config_as_code import jcs
from app.services.config_as_code.kinds import closed, doc_case
from app.services.config_as_code.documents import (
    API_VERSION,
    GENERATED_BY_LABEL,
    LABEL_KEY_RE,
    LABEL_VALUE_MAX,
    MAX_LABELS,
    PLAN_VALIDITY_SECS,
    RESERVED_LABEL_PREFIX,
    RESERVED_LABELS,
    STACK_KIND,
    ConfigAppliedResource,
    ConfigApplyRequest,
    ConfigApplyResult,
    ConfigExport,
    ConfigFieldChange,
    ConfigFollowup,
    ConfigMetadata,
    ConfigPlan,
    ConfigPlannedResource,
    ConfigPlanRequest,
    ConfigPlanSummary,
    ConfigResourceKey,
    ConfigResourceRef,
    ConfigUnmanagedField,
)
from app.services.config_as_code.kinds.base import (
    FINGERPRINT,
    Context,
    KindHandler,
    Problem,
    Reference,
    Unplannable,
    spec_defaults,
)
from app.services.keyring.errors import KeyringError
from app.services.tenant import plan as tenant_plan

#: The problems that are a conflict with what exists, not an error of the
#: documents: alone, a plan refuses them with 409 and their code.
CONFLICT_CODES = frozenset({"version_content_mismatch"})

#: The namespace of the stack advisory locks (the first half of the key).
_LOCK_DOMAIN = b"brutor/config-stack-lock/v1"


# ── Documents ───────────────────────────────────────────────────────────────


@dataclass
class Entry:
    """One document of a plan, checked and normalized."""

    kind: str
    name: str
    handler: KindHandler
    order: int
    spec: BaseModel
    description: Optional[str]
    labels: Optional[Dict[str, str]]
    generated_by: Optional[str]
    normalized: Dict[str, Any] = field(default_factory=dict)

    @property
    def document(self) -> str:
        return f"{self.kind}/{self.name}"


def _state(description: Optional[str], labels: Optional[Dict[str, str]], spec: Dict[str, Any]) -> Dict[str, Any]:
    """What a resource is, as a digest and a diff see it."""
    return {"metadata": {"description": description, "labels": labels or None}, "spec": spec}


def _digest(kind: str, name: str, state: Dict[str, Any]) -> str:
    return jcs.digest({"kind": kind, "name": name, **state})


def _all_labels(labels: Optional[Dict[str, str]], generated_by: Optional[str]) -> Optional[Dict[str, str]]:
    out = dict(labels or {})
    if generated_by:
        out[GENERATED_BY_LABEL] = generated_by
    return out or None


def _loc_path(loc: Iterable[Any], root: str) -> str:
    path = root
    for part in loc:
        path += f"[{part}]" if isinstance(part, int) else f".{part}"
    return path


def _check_labels(document: str, labels: Optional[Dict[str, str]], problems: List[Problem]) -> Tuple[Dict[str, str], Optional[str]]:
    """The document's own labels and its `generated-by`; a problem for an
    unregistered reserved key or a key or value outside the grammar."""
    own: Dict[str, str] = {}
    generated_by = None
    if not labels:
        return own, None
    if len(labels) > MAX_LABELS:
        problems.append(Problem(document, "metadata.labels", f"at most {MAX_LABELS} labels"))
    for key, value in labels.items():
        path = f"metadata.labels.{key}"
        if key.startswith(RESERVED_LABEL_PREFIX):
            grammar = RESERVED_LABELS.get(key)
            if grammar is None:
                problems.append(Problem(document, path, f"the label prefix {RESERVED_LABEL_PREFIX} is reserved; "
                                        f"only {', '.join(sorted(RESERVED_LABELS))} may be set", "reserved_label"))
            elif not grammar.fullmatch(value):
                problems.append(Problem(document, path, "is <tool>[/<version>] (lower-case letters, digits, '.', '_' "
                                        "and '-', then optionally '/' and a version) or <Kind>/<name>, at most "
                                        "128 characters", "reserved_label"))
            else:
                generated_by = value
            continue
        if not LABEL_KEY_RE.fullmatch(key):
            problems.append(Problem(document, path, "is not a label key ([prefix/]name: letters, digits, '-', '_', '.')"))
        elif len(value) > LABEL_VALUE_MAX or re.search(r"[\x00-\x1f\x7f]", value):
            problems.append(Problem(document, path, f"a label's value is at most {LABEL_VALUE_MAX} printable characters"))
        else:
            own[key] = value
    return own, generated_by


@dataclass
class _Read:
    """One document as its schema reads it (before references and checks)."""

    kind: str
    meta: ConfigMetadata
    spec: Any = None
    handler: Optional[KindHandler] = None
    labels: Optional[Dict[str, str]] = None
    generated_by: Optional[str] = None


def _read_document(index: int, raw: Any, problems: List[Problem], unknown: Set[str]) -> Optional[_Read]:
    """The envelope, metadata, labels and spec of one document, each checked
    against its schema: None, with the problems (or the unknown kind) added,
    when it does not read."""
    where = f"documents[{index}]"
    if not isinstance(raw, dict):
        problems.append(Problem(where, "", "a document is a mapping"))
        return None
    kind = raw.get("kind")
    extra = sorted(set(raw) - {"apiVersion", "kind", "metadata", "spec"})
    if raw.get("apiVersion") != API_VERSION:
        problems.append(Problem(where, "apiVersion", f"must be {API_VERSION}", "api_version"))
        return None
    if extra:
        problems.append(Problem(where, "", f"unknown members: {', '.join(extra)}"))
    sent_meta = raw.get("metadata") or {}
    try:
        meta = ConfigMetadata.model_validate(sent_meta)
    except ValidationError as e:
        # Where and what, never what the document holds (app/core/validation_errors.py).
        problems += [Problem(where, _loc_path(err["loc"], "metadata"), err["msg"])
                     for err in validation_errors.problems(e, sent_meta, ConfigMetadata)]
        return None
    document = f"{kind}/{meta.name}"
    kind_spec = CONFIG_KINDS.get(kind)
    if kind_spec is None or not kind_spec.applies:
        unknown.add(str(kind))
        return None
    handler = CONFIG_KINDS.handler(kind)
    labels, generated_by = _check_labels(document, meta.labels, problems)
    sent_spec = raw.get("spec") or {}
    try:
        spec = handler.spec_model.model_validate(sent_spec)
    except ValidationError as e:
        problems += [Problem(document, _loc_path(err["loc"], "spec"), err["msg"].removeprefix("Value error, "),
                             closed.problem_code(err["type"]))
                     for err in validation_errors.problems(e, sent_spec, handler.spec_model)]
        return None
    return _Read(kind, meta, spec, handler, labels, generated_by)


def schema_problems(documents: List[Any]) -> List[Problem]:
    """What the schemas say of `documents`, each on its own: its envelope,
    metadata, labels and spec, and whether its kind is one of this server's
    (a problem `kind_not_available`). No reference is resolved and no
    secret is read: what a stored set of documents (a template) must be
    before anyone applies it."""
    problems: List[Problem] = []
    unknown: Set[str] = set()
    for index, raw in enumerate(documents):
        _read_document(index, raw, problems, unknown)
    for kind in sorted(unknown):
        problems.append(Problem("", "kind", f"{kind} is not a configuration kind of this server",
                                "kind_not_available"))
    return problems


# ── The tenant's plan ───────────────────────────────────────────────────────


def _kind_access(ctx: Context, feature: Optional[str]) -> str:
    """What the tenant may do with the kinds of an Enterprise feature: `on`,
    `read_only` or `off` (`app/services/tenant/plan.py`). A Community kind is
    `on`; so are the installation's own kinds for its system administrator,
    who alone writes them."""
    if feature is None or (feature == MULTI_TENANT and PRINCIPALS.is_platform_wide(ctx.admin_type)):
        return tenant_plan.ON
    return tenant_plan.value(ctx.db, ctx.tenant_id, feature)


def _require_kinds(ctx: Context, documents: Iterable[Tuple[str, str]], *, reads: bool) -> None:
    """Refuse (403 `not_in_plan`) documents (`(kind, name)`) of an Enterprise
    feature the tenant's plan does not have on; `read_only` is enough when
    nothing is written."""
    by_feature: Dict[str, List[str]] = {}
    for kind, name in documents:
        spec = CONFIG_KINDS.get(kind)
        if spec is not None and spec.feature is not None:
            by_feature.setdefault(spec.feature, []).append(f"{kind}/{name}")
    for feature, named in sorted(by_feature.items()):
        if _kind_access(ctx, feature) == tenant_plan.ON:
            continue
        more = f" and {len(named) - 5} more" if len(named) > 5 else ""
        tenant_plan.require(ctx.db, ctx.tenant_id, feature, what=", ".join(named[:5]) + more, reads=reads,
                            request=ctx.request, admin=ctx.admin, admin_type=ctx.admin_type)


@dataclass
class Parsed:
    stack: str
    prune: bool
    entries: List[Entry]
    #: The stack's own document among the entries, if the request has one.
    stack_entry: Optional[Entry] = None
    #: The stack as stored (`config_stacks`), if a Stack document was applied for it.
    stored: Optional[StoredStack] = None


def stored_stack(ctx: Context, stack: str, lock: bool = False) -> Optional[StoredStack]:
    """The stack's stored `Stack` document (`config_stacks`), if one was applied."""
    q = ctx.db.query(StoredStack).filter(StoredStack.tenant_id == ctx.tenant_id, StoredStack.name == stack)
    return (q.with_for_update() if lock else q).first()


@lru_cache(maxsize=None)
def _vocabulary(kind: str) -> frozenset:
    """The product names of the members a kind's file writes in camelCase."""
    try:
        return doc_case.members_of(CONFIG_KINDS.handler(kind).spec_model.model_json_schema(by_alias=True))
    except Exception:  # a document of no kind of this server has no members to rename
        return frozenset()


def problems_as_files(problems: List[Problem]) -> List[Dict[str, Any]]:
    """The problems as the response states them: a message names the
    document's members as the file writes them (`minAssurance`), not as the
    product's own check spelled them (`min_assurance`)."""
    shown = []
    for p in problems:
        out = p.as_dict()
        out["message"] = doc_case.file_message(p.message, _vocabulary(p.document.split("/", 1)[0]))
        shown.append(out)
    return shown


def parse(ctx: Context, request: ConfigPlanRequest) -> Parsed:
    """The documents, checked and normalized; 422 with every problem."""
    problems: List[Problem] = []
    unknown: Set[str] = set()
    stacks: Set[str] = set()
    stack_docs = 0
    if request.stack is not None:
        stacks.add(request.stack)
    entries: List[Entry] = []
    seen: Set[Tuple[str, str]] = set()
    for index, raw in enumerate(request.documents):
        read = _read_document(index, raw, problems, unknown)
        if read is None:
            continue
        if read.kind == STACK_KIND:
            # A stack's own document is in the stack it names.
            stack_docs += 1
            stacks.add(read.meta.name)
        if read.meta.stack is not None:
            stacks.add(read.meta.stack)
        handler = read.handler
        try:
            name = handler.qualified_name(read.meta.name, read.spec)
        except Unplannable as e:
            problems += e.problems
            continue
        kind = read.kind
        if (kind, name) in seen:
            problems.append(Problem(f"{kind}/{name}", "metadata.name", "named twice in these documents"))
            continue
        seen.add((kind, name))
        entries.append(Entry(kind, name, handler, CONFIG_KINDS.get(kind).order, read.spec, read.meta.description,
                             read.labels or None, read.generated_by))
    if unknown:
        raise Refusal(
            422, "kind_not_available",
            "These documents' kinds are not configuration kinds of this server: " + ", ".join(sorted(unknown)),
            kinds=sorted(unknown),
        )
    # Before anything a kind of a feature would read or check.
    _require_kinds(ctx, [(e.kind, e.name) for e in entries], reads=True)
    if stack_docs > 1:
        problems.append(Problem("Stack", "", "at most one Stack document"))
    for key in request.prune_only or []:
        if key.kind == STACK_KIND:
            problems.append(Problem(f"{STACK_KIND}/{key.name}", "prune_only", "a stack's own document is never "
                                    "pruned: releasing the stack deletes it (`DELETE /v1/admin/config/stacks/"
                                    f"{key.name}`, `brutor stacks release {key.name}`)", "stack_not_prunable"))
    if len(stacks) > 1:
        problems.append(Problem("", "metadata.stack", "the documents name more than one stack: " + ", ".join(sorted(stacks)), "stack_mismatch"))
    if not stacks and not problems:
        problems.append(Problem("", "metadata.stack", "no stack: give `stack`, a document's metadata.stack or a Stack document", "stack_required"))

    # Bundles: one for each document of a kind that takes one, none other.
    claimed: Set[str] = set()
    for entry in entries:
        if entry.handler.takes_bundle:
            if entry.name in ctx.bundles:
                claimed.add(entry.name)
            else:
                problems.append(Problem(entry.document, "spec.source", f"the request carries no bundle {entry.name}.zip "
                                        "for this document: send the directory `spec.source` names, packed, as a "
                                        "`bundle` part named after the document", "bundle_missing"))
    for name in sorted(set(ctx.bundles) - claimed):
        problems.append(Problem("", "bundles", f"the bundle {ctx.bundles[name].filename} belongs to no document of "
                                "a kind that takes one", "bundle_unused"))

    # References: to an earlier kind (or, for a kind whose resources refer
    # to each other, its own), a document of this plan or a live resource.
    planned = {(e.kind, e.name) for e in entries}
    for entry in entries:
        for ref in entry.handler.references(entry.spec):
            target = CONFIG_KINDS.get(ref.kind)
            own = ref.kind == entry.kind and ref.kind in entry.handler.references_to
            if target is None:
                problems.append(Problem(entry.document, ref.path, f"{ref.kind} is not a kind of this server: "
                                        "a reference to another product's kind is not allowed", "reference_to_foreign_kind"))
            elif own and ref.name == entry.name and ref in entry.handler.ordering_references(entry.spec):
                problems.append(Problem(entry.document, ref.path, f"a {entry.kind} cannot reference itself",
                                        "reference_cycle"))
            elif target.order >= entry.order and not own and not (
                    ref.kind in entry.handler.deferred_references_to and target.order > entry.order):
                problems.append(Problem(entry.document, ref.path, f"a {entry.kind} may reference kinds before it "
                                        f"in the apply order, not {ref.kind}", "reference_order"))
            elif (ref.kind, ref.name) not in planned:
                from app.services.config_as_code.kinds.references import resolve_live

                ids = resolve_live(ctx, ref.kind, ref.name)
                if not ids:
                    problems.append(Problem(entry.document, ref.path, f"{ref.kind} {ref.name!r} does not exist", "reference_unresolved"))
                elif len(ids) > 1:
                    problems.append(Problem(entry.document, ref.path, f"{ref.kind} {ref.name!r} is ambiguous: several "
                                            "have that name", "reference_ambiguous"))
    problems += _cycles(ctx, entries)
    # The kinds' checks across documents, then each document's.
    ctx.planned.update({(e.kind, e.name): e.spec for e in entries})
    by_kind: Dict[str, List[Entry]] = {}
    for entry in entries:
        by_kind.setdefault(entry.kind, []).append(entry)
    for kind, group in by_kind.items():
        cross = getattr(group[0].handler, "cross_check", None)
        if cross is not None:
            problems += cross([(e.name, e.spec) for e in group])
    # In the apply's order (down the kinds, a referenced document of a kind
    # before the ones referencing it), so a document's checks see what the
    # documents written before it declare (`Context.planned`), as its write
    # sees what they wrote: a plan refuses what the apply would refuse.
    for entry in _write_order(entries):
        try:
            entry.normalized = entry.handler.normalize(ctx, entry.name, entry.description, entry.spec)
        except Unplannable as e:
            problems += e.problems
            continue
        entry.handler.contribute(ctx, entry.name, entry.normalized)
    if problems:
        conflicts = {p.code for p in problems} & CONFLICT_CODES
        if conflicts and all(p.code in CONFLICT_CODES for p in problems):
            # What exists conflicts with the documents (not a document's error).
            raise Refusal(409, sorted(conflicts)[0], f"{len(problems)} conflict(s) with what exists; nothing was "
                          "planned", problems=problems_as_files(problems))
        raise Refusal(
            422, "config_invalid",
            f"{len(problems)} problem(s) in the documents; nothing was planned",
            problems=problems_as_files(problems),
        )
    stack = next(iter(stacks))
    stack_entry = next((e for e in entries if e.kind == STACK_KIND), None)
    stored = stored_stack(ctx, stack)
    # The apply's own word, else the plan's Stack document's, else the stored one's.
    if request.prune is not None:
        prune = request.prune
    elif stack_entry is not None:
        prune = bool(stack_entry.normalized.get("prune"))
    else:
        prune = bool(stored.prune) if stored is not None else False
    if request.prune_only is not None:
        if request.prune is False:
            raise Refusal(422, "config_invalid", "`prune_only` prunes: it cannot be sent with `prune: false`",
                          problems=[Problem("", "prune_only", "prunes: not with prune false").as_dict()])
        prune = True
    return Parsed(stack=stack, prune=prune, entries=entries, stack_entry=stack_entry, stored=stored)


def _prune_only(request: ConfigPlanRequest) -> Optional[Set[Tuple[str, str]]]:
    return None if request.prune_only is None else {(k.kind, k.name) for k in request.prune_only}


def _own_references(entry: Entry) -> List[Reference]:
    """The references a document makes to other resources of its own kind
    that a write needs to exist first (`KindHandler.ordering_references`):
    they order the kind's writes and deletes, and may not form a cycle."""
    if entry.kind not in entry.handler.references_to:
        return []
    return [r for r in entry.handler.ordering_references(entry.spec) if r.kind == entry.kind and r.name != entry.name]


def _cycles(ctx: Context, entries: List[Entry]) -> List[Problem]:
    """A cycle of references among the resources of a kind whose resources
    refer to each other: the documents' references, and the live ones of
    the resources the documents do not name. Each cycle once, at the first
    document on it."""
    problems: List[Problem] = []
    by_kind: Dict[str, List[Entry]] = {}
    for entry in entries:
        if _own_references(entry):
            by_kind.setdefault(entry.kind, []).append(entry)
    for kind, group in sorted(by_kind.items()):
        named = {e.name: e for e in group}
        edges: Dict[str, List[str]] = {
            name: refs for name, refs in group[0].handler.live_references(ctx).items() if name not in named
        }
        for e in entries:
            if e.kind == kind:
                edges[e.name] = [r.name for r in _own_references(e)]
        seen: Set[Tuple[str, ...]] = set()
        state: Dict[str, int] = {}
        stack: List[str] = []

        def visit(node: str) -> None:
            state[node] = 1
            stack.append(node)
            for nxt in edges.get(node, []):
                if state.get(nxt) == 1:
                    cycle = stack[stack.index(nxt):]
                    key = tuple(sorted(cycle))
                    if key not in seen:
                        seen.add(key)
                        first = next(n for n in cycle if n in named)
                        at = cycle.index(first)
                        ring = cycle[at:] + cycle[:at] + [first]
                        target = ring[1]
                        path = next(r.path for r in _own_references(named[first]) if r.name == target)
                        problems.append(Problem(named[first].document, path, f"a cycle of {kind} references: "
                                                + " -> ".join(ring), "reference_cycle"))
                elif state.get(nxt) is None:
                    visit(nxt)
            stack.pop()
            state[node] = 2

        for name in sorted(named):
            if state.get(name) is None:
                visit(name)
    return problems


def _ordered(names: List[str], edges: Dict[str, List[str]]) -> List[str]:
    """`names` so that for every edge `a -> b` among them, `a` comes first;
    by name otherwise. The edges have no cycle (the plan refused one)."""
    pending = {n: {m for m in edges.get(n, []) if m in names and m != n} for n in names}
    incoming = {n: 0 for n in names}
    for n, targets in pending.items():
        for m in targets:
            incoming[m] += 1
    out: List[str] = []
    ready = sorted(n for n in names if incoming[n] == 0)
    while ready:
        n = ready.pop(0)
        out.append(n)
        for m in sorted(pending[n]):
            incoming[m] -= 1
            if incoming[m] == 0:
                ready.append(m)
                ready.sort()
    return out + sorted(n for n in names if n not in out)


def _write_order(entries: List[Entry]) -> List[Entry]:
    """The documents in the order they are written: down the kinds' order,
    and within a kind whose resources refer to each other, a resource after
    the ones it refers to."""
    out: List[Entry] = []
    groups: Dict[Tuple[int, str], List[Entry]] = {}
    for e in entries:
        groups.setdefault((e.order, e.kind), []).append(e)
    for key in sorted(groups):
        group = {e.name: e for e in groups[key]}
        # Reversed: an edge `referent -> referrer`, so the referent comes first.
        reverse: Dict[str, List[str]] = {}
        for e in group.values():
            for r in _own_references(e):
                reverse.setdefault(r.name, []).append(e.name)
        out += [group[n] for n in _ordered(sorted(group), reverse)]
    return out


# ── Diffs ───────────────────────────────────────────────────────────────────


def _is_secret(value: Any) -> bool:
    return isinstance(value, dict) and set(value) == {FINGERPRINT}


def diff(before: Any, after: Any, path: str = "") -> List[ConfigFieldChange]:
    """Field-level changes from `before` to `after`, down to the leaves
    (an object that appears or goes is its fields appearing or going, a
    list of objects is compared item by item)."""
    if before == after:
        return []
    if _is_secret(before) or _is_secret(after):
        return [ConfigFieldChange(path=path, before=before, after=after, secret=True)]
    if isinstance(before, dict) or isinstance(after, dict):
        if (before is None or isinstance(before, dict)) and (after is None or isinstance(after, dict)):
            b, a = before or {}, after or {}
            out: List[ConfigFieldChange] = []
            for key in sorted(set(b) | set(a)):
                out += diff(b.get(key), a.get(key), f"{path}.{key}" if path else key)
            return out
    items = (before or []) if isinstance(before, list) or before is None else None
    news = (after or []) if isinstance(after, list) or after is None else None
    if (items is not None and news is not None and (items or news)
            and all(isinstance(x, dict) for x in items + news)):
        out = []
        for i in range(max(len(items), len(news))):
            out += diff(items[i] if i < len(items) else None, news[i] if i < len(news) else None, f"{path}[{i}]")
        return out
    return [ConfigFieldChange(path=path, before=before, after=after)]


# ── Plans ───────────────────────────────────────────────────────────────────


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def _iso(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def _owner_rows(ctx: Context, stack: str, kinds: Set[str], lock: bool) -> List[ConfigOwnership]:
    q = ctx.db.query(ConfigOwnership).filter(ConfigOwnership.tenant_id == ctx.tenant_id)
    if kinds:
        q = q.filter((ConfigOwnership.stack == stack) | (ConfigOwnership.kind.in_(sorted(kinds))))
    else:
        q = q.filter(ConfigOwnership.stack == stack)
    if lock:
        q = q.with_for_update()
    return q.order_by(ConfigOwnership.kind, ConfigOwnership.name).all()


def _live_document(ctx: Context, handler: KindHandler, row: Any) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
    """The document of a live resource. 409 `live_state_invalid` for a row
    its kind cannot state (written around the product's saves): a plan or an
    export never shows such a row as something else."""
    try:
        return handler.live_document(ctx, row)
    except Unplannable as e:
        raise Refusal(409, "live_state_invalid", f"{len(e.problems)} stored value(s) no document can state; correct "
                      "them through the admin API first", problems=problems_as_files(e.problems)) from None


def _live_state(ctx: Context, handler: KindHandler, row: Any, ownership: Optional[ConfigOwnership],
                warnings: List[str]) -> Tuple[str, Dict[str, Any]]:
    name, description, spec, notes = _live_document(ctx, handler, row)
    warnings += notes
    return name, _state(description, _live_labels(handler, row, ownership), spec)


def _live_labels(handler: KindHandler, row: Any, ownership: Optional[ConfigOwnership]) -> Optional[Dict[str, str]]:
    """A live resource's labels: its own, for a kind that stores them, else
    what its ownership recorded."""
    if handler.stores_labels:
        return _all_labels(*handler.live_labels(row))
    return _all_labels(ownership.labels, ownership.generated_by) if ownership is not None else None


def _live_digest(ctx: Context, handler: KindHandler, kind: str, name: str, state: Dict[str, Any], row: Any) -> str:
    """The digest of a live resource: its state and the fields its kind does
    not manage (a change to one is a change made another way)."""
    unmanaged = handler.unmanaged(ctx, row)
    return _digest(kind, name, {**state, "unmanaged": unmanaged} if unmanaged else state)


def _unmanaged(ctx: Context, handler: KindHandler, row: Any) -> List[ConfigUnmanagedField]:
    return [ConfigUnmanagedField(path=f"spec.{path}", value=value, reason=handler.unmanaged_fields.get(path, ""))
            for path, value in sorted(handler.unmanaged(ctx, row).items())]


def _changed_outside(ctx: Context, handler: KindHandler, kind: str, row: Any, ownership: ConfigOwnership,
                     live_digest: str) -> Optional[bool]:
    """Whether the live resource differs from what its stack applied, with
    the fingerprints made under the version the apply made them under."""
    if ownership.fingerprint_kid in (None, ctx.fingerprint_kid):
        return live_digest != ownership.applied_digest
    try:
        then = replace(ctx, fingerprint_kid=ownership.fingerprint_kid)
        name, state = _live_state(then, handler, row, ownership, [])
        return _live_digest(then, handler, kind, name, state, row) != ownership.applied_digest
    except KeyringError:
        return None


def _missing(ctx: Context, permissions: Iterable[str]) -> List[str]:
    return sorted(p for p in set(permissions) if not ctx.admin.has_permission(p))


def same_generator(label: Optional[str], stack_label: str) -> bool:
    """Whether a document labelled `label` (`ai.brutor/generated-by`) was
    generated by what generates the stack labelled `stack_label`: the same
    tool, at any version (`<tool>[/<version>]`), or the same provider
    document (`<Kind>/<name>`, and any `/<part>` the provider adds to it)."""
    if not label:
        return False
    if stack_label[:1].islower():
        # A tool: its name, before any version.
        return label[:1].islower() and label.split("/", 1)[0] == stack_label.split("/", 1)[0]
    return label == stack_label or label.startswith(stack_label + "/")


def check_generated(parsed: Parsed) -> None:
    """Refuse (409 `stack_generated`) a plan of a generated stack (its
    `Stack` document, stored or in the plan, carries `ai.brutor/generated-by`)
    unless every document carries the same generator, and the plan of a
    stored generated stack its own `Stack` document: a hand-written document
    never lands in, or prunes, what a provider keeps. Releasing the stack is
    how a person takes it over."""
    stored = parsed.stored.generated_by if parsed.stored is not None else None
    declared = parsed.stack_entry.generated_by if parsed.stack_entry is not None else None
    generator = stored or declared
    if generator is None:
        return
    stack = parsed.stack
    remedy = (f"generate the documents from their source instead, or release the stack (`brutor stacks release "
              f"{stack}`) to take it over")
    if stored is not None and parsed.stack_entry is None:
        raise Refusal(409, "stack_generated", f"The stack {stack} is generated by {stored}: a plan of it carries "
                      f"its Stack document, labelled as {stored} labels it. To change it, {remedy}",
                      stack=stack, generated_by=stored, documents=[f"{STACK_KIND}/{stack}"])
    # (A plan's Stack document that names another generator than the stored
    # one is among them: one provider never takes over another's stack.)
    offending = [e.document for e in parsed.entries if not same_generator(e.generated_by, generator)]
    if offending:
        raise Refusal(409, "stack_generated", f"The stack {stack} is generated by {generator}: it takes only "
                      f"documents {generator} generated (labelled {GENERATED_BY_LABEL}), and {len(offending)} "
                      f"of these are not. To change it, {remedy}",
                      stack=stack, generated_by=generator, documents=offending)


@dataclass
class Built:
    plan: ConfigPlan
    entries: List[Entry]
    live: Dict[Tuple[str, str], Any]
    owners: Dict[Tuple[str, str], ConfigOwnership]
    prune_rows: List[Tuple[ConfigOwnership, Any]]
    forgotten_rows: List[ConfigOwnership]


def build_plan(ctx: Context, request: ConfigPlanRequest, *, lock: bool, parsed: Optional[Parsed] = None) -> Built:
    """The plan of `request` (its documents and options), with what an apply
    needs beside it. Writes nothing."""
    parsed = parsed or parse(ctx, request)
    stack = parsed.stack
    warnings: List[str] = []
    kept = _foreign_manager(ctx, stack, writing=False)
    if kept is not None:
        warnings.append(f"The stack {stack} is kept by {kept.label}: an apply of these documents is refused. "
                        f"{kept.remedy[:1].upper()}{kept.remedy[1:]}.")
    kinds = {e.kind for e in parsed.entries}
    rows = _owner_rows(ctx, stack, kinds, lock)
    by_resource = {(r.kind, r.resource_id): r for r in rows}
    stack_rows = [r for r in rows if r.stack == stack]
    # The read permission of every kind involved.
    involved = kinds | {r.kind for r in stack_rows}
    reads = {p for k in involved if CONFIG_KINDS.get(k) and CONFIG_KINDS.get(k).applies
             for p in CONFIG_KINDS.handler(k).read_permissions()}
    missing_reads = _missing(ctx, reads)
    if missing_reads:
        raise Refusal(403, "permissions_missing", "A plan needs the read permission of every kind it involves",
                      permissions=missing_reads)
    check_generated(parsed)

    resources: List[ConfigPlannedResource] = []
    live_rows: Dict[Tuple[str, str], Any] = {}
    owners: Dict[Tuple[str, str], ConfigOwnership] = {}
    matched: Set[Tuple[str, str]] = set()
    required: Set[str] = set(reads)
    contract_systems: Set[str] = set()
    for entry in _write_order(parsed.entries):
        handler = entry.handler
        desired = _state(entry.description, _all_labels(entry.labels, entry.generated_by), entry.normalized)
        desired_digest = _digest(entry.kind, entry.name, desired)
        row = handler.find_by_name(ctx, entry.name, lock)
        planned = ConfigPlannedResource(kind=entry.kind, name=entry.name, action="create", desired_digest=desired_digest,
                                  generated_by=entry.generated_by)
        live_spec: Optional[Dict[str, Any]] = None
        if row is None:
            planned.changes = diff({}, desired)
        else:
            rid = handler.resource_id(row)
            matched.add((entry.kind, rid))
            live_rows[(entry.kind, entry.name)] = row
            ownership = by_resource.get((entry.kind, rid))
            _, live = _live_state(ctx, handler, row, ownership, warnings)
            live_spec = live["spec"]
            planned.resource_id = rid
            planned.live_digest = _live_digest(ctx, handler, entry.kind, entry.name, live, row)
            planned.unmanaged = _unmanaged(ctx, handler, row)
            planned.changes = diff(live, desired)
            if ownership is None:
                planned.action = "adopt"
            elif ownership.stack != stack:
                planned.action = "conflict"
                planned.conflict = "owned_by_other_stack"
                planned.owner_stack = ownership.stack
            else:
                owners[(entry.kind, entry.name)] = ownership
                planned.owner_stack = stack
                planned.action = "update" if planned.changes else "noop"
                planned.changed_outside = _changed_outside(ctx, handler, entry.kind, row, ownership, planned.live_digest)
                if planned.changed_outside and ownership.generated_by:
                    warnings.append(f"{entry.document} was generated by {ownership.generated_by} and has been "
                                    "changed another way since it was applied")
        if planned.action in ("create", "update", "adopt") and planned.changes:
            planned.effects = handler.effects(ctx, entry.name, entry.normalized, row)
        extra: List[str] = []
        if planned.action in ("create", "update", "adopt") and _writes(planned):
            extra = handler.extra_permissions(ctx, entry.name, entry.normalized, live_spec)
            contract_systems.update(handler.contract_systems(ctx, entry.name, entry.normalized, row))
        handler.annotate(ctx, entry.name, entry.normalized, row, planned)
        if planned.deferred and planned.action == "update" and _only_deferred(planned):
            # Nothing the apply may write yet: it waits (admission).
            planned.action = "pending"
            required.update(extra)
        elif planned.action != "conflict":
            needs = handler.permissions_for(planned.action, live_spec, entry.normalized, planned.changes) + extra
            planned.required_permission = needs[0] if needs else None
            planned.additional_permissions = sorted(set(needs[1:]) - {planned.required_permission})
            required.update(needs)
        resources.append(planned)

    retained: List[ConfigResourceRef] = []
    forgotten: List[ConfigResourceRef] = []
    prune_rows: List[Tuple[ConfigOwnership, Any]] = []
    forgotten_rows: List[ConfigOwnership] = []
    only = _prune_only(request)
    for ownership in stack_rows:
        if (ownership.kind, ownership.resource_id) in matched:
            continue
        if ownership.kind == STACK_KIND:
            # The stack's own document: an apply without it leaves it as it
            # is, and only releasing the stack deletes it.
            continue
        spec = CONFIG_KINDS.get(ownership.kind)
        if spec is None or not spec.applies:
            # A kind this composition does not apply (another edition's).
            retained.append(ConfigResourceRef(kind=ownership.kind, name=ownership.name, resource_id=ownership.resource_id))
            continue
        if _kind_access(ctx, spec.feature) != tenant_plan.ON:
            # The plan of the tenant does not let it change this kind: what
            # is there stays, and the plan says so.
            retained.append(ConfigResourceRef(kind=ownership.kind, name=ownership.name, resource_id=ownership.resource_id))
            if parsed.prune:
                warnings.append(f"{ownership.kind}/{ownership.name} is kept: the tenant's plan does not include "
                                "changes to it, and a prune does not delete it.")
            continue
        handler = CONFIG_KINDS.handler(ownership.kind)
        row = handler.find_by_id(ctx, ownership.resource_id, lock)
        ref = ConfigResourceRef(kind=ownership.kind, name=ownership.name, resource_id=ownership.resource_id)
        if row is None:
            forgotten.append(ref)
            forgotten_rows.append(ownership)
        elif parsed.prune and (only is None or (ownership.kind, ownership.name) in only):
            name, live = _live_state(ctx, handler, row, ownership, warnings)
            live_digest = _live_digest(ctx, handler, ownership.kind, name, live, row)
            needs = (handler.permissions_for("delete", live["spec"], None, [])
                     + handler.extra_permissions(ctx, name, None, live["spec"]))
            resources.append(ConfigPlannedResource(
                kind=ownership.kind, name=name, action="delete", resource_id=ownership.resource_id,
                owner_stack=stack, live_digest=live_digest, generated_by=ownership.generated_by,
                changed_outside=_changed_outside(ctx, handler, ownership.kind, row, ownership, live_digest),
                changes=diff(live, {}),
                dependents=[ConfigResourceRef(kind=k, name=n) for k, n in handler.dependents(ctx, row)],
                effects=handler.delete_effects(ctx, row),
                required_permission=needs[0] if needs else None,
                additional_permissions=sorted(set(needs[1:]) - set(needs[:1])),
                unmanaged=_unmanaged(ctx, handler, row),
            ))
            required.update(needs)
            contract_systems.update(handler.contract_systems(ctx, name, None, row))
            prune_rows.append((ownership, row))
        else:
            retained.append(ref)

    # A reference to a resource this plan deletes.
    deleting = {(r.kind, r.name) for r in resources if r.action == "delete"}
    ctx.deleting = set(deleting)
    for entry in parsed.entries:
        for ref in entry.handler.references(entry.spec):
            if (ref.kind, ref.name) in deleting:
                raise Refusal(422, "config_invalid", f"{entry.document}: {ref.path}: {ref.kind} {ref.name!r} is deleted by this plan",
                              problems=[Problem(entry.document, ref.path, "references a resource this plan deletes",
                                                "reference_deleted").as_dict()])

    summary = ConfigPlanSummary(retained=len(retained))
    for r in resources:
        setattr(summary, r.action, getattr(summary, r.action) + 1)
    followups = [
        ConfigFollowup(kind=kind, resource=ConfigResourceRef(kind=r.kind, name=r.name, resource_id=r.resource_id),
                       state="pending" if kind in waiting else "planned")
        for r in resources if r.action in ("create", "delete", "pending")
        or (r.action in ("update", "adopt") and _writes(r))
        for kind in CONFIG_KINDS.handler(r.kind).followups(r)
        for waiting in [CONFIG_KINDS.handler(r.kind).waiting_followups(r)]
    ]
    if request.mint_contracts:
        # A draft contract for each AI System the apply may change (not one
        # it deletes); the mint itself decides whether its resolved
        # configuration did change (an unchanged one mints nothing).
        deleted = {r.name for r in resources if r.kind == "AISystem" and r.action == "delete"}
        for system in sorted(contract_systems - deleted):
            followups.append(ConfigFollowup(kind="contract_mint", resource=ConfigResourceRef(kind="AISystem", name=system),
                                            state="planned"))
        if any(f.kind == "contract_mint" for f in followups) and CONFIG_KINDS.get("AISystem") is not None:
            required.add(CONFIG_KINDS.handler("AISystem").permissions.update)
    generated = _now()
    body = {
        "tenant_id": ctx.tenant_id,
        "stack": stack,
        "prune": parsed.prune,
        **({"prune_only": sorted([k, n] for k, n in only)} if only is not None else {}),
        "adopt": request.adopt,
        "mint_contracts": request.mint_contracts,
        "fingerprint_kid": ctx.fingerprint_kid,
        "resources": [r.model_dump(mode="json") for r in resources],
        "retained": [r.model_dump(mode="json") for r in retained],
        "forgotten": [r.model_dump(mode="json") for r in forgotten],
    }
    plan_digest = jcs.digest(body)
    expires = _iso(generated + timedelta(seconds=PLAN_VALIDITY_SECS))
    plan = ConfigPlan(
        tenant_id=ctx.tenant_id,
        stack=stack,
        prune=parsed.prune,
        prune_only=([ConfigResourceKey(kind=k, name=n) for k, n in sorted(only)] if only is not None else None),
        adopt=request.adopt,
        mint_contracts=request.mint_contracts,
        generated_at=_iso(generated),
        expires_at=expires,
        fingerprint_kid=ctx.fingerprint_kid,
        plan_digest=plan_digest,
        signature=ctx.keys.sign(plan_digest, expires),
        resources=resources,
        retained=retained,
        forgotten=forgotten,
        summary=summary,
        required_permissions=sorted(required),
        missing_permissions=_missing(ctx, required),
        warnings=warnings,
        followups=followups,
    )
    return Built(plan, parsed.entries, live_rows, owners, _delete_order(ctx, prune_rows), forgotten_rows)


def _delete_order(ctx: Context, rows: List[Tuple[ConfigOwnership, Any]]) -> List[Tuple[ConfigOwnership, Any]]:
    """The deletes in the order they run: up the kinds' order, and within a
    kind whose resources refer to each other, a resource before the ones it
    refers to (so none is deleted while another still uses it)."""
    out: List[Tuple[ConfigOwnership, Any]] = []
    groups: Dict[Tuple[int, str], Dict[str, Tuple[ConfigOwnership, Any]]] = {}
    for ownership, row in rows:
        groups.setdefault((-CONFIG_KINDS.get(ownership.kind).order, ownership.kind), {})[ownership.name] = (ownership, row)
    for (_, kind), group in sorted(groups.items()):
        handler = CONFIG_KINDS.handler(kind)
        edges = handler.live_references(ctx) if kind in handler.references_to else {}
        out += [group[n] for n in _ordered(sorted(group), edges)]
    return out


def _deferred_path(deferred: str) -> str:
    """The change path of a `deferred` entry (`spec.published: why`)."""
    return deferred.split(":", 1)[0]


def _is_deferred(path: str, resource: ConfigPlannedResource) -> bool:
    for d in resource.deferred:
        p = _deferred_path(d)
        if path == p or path.startswith(p + ".") or path.startswith(p + "["):
            return True
    return False


def _only_deferred(resource: ConfigPlannedResource) -> bool:
    """Whether every change of `resource` waits (none may be written yet)."""
    return all(_is_deferred(c.path, resource) for c in resource.changes)


def _writes(resource: ConfigPlannedResource) -> bool:
    """Whether an update changes the resource itself (not only its labels)."""
    return any(not c.path.startswith("metadata.labels") for c in resource.changes)


# ── Apply ───────────────────────────────────────────────────────────────────


def _lock_key(tenant_id: str, stack: str) -> int:
    raw = hashlib.sha256(_LOCK_DOMAIN + b"\x00" + tenant_id.encode() + b"\x00" + stack.encode()).digest()[:8]
    return int.from_bytes(raw, "big", signed=True)


def lock_stack(ctx: Context, stack: str) -> None:
    """Serialize the applies of one stack of a tenant: a transaction-scoped
    advisory lock, released by the commit or the rollback (Postgres; the
    in-process test database has none)."""
    bind = ctx.db.get_bind()
    if bind.dialect.name == "postgresql":
        from sqlalchemy import text

        ctx.db.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": _lock_key(ctx.tenant_id, stack)})


def _foreign_manager(ctx: Context, stack: str, writing: bool):
    """The manager that keeps `stack`, when the caller is not it (None: the
    caller may write the stack). Two managers claiming one stack are both
    foreign."""
    managers = CONFIG_STACK_MANAGERS.managers_of(ctx.db, ctx.tenant_id, [stack]).get(stack, ())
    if len(managers) == 1 and managers[0].name == ctx.stack_manager:
        return None
    if managers:
        return managers[0]
    if ctx.stack_manager is not None and writing:
        # A manager writes only a stack it keeps (its own row is written,
        # and flushed, before it applies).
        raise RuntimeError(f"config stacks: {ctx.stack_manager} wrote the stack {stack}, which it does not keep")
    return None


def check_stack_writable(ctx: Context, stack: str) -> None:
    """Refuse (409 `stack_managed`) a write of a stack a manager keeps,
    unless the caller is that manager."""
    kept = _foreign_manager(ctx, stack, writing=True)
    if kept is not None:
        raise Refusal(409, "stack_managed", f"The stack {stack} is kept by {kept.label} and changes only its way: "
                      f"{kept.remedy}", stack=stack, managed_by=kept.name)


def check_saved_plan(ctx: Context, saved: ConfigPlan, request: ConfigApplyRequest, now: Optional[datetime] = None) -> None:
    """A saved plan is this server's, for this tenant, unexpired, and for
    the same options."""
    if saved.tenant_id != ctx.tenant_id:
        raise Refusal(409, "plan_tenant_mismatch", "The saved plan was made for another tenant")
    if not ctx.keys.verify(saved.signature, saved.plan_digest, saved.expires_at):
        raise Refusal(422, "plan_invalid", "The saved plan's signature does not verify: it was changed, or this "
                      "server did not make it")
    expires = datetime.strptime(saved.expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    if (now or datetime.now(timezone.utc)) >= expires:
        raise Refusal(409, "plan_expired", f"The saved plan expired at {saved.expires_at}: plan again",
                      expires_at=saved.expires_at)
    if (request.adopt != saved.adopt or request.mint_contracts != saved.mint_contracts
            or (request.prune is not None and request.prune != saved.prune)
            or _prune_only(request) != ({(k.kind, k.name) for k in saved.prune_only}
                                        if saved.prune_only is not None else None)):
        raise Refusal(422, "plan_options_mismatch",
                      "The apply's prune, prune_only, adopt and mint_contracts are the saved plan's",
                      prune=saved.prune, adopt=saved.adopt, mint_contracts=saved.mint_contracts)


def _stale(saved: ConfigPlan, now: ConfigPlan) -> List[Dict[str, Any]]:
    """What differs between a saved plan and the plan of now."""
    then = {(r.kind, r.name): r for r in saved.resources}
    current = {(r.kind, r.name): r for r in now.resources}
    out = []
    for key in sorted(set(then) | set(current)):
        a, b = then.get(key), current.get(key)
        if a is None or b is None or a.model_dump() != b.model_dump():
            out.append({
                "kind": key[0], "name": key[1],
                "planned": a.action if a else None, "now": b.action if b else None,
                "planned_live_digest": a.live_digest if a else None, "live_digest": b.live_digest if b else None,
            })
    return out


def _refusal_of(entry_doc: str, error: HTTPException) -> Refusal:
    detail = error.detail
    message = detail.get("message") if isinstance(detail, dict) else detail
    if isinstance(detail, list):
        message = "; ".join(str(d.get("msg")) for d in detail if isinstance(d, dict))
    field = None
    if isinstance(detail, list) and detail and isinstance(detail[0], dict) and detail[0].get("loc"):
        field = "spec." + ".".join(to_camel(str(p)) for p in detail[0]["loc"] if p != "body")
    return Refusal(
        error.status_code if 400 <= error.status_code < 500 else 500,
        "config_apply_refused",
        f"{entry_doc}: {message}. Nothing was applied.",
        document=entry_doc,
        field=field,
        cause=detail if isinstance(detail, (dict, list)) else {"code": code_of(error), "message": str(detail)},
    )


def apply(ctx: Context, request: ConfigApplyRequest,
          before_write: Optional[Callable[[Parsed, "Built"], None]] = None) -> ConfigApplyResult:
    """Apply `request` in the session's transaction (the caller commits).
    On any refusal the session is rolled back before the refusal is raised.
    `before_write(parsed, built)`, when given, sees the plan made under lock
    and may refuse it (a stack manager's own rules) before anything is
    written."""
    try:
        return _apply(ctx, request, before_write)
    except BaseException:
        ctx.db.rollback()
        raise


def _apply(ctx: Context, request: ConfigApplyRequest,
           before_write: Optional[Callable[[Parsed, "Built"], None]] = None) -> ConfigApplyResult:
    saved = request.plan
    if saved is not None:
        check_saved_plan(ctx, saved, request)
    try:
        parsed = parse(ctx, request)
    except KeyringError:
        if saved is None:
            raise
        raise Refusal(409, "stale_plan", "The key version the saved plan's fingerprints were made under no longer "
                      "verifies: plan again") from None
    if saved is not None and saved.stack != parsed.stack:
        raise Refusal(409, "stale_plan", "The saved plan is for another stack", plan_stack=saved.stack)
    lock_stack(ctx, parsed.stack)
    check_stack_writable(ctx, parsed.stack)
    try:
        built = build_plan(ctx, request, lock=True, parsed=parsed)
    except KeyringError:
        if saved is None:
            raise
        raise Refusal(409, "stale_plan", "The key version the saved plan's fingerprints were made under no longer "
                      "verifies: plan again") from None
    plan = built.plan
    if saved is not None and plan.plan_digest != saved.plan_digest:
        raise Refusal(409, "stale_plan", "What the saved plan was made against has changed: plan again",
                      changes=_stale(saved, plan))
    conflicts = [{"kind": r.kind, "name": r.name, "owner_stack": r.owner_stack} for r in plan.resources if r.action == "conflict"]
    if conflicts:
        raise Refusal(409, "owned_by_other_stack", "Resources of these documents are owned by another stack",
                      resources=conflicts)
    adoptions = [{"kind": r.kind, "name": r.name} for r in plan.resources if r.action == "adopt"]
    if adoptions and not request.adopt:
        raise Refusal(409, "unowned_exists", "Resources of these names exist and no stack owns them: apply with "
                      "adopt to take them over", resources=adoptions)
    if plan.missing_permissions:
        raise Refusal(403, "permissions_missing", "The apply needs these permissions", permissions=plan.missing_permissions)
    if before_write is not None:
        before_write(parsed, built)
    _require_kinds(ctx, [(r.kind, r.name) for r in plan.resources if r.action not in ("noop", "pending")], reads=False)

    work = [r for r in plan.resources if r.action not in ("noop", "pending")]
    if not work and not built.forgotten_rows:
        return ConfigApplyResult(tenant_id=ctx.tenant_id, stack=plan.stack, plan_digest=plan.plan_digest, committed=False,
                           resources=[ConfigAppliedResource(kind=r.kind, name=r.name, action=r.action,
                                                            resource_id=r.resource_id, applied_digest=r.live_digest)
                                      for r in plan.resources],
                           summary=plan.summary, followups=_followups_after(plan.followups, {}))

    entries = {(e.kind, e.name): e for e in built.entries}
    planned = {(r.kind, r.name): r for r in plan.resources}
    results: List[ConfigAppliedResource] = []
    who = getattr(ctx.admin, "username", None) or str(getattr(ctx.admin, "id", ""))
    channel = audit_attribution.current_channel()

    recorded: Dict[Tuple[str, str], ConfigOwnership] = {}

    def record(entry: Entry, row: Any, existing: Optional[ConfigOwnership]) -> str:
        ctx.db.flush()
        name, state = _live_state(ctx, entry.handler, row, None, [])
        state["metadata"]["labels"] = _all_labels(entry.labels, entry.generated_by)
        applied = _live_digest(ctx, entry.handler, entry.kind, name, state, row)
        ownership = existing or ConfigOwnership(id=f"cfgown-{ULID()}", tenant_id=ctx.tenant_id, kind=entry.kind,
                                                resource_id=entry.handler.resource_id(row))
        ownership.name = entry.name
        ownership.stack = plan.stack
        ownership.applied_digest = applied
        ownership.plan_digest = plan.plan_digest
        ownership.fingerprint_kid = ctx.fingerprint_kid
        ownership.labels = entry.labels or None
        ownership.generated_by = entry.generated_by
        ownership.applied_at = datetime.now(timezone.utc)
        ownership.applied_by = who
        ownership.channel = channel
        if existing is None:
            ctx.db.add(ownership)
        recorded[(entry.kind, entry.name)] = ownership
        return applied

    current = None
    written: Dict[str, List[Tuple[str, BaseModel, Any]]] = {}
    try:
        # Creates and updates down the order (the plan lists them so).
        for r in plan.resources:
            if r.action not in ("create", "update", "adopt"):
                continue
            entry = entries[(r.kind, r.name)]
            current = entry.document
            row = built.live.get((r.kind, r.name))
            ctx.document_labels, ctx.document_generated_by = entry.labels, entry.generated_by
            if r.action == "create":
                row = entry.handler.create(ctx, entry.name, entry.description, entry.spec)
                ctx.created[(r.kind, r.name)] = entry.handler.resource_id(row)
            elif _writes(r) or (entry.handler.stores_labels and r.changes):
                ctx.changes = list(r.changes)
                row = entry.handler.update(ctx, row, entry.name, entry.description, entry.spec)
            written.setdefault(r.kind, []).append((entry.name, entry.spec, row))
            existing = built.owners.get((r.kind, r.name))
            applied = record(entry, row, existing)
            results.append(ConfigAppliedResource(kind=r.kind, name=r.name, action=r.action,
                                           resource_id=entry.handler.resource_id(row), applied_digest=applied))
        # What referenced a resource of the same kind written after it.
        for kind, rows in written.items():
            current = f"{kind}/{rows[0][0]}"
            CONFIG_KINDS.handler(kind).after_writes(ctx, rows)
        if written:
            # The ownership digests are of the resources as the apply leaves them.
            for r in results:
                entry = entries[(r.kind, r.name)]
                row = entry.handler.find_by_id(ctx, r.resource_id, False)
                if row is not None:
                    r.applied_digest = record(entry, row, recorded[(r.kind, r.name)])
        # Deletes up the order (`_delete_order`).
        for ownership, row in built.prune_rows:
            current = f"{ownership.kind}/{ownership.name}"
            CONFIG_KINDS.handler(ownership.kind).delete(ctx, row)
            ctx.db.delete(ownership)
            results.append(ConfigAppliedResource(kind=ownership.kind, name=planned.get((ownership.kind, ownership.name), ownership).name,
                                           action="delete", resource_id=ownership.resource_id))
        current = None
        for ownership in built.forgotten_rows:
            ctx.db.delete(ownership)
        ctx.db.flush()
    except HTTPException as e:
        if code_of(e) == tenant_plan.NOT_IN_PLAN:
            # The plan's own refusal, with its code, as every other route's.
            raise
        raise _refusal_of(current or "apply", e) from None
    except IntegrityError as e:
        raise Refusal(409, "config_apply_refused", f"{current or 'apply'}: the database refused the change "
                      f"({type(e.orig).__name__}). Nothing was applied.", document=current, field=None,
                      cause={"code": "integrity_error", "message": str(e.orig).splitlines()[0][:300]}) from None
    except Unplannable as e:
        raise Refusal(422, "config_invalid", str(e), problems=problems_as_files(e.problems)) from None

    for r in plan.resources:
        if r.action in ("noop", "pending"):
            results.append(ConfigAppliedResource(kind=r.kind, name=r.name, action=r.action, resource_id=r.resource_id,
                                           applied_digest=r.live_digest))
    # The stack as it was and as it is: what each resource's digest was
    # and is (each resource's own change is in its kind's audit record).
    owned_before = {f"{r.kind}/{r.name}": r.live_digest for r in plan.resources if r.owner_stack == plan.stack}
    owned_before.update({f"{o.kind}/{o.name}": o.applied_digest for o in built.forgotten_rows})
    owned_after = {f"{r.kind}/{r.name}": r.applied_digest for r in results if r.action != "delete"}
    admin_audit.record(
        ctx.request, ctx.db, ctx.admin, ctx.admin_type,
        action="config_apply",
        resource_type="config_stack",
        resource_id=plan.stack,
        tenant_id=ctx.tenant_id,
        before={"stack": plan.stack, "resources": owned_before},
        after={"stack": plan.stack, "resources": owned_after},
        details={
            "plan_digest": plan.plan_digest,
            "saved_plan": saved is not None,
            "prune": plan.prune,
            "adopt": plan.adopt,
            "counts": plan.summary.model_dump(),
            "forgotten": len(built.forgotten_rows),
            "channel": channel,
        },
    )
    # A follow-up's resource is the one this apply wrote (a create's id is new).
    ids = {(r.kind, r.name): r.resource_id for r in results}
    followups = _followups_after(plan.followups, ids)
    return ConfigApplyResult(tenant_id=ctx.tenant_id, stack=plan.stack, plan_digest=plan.plan_digest, committed=True,
                       resources=results, summary=plan.summary, followups=followups)


def _followups_after(followups: List[ConfigFollowup], ids: Dict[Tuple[str, str], Optional[str]]) -> List[ConfigFollowup]:
    """The plan's follow-ups as an apply leaves them: queued to run after
    the commit, or pending (waiting on something outside the apply)."""
    return [f.model_copy(update={"state": "pending" if f.state == "pending" else "queued",
                                 "resource": f.resource.model_copy(update={
                                     "resource_id": ids.get((f.resource.kind, f.resource.name), f.resource.resource_id)})})
            for f in followups]


def run_followups(ctx: Context, result: ConfigApplyResult) -> ConfigApplyResult:
    """After the apply's commit: run each follow-up its kind runs (a cache
    invalidation was published at the commit and stays `queued`). A
    follow-up that fails is reported, never undoes the commit."""
    out: List[ConfigFollowup] = []
    for followup in result.followups:
        spec = CONFIG_KINDS.get(followup.resource.kind)
        if (followup.kind == "proxy_cache_invalidation" or followup.state == "pending" or spec is None
                or not spec.applies):
            out.append(followup)
            continue
        out.append(CONFIG_KINDS.handler(followup.resource.kind).run_followup(ctx, followup))
    return result.model_copy(update={"followups": out})


# ── Export ──────────────────────────────────────────────────────────────────


def strip_defaults(model: type, data: Dict[str, Any]) -> Dict[str, Any]:
    """`data` (a normalized spec part of `model`) without the fields that
    hold their default: a plan of the result fills them in again."""
    if not isinstance(data, dict):
        return data
    required = {(info.alias or name): name for name, info in model.model_fields.items() if info.is_required()}
    try:
        defaults = model.model_validate({k: data[k] for k in required if k in data}).model_dump(by_alias=True, mode="json")
    except ValidationError:
        defaults = spec_defaults(model)
    out: Dict[str, Any] = {}
    for name, info in model.model_fields.items():
        alias = info.alias or name
        if alias not in data:
            continue
        value = data[alias]
        nested = _model_of(info.annotation)
        if nested is not None and isinstance(value, dict):
            value = strip_defaults(nested, value)
            if not value and not info.is_required():
                continue
        elif nested is not None and isinstance(value, list):
            value = [strip_defaults(nested, v) for v in value]
        if not info.is_required() and alias in defaults and value == defaults[alias]:
            continue
        if not info.is_required() and value is None and defaults.get(alias) is None:
            continue
        out[alias] = value
    return out


def _model_of(annotation: Any) -> Optional[type]:
    """The spec model an annotation names (directly, optional, or a list's item)."""
    from typing import get_args

    from app.services.config_as_code.kinds.base import SecretRef, SpecModel

    candidates = [annotation, *get_args(annotation)]
    for c in candidates:
        for inner in [c, *get_args(c)]:
            if isinstance(inner, type) and issubclass(inner, SpecModel) and inner is not SecretRef:
                return inner
    return None


def _placeholder(kind: str, name: str, part: str) -> str:
    raw = f"{kind}_{name}_{part}"
    raw = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", raw)
    return re.sub(r"[^A-Za-z0-9]+", "_", raw).strip("_").upper()[:128]


def export(ctx: Context, kinds: Optional[List[str]], stack: Optional[str], full: bool, generated: str) -> ConfigExport:
    """The live resources as documents: names for references, placeholders
    for secrets (never a value or ciphertext), only what differs from the
    defaults unless `full`."""
    applied = [s.kind for s in CONFIG_KINDS.applied()]
    if kinds:
        unknown = sorted(set(kinds) - set(applied))
        if unknown:
            raise Refusal(422, "kind_not_available", "Not configuration kinds of this server: " + ", ".join(unknown),
                          kinds=unknown)
        wanted = [k for k in applied if k in kinds]
        missing = _missing(ctx, {p for k in wanted for p in CONFIG_KINDS.handler(k).read_permissions()})
        if missing:
            raise Refusal(403, "permissions_missing", "An export needs the read permission of every kind it exports",
                          permissions=missing)
        _require_kinds(ctx, [(k, "*") for k in wanted], reads=True)
    else:
        wanted = applied
    skipped: List[str] = []
    warnings: List[str] = []
    documents: List[Dict[str, Any]] = []
    owners = {(r.kind, r.resource_id): r for r in
              ctx.db.query(ConfigOwnership).filter(ConfigOwnership.tenant_id == ctx.tenant_id).all()}
    for kind in wanted:
        handler = CONFIG_KINDS.handler(kind)
        if not all(ctx.admin.has_permission(p) for p in handler.read_permissions()):
            skipped.append(kind)
            continue
        if _kind_access(ctx, CONFIG_KINDS.get(kind).feature) == tenant_plan.OFF:
            skipped.append(kind)
            warnings.append(f"{kind} is left out: the tenant's plan does not include it.")
            continue
        for row in handler.list_live(ctx):
            ownership = owners.get((kind, handler.resource_id(row)))
            if stack is not None and (ownership is None or ownership.stack != stack):
                continue
            generated_by = (handler.live_labels(row)[1] if handler.stores_labels
                            else ownership.generated_by if ownership is not None else None)
            if generated == "only" and not generated_by:
                continue
            if generated == "exclude" and generated_by:
                continue
            name, description, spec, notes = _live_document(ctx, handler, row)
            warnings += notes
            for path, _ in handler.secret_fields(spec):
                holder = spec
                for part in path[:-1]:
                    holder = holder[part]
                placeholder = _placeholder(kind, name, handler.placeholder_part(spec, path))
                holder[path[-1]] = {"secretRef": {"env": placeholder}}
            spec = handler.export_spec(ctx, name, spec)
            if not full:
                spec = strip_defaults(handler.spec_model, spec)
            metadata: Dict[str, Any] = {"name": handler.metadata_name(name)}
            if description is not None:
                metadata["description"] = description
            labels = _live_labels(handler, row, ownership)
            if labels:
                metadata["labels"] = labels
            if ownership is not None and kind != STACK_KIND:
                # (A stack's own document is in the stack it names.)
                metadata["stack"] = ownership.stack
            documents.append({"apiVersion": API_VERSION, "kind": kind, "metadata": metadata, "spec": spec})
    return ConfigExport(tenant_id=ctx.tenant_id, documents=documents, skipped_kinds=skipped, warnings=warnings)


# ── Stacks ──────────────────────────────────────────────────────────────────


def stack_rows(ctx: Context, stack: Optional[str] = None) -> List[ConfigOwnership]:
    q = ctx.db.query(ConfigOwnership).filter(ConfigOwnership.tenant_id == ctx.tenant_id)
    if stack is not None:
        q = q.filter(ConfigOwnership.stack == stack)
    return q.order_by(ConfigOwnership.stack, ConfigOwnership.kind, ConfigOwnership.name).all()


def exists(ctx: Context, row: ConfigOwnership) -> bool:
    spec = CONFIG_KINDS.get(row.kind)
    if spec is None or not spec.applies:
        return False
    return CONFIG_KINDS.handler(row.kind).find_by_id(ctx, row.resource_id, False) is not None


def stack_names(ctx: Context) -> List[str]:
    """Every stack of the tenant: those that own something and those whose
    Stack document is stored."""
    owned = {r[0] for r in ctx.db.query(ConfigOwnership.stack).filter(ConfigOwnership.tenant_id == ctx.tenant_id)}
    stored = {r[0] for r in ctx.db.query(StoredStack.name).filter(StoredStack.tenant_id == ctx.tenant_id)}
    return sorted(owned | stored)


def stack_document(ctx: Context, row: StoredStack) -> Dict[str, Any]:
    """A stored stack as its `Stack` document (what an export writes, every field)."""
    handler = CONFIG_KINDS.handler(STACK_KIND)
    name, description, spec, _ = handler.live_document(ctx, row)
    metadata: Dict[str, Any] = {"name": name}
    if description is not None:
        metadata["description"] = description
    labels = _all_labels(*handler.live_labels(row))
    if labels:
        metadata["labels"] = labels
    return {"apiVersion": API_VERSION, "kind": STACK_KIND, "metadata": metadata, "spec": spec}


def release(ctx: Context, stack: str) -> int:
    """Give up the stack's ownership of every resource, and delete its stored
    Stack document; no resource is deleted. Needs the update permission of
    each kind it owns (the route, the stack's manage permission); refused
    for a stack a manager keeps (`check_stack_writable`). Answers how many
    resources the stack no longer owns."""
    lock_stack(ctx, stack)
    rows = stack_rows(ctx, stack)
    stored = stored_stack(ctx, stack, lock=True)
    if not rows and stored is None:
        raise HTTPException(404, f"No stack {stack!r}")
    check_stack_writable(ctx, stack)
    members = [r for r in rows if r.kind != STACK_KIND]
    needed = {CONFIG_KINDS.handler(r.kind).permissions.update for r in members
              if CONFIG_KINDS.get(r.kind) is not None and CONFIG_KINDS.get(r.kind).applies}
    if stored is not None:
        needed.add(CONFIG_KINDS.handler(STACK_KIND).permissions.delete)
    missing = _missing(ctx, needed)
    if missing:
        raise Refusal(403, "permissions_missing", "Releasing a stack needs the update permission of every kind it owns",
                      permissions=missing)
    document = stack_document(ctx, stored) if stored is not None else None
    for r in rows:
        ctx.db.delete(r)
    if stored is not None:
        ctx.db.delete(stored)
    ctx.db.flush()
    admin_audit.record(
        ctx.request, ctx.db, ctx.admin, ctx.admin_type,
        action="config_stack_release",
        resource_type="config_stack",
        resource_id=stack,
        tenant_id=ctx.tenant_id,
        before={"stack": stack, "document": document,
                "resources": {f"{r.kind}/{r.name}": r.applied_digest for r in members}},
        after={"stack": stack, "document": None, "resources": {}},
        details={"released": len(members), "kinds": sorted({r.kind for r in members}),
                 "document_deleted": stored is not None},
    )
    return len(members)


def unix_now() -> int:
    return int(time.time())
