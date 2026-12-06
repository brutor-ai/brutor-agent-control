# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The `Stack` kind: what a stack of configuration as code states of itself
(`/v1/admin/config/stacks`).

    apiVersion: ai.brutor/config/v1
    kind: Stack
    metadata:
      name: lending                          # the stack's name, a DNS label
      description: The lending team's configuration
      labels: {team: lending}
    spec:
      include: ["config/**/*.yaml"]          # read by the client only
      prune: true                            # an apply prunes unless it says otherwise

The kind is first in the apply order (order 0) and its documents name the
stack they are in: a `Stack` document's stack is its own name, and its
resource is the stack's own row (`config_stacks`), owned by the stack.

* `spec.include` is the client's: which files of the directory the stack is
  made of. The CLI removes it before it sends the document; the server
  accepts it from another client, but never stores it or digests it.
* `spec.prune` is the stack's default: an apply that does not say whether
  it prunes prunes when the plan's `Stack` document, or else the stored
  one, says so.
* A `Stack` document labelled `ai.brutor/generated-by` makes the stack
  **generated**: a plan of it is refused with 409 `stack_generated` unless
  every document carries the same generator (the engine,
  `engine.check_generated`), so a hand-written document never lands in, or
  prunes, what a provider keeps.

An apply never deletes the row: an apply without the stack's `Stack`
document leaves it as it is, and it is never pruned. Releasing the stack
(`DELETE /v1/admin/config/stacks/{name}`) deletes it, with the stack's
ownership of everything and none of the resources.
"""

from __future__ import annotations

import re
from typing import Annotated, Any, Dict, List, Optional, Tuple

from pydantic import Field, StrictBool, StringConstraints
from ulid import ULID

from app.core.admin_user.permissions import Permission
from app.database.models.config_stack import ConfigStack
from app.services.config_as_code.documents import STACK_KIND
from app.services.config_as_code.kinds.base import (
    Context,
    KindHandler,
    KindPermissions,
    Problem,
    SpecModel,
    Unplannable,
)

#: A stack's name: a DNS label.
STACK_NAME_RE = re.compile(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")

#: The most `include` patterns, and the longest one.
MAX_INCLUDES = 256
INCLUDE_MAX_LEN = 1024


#: One `include` pattern: printable, 1 to `INCLUDE_MAX_LEN` characters.
IncludePattern = Annotated[str, StringConstraints(min_length=1, max_length=INCLUDE_MAX_LEN,
                                                  pattern=r"^[^\x00-\x1f\x7f]+$")]


class StackSpec(SpecModel):
    """A stack's own document."""

    include: Optional[List[IncludePattern]] = Field(
        None,
        max_length=MAX_INCLUDES,
        description=(
            "Read by the client only: the path patterns (relative to the Stack document's directory, `**` any "
            "number of directories, `*` and `?` within one) of the files the stack is made of. The CLI removes "
            "it before it sends the document; the server never stores or digests it."
        ),
        json_schema_extra={"x-brutor-client-only": True},
    )
    prune: StrictBool = Field(
        False,
        description=(
            "Whether an apply of the stack deletes the resources it owns that the documents no longer name, "
            "when the apply does not say (`--prune`, `--no-prune`). Stored: an apply without the Stack "
            "document prunes as the stored one says."
        ),
    )


class StackKind(KindHandler):
    kind = STACK_KIND
    description = ("A stack of configuration as code: its description, labels, default prune and generator "
                   "(/v1/admin/config/stacks)")
    spec_model = StackSpec
    permissions = KindPermissions(
        read=Permission.CONFIG_STACK_READ.value,
        create=Permission.CONFIG_STACK_MANAGE.value,
        update=Permission.CONFIG_STACK_MANAGE.value,
        delete=Permission.CONFIG_STACK_MANAGE.value,
    )
    #: The row holds the document's labels and generator itself (a
    #: generated stack is known by its own row): a change of labels alone is
    #: a write.
    stores_labels = True
    examples = ({
        "apiVersion": "ai.brutor/config/v1",
        "kind": "Stack",
        "metadata": {"name": "lending", "description": "The lending team's configuration",
                     "labels": {"team": "lending"}},
        "spec": {"include": ["config/**/*.yaml"], "prune": True},
    },)

    # -- documents ---------------------------------------------------------

    def normalize(self, ctx: Context, name: str, description: Optional[str], spec: StackSpec) -> Dict[str, Any]:
        document = f"{STACK_KIND}/{name}"
        problems: List[Problem] = []
        if not STACK_NAME_RE.fullmatch(name):
            problems.append(Problem(document, "metadata.name", "a stack's name is a DNS label (lower-case letters, "
                                    "digits and '-', 1 to 63 characters, starting and ending with a letter or "
                                    "digit)"))
        if problems:
            raise Unplannable(problems)
        # `include` is the client's: never normalized, so never digested.
        return {"prune": spec.prune}

    # -- live state --------------------------------------------------------

    def find_by_name(self, ctx: Context, name: str, lock: bool) -> Optional[ConfigStack]:
        q = ctx.db.query(ConfigStack).filter(ConfigStack.tenant_id == ctx.tenant_id, ConfigStack.name == name)
        return (q.with_for_update() if lock else q).first()

    def find_by_id(self, ctx: Context, resource_id: str, lock: bool) -> Optional[ConfigStack]:
        q = ctx.db.query(ConfigStack).filter(ConfigStack.tenant_id == ctx.tenant_id, ConfigStack.id == resource_id)
        return (q.with_for_update() if lock else q).first()

    def list_live(self, ctx: Context) -> List[ConfigStack]:
        return (ctx.db.query(ConfigStack).filter(ConfigStack.tenant_id == ctx.tenant_id)
                .order_by(ConfigStack.name).all())

    def live_document(self, ctx: Context, row: ConfigStack) -> Tuple[str, Optional[str], Dict[str, Any], List[str]]:
        return row.name, row.description, {"prune": bool(row.prune)}, []

    def live_labels(self, row: ConfigStack) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
        return (dict(row.labels) if row.labels else None), row.generated_by

    def followups(self, resource: Any) -> List[str]:
        # Nothing outside the configuration API reads a stack.
        return []

    # -- writes ------------------------------------------------------------

    def create(self, ctx: Context, name: str, description: Optional[str], spec: StackSpec) -> ConfigStack:
        row = ConfigStack(id=f"cfgstk-{ULID()}", tenant_id=ctx.tenant_id, name=name)
        self._write(ctx, row, description, spec)
        ctx.db.add(row)
        ctx.db.flush()
        return row

    def update(self, ctx: Context, row: ConfigStack, name: str, description: Optional[str],
               spec: StackSpec) -> ConfigStack:
        self._write(ctx, row, description, spec)
        ctx.db.flush()
        return row

    def _write(self, ctx: Context, row: ConfigStack, description: Optional[str], spec: StackSpec) -> None:
        row.description = description
        row.labels = dict(ctx.document_labels) if ctx.document_labels else None
        row.generated_by = ctx.document_generated_by
        row.prune = spec.prune

    def delete(self, ctx: Context, row: ConfigStack) -> None:
        # Only a release deletes a stack's row (`engine.release`): an apply
        # never prunes it.
        ctx.db.delete(row)
        ctx.db.flush()
