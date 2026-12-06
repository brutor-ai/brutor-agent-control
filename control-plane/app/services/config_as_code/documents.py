# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The documents of the Declarative Configuration API.

Configuration documents (`ai.brutor/config/v1`) are what files hold:
camelCase field names, references by name, secrets by reference only. The
requests, plans and results around them are API documents, snake_case like
the rest of the admin API. The plan and apply documents are also the
published contract of a configuration provider (another product that owns
kinds of its own): `GET /v1/admin/config/schema` answers their JSON Schemas.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Literal, Optional

from pydantic import ConfigDict, Field, field_validator
from pydantic_core import PydanticCustomError
from app.core.model_base import BrutorModel

#: The configuration documents' version.
API_VERSION = "ai.brutor/config/v1"
#: The plan and apply documents' version.
PLAN_API_VERSION = "ai.brutor/config-plan/v1"
#: The export document's version.
EXPORT_API_VERSION = "ai.brutor/config-export/v1"

#: The kind of a stack's own document (order 0, `kinds/stack.py`): its name
#: is the stack's, and the server stores its description, labels, `prune`
#: and generator. Its `spec.include` is the CLI's alone.
STACK_KIND = "Stack"

#: How long a saved plan may be applied (`keyring.purpose.SAVED_PLAN_LIFETIME_MAX_SECS`).
PLAN_VALIDITY_SECS = 3600

#: The most documents one plan takes.
MAX_DOCUMENTS = 1000

#: A resource's name: printable, no leading or trailing space, 1 to 255 characters.
NAME_PATTERN = r"^[^\s\x00-\x1f\x7f](?:[^\x00-\x1f\x7f]{0,253}[^\s\x00-\x1f\x7f])?$"
NAME_RE = re.compile(NAME_PATTERN)

#: A label's key: an optional DNS-style prefix and `/`, then a name of 1 to
#: 63 letters, digits, `-`, `_` and `.`, starting and ending with a letter or
#: digit. A value: at most 256 printable characters.
LABEL_KEY_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?/)?[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$"
)
LABEL_VALUE_MAX = 256
MAX_LABELS = 64

#: The reserved label prefix: only the keys registered here may be set.
RESERVED_LABEL_PREFIX = "ai.brutor/"
GENERATED_BY_LABEL = "ai.brutor/generated-by"
#: `<tool>[/<version>]` (a tool that wrote the document), or `<Kind>/<name>`
#: (a configuration provider's document the CLI expanded it from: a kind in
#: UpperCamelCase, then the document's name, printable, without leading or
#: trailing space). At most `config_ownership.GENERATED_BY_MAX_LEN` (128).
GENERATED_BY_RE = re.compile(
    r"^(?=.{1,128}$)(?:[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?(?:/[A-Za-z0-9._+-]{1,64})?"
    r"|[A-Z][A-Za-z0-9]{0,63}/[^\s\x00-\x1f\x7f](?:[^\x00-\x1f\x7f]*[^\s\x00-\x1f\x7f])?)$"
)
RESERVED_LABELS = {GENERATED_BY_LABEL: GENERATED_BY_RE}

#: The actions a plan gives a resource.
ACTIONS = ("create", "update", "delete", "adopt", "noop", "pending", "conflict")

#: The most bundles (skill archives) one plan or apply carries, and their
#: total size: an archive is at most the skill import's archive limit.
MAX_BUNDLES = 50


class _Doc(BrutorModel):
    model_config = ConfigDict(extra="forbid")


class ConfigMetadata(_Doc):
    """A configuration document's `metadata`."""

    name: str = Field(..., pattern=NAME_PATTERN, description="The natural key: unique per tenant and kind")
    description: Optional[str] = Field(None, max_length=1024)
    labels: Optional[Dict[str, str]] = Field(
        None,
        description=(
            "Labels, kept with the resource's ownership and written back by an export. The `ai.brutor/` "
            "prefix is reserved: only `ai.brutor/generated-by` (`<tool>[/<version>]`, or `<Kind>/<name>` of the "
            "provider document a document was expanded from) may be set."
        ),
    )
    stack: Optional[str] = Field(
        None, pattern=r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$", description="The stack the document belongs to"
    )


# ── Requests ────────────────────────────────────────────────────────────────


#: The error type of a document's integer no double holds exactly.
UNSAFE_INTEGER = "integer_not_exact_in_json"


def _unsafe_integer_at(value: Any, path: str) -> Optional[str]:
    """The path of the first integer in `value` past 2^53 (no double holds
    it exactly, so the plan's canonical digest and the readers of a stored
    document would not agree on it), or None."""
    from app.services.config_as_code.jcs import MAX_SAFE_INTEGER

    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return path if abs(value) > MAX_SAFE_INTEGER else None
    if isinstance(value, dict):
        for key, item in value.items():
            found = _unsafe_integer_at(item, f"{path}.{key}")
            if found:
                return found
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found = _unsafe_integer_at(item, f"{path}[{index}]")
            if found:
                return found
    return None


class ConfigPlanRequest(_Doc):
    """What to plan: the documents, the stack they belong to and what the
    apply may do beyond creating and updating.

    Sent as JSON, or, when documents carry bundles (a `Skill`'s), as
    `multipart/form-data`: this document as the `request` part (JSON), and
    each bundle as a `bundle` part, a zip named `<name>.zip` after its Skill
    document's `metadata.name`. A plan carries each bundle's `sha256`, never
    its bytes: an apply of a saved plan sends the same bundles again, and a
    bundle whose bytes differ makes the plan stale."""

    documents: List[Dict[str, Any]] = Field(
        ...,
        max_length=MAX_DOCUMENTS,
        description=(
            "The `ai.brutor/config/v1` documents, one resource each, as the files hold them (camelCase "
            "fields, references by name, secrets as `{secretRef: {env: NAME}}` or `{secretRef: {file: PATH}}`). "
            "At most one `Stack` document names the stack and whether it prunes."
        ),
    )
    @field_validator("documents")
    @classmethod
    def _integers_every_reader_holds(cls, documents: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        for index, document in enumerate(documents):
            where = _unsafe_integer_at(document, f"documents[{index}]")
            if where:
                raise PydanticCustomError(
                    UNSAFE_INTEGER, "{where}: an integer beyond 2^53 is not a JSON number every reader holds",
                    {"where": where},
                )
        return documents

    stack: Optional[str] = Field(
        None,
        description=(
            "The stack the documents belong to, when neither a document's `metadata.stack` nor a `Stack` "
            "document names it."
        ),
    )
    prune: Optional[bool] = Field(
        None,
        description=(
            "Delete the resources the stack owns that the documents no longer name. Without it (or a `Stack` "
            "document's `spec.prune`), they are reported and kept."
        ),
    )
    prune_only: Optional[List["ConfigResourceKey"]] = Field(
        None,
        max_length=MAX_DOCUMENTS,
        description=(
            "Prune only these resources the stack owns (by kind and name); the others the documents do not name "
            "are kept. Implies `prune`. `brutor delete KIND NAME` sends no documents and the one resource."
        ),
    )
    adopt: bool = Field(
        False,
        description="Take ownership of resources of the same name that no stack owns (otherwise 409 `unowned_exists`).",
    )
    secrets: Dict[str, str] = Field(
        default_factory=dict,
        description=(
            "The values of the secrets the documents reference, resolved by the client, keyed `env:<NAME>` or "
            "`file:<PATH>` as the reference names them. Never stored in a plan, never returned: a plan "
            "carries each secret's fingerprint."
        ),
        json_schema_extra={"writeOnly": True},
    )
    mint_contracts: bool = Field(
        False,
        description=(
            "After the commit, mint a draft contract for each AI System whose resolved configuration the apply "
            "changed (follow-up `contract_mint`). Approval and promotion stay with people, through the "
            "contract endpoints."
        ),
    )


class ConfigResourceKey(_Doc):
    """A resource by its natural key."""

    kind: str = Field(..., min_length=1, max_length=64)
    name: str = Field(..., pattern=NAME_PATTERN)


class ConfigApplyRequest(ConfigPlanRequest):
    """An apply: the same documents, and optionally the saved plan they were
    planned as (the apply then refuses anything that changed since)."""

    plan: Optional["ConfigPlan"] = Field(
        None,
        description=(
            "A saved plan (`POST /config/plan`'s answer). The apply re-plans under lock and refuses with 409 "
            "`stale_plan` unless every action, live digest and secret fingerprint is the saved plan's, and "
            "with 409 `plan_expired` after `expires_at`."
        ),
    )


# ── Plans ───────────────────────────────────────────────────────────────────


class ConfigFieldChange(_Doc):
    path: str = Field(..., description="The field, as a path into the document (`spec.builtin.pii.action`)")
    before: Any = Field(None, description="The live value (absent for a create); a secret as its fingerprint")
    after: Any = Field(None, description="The value the documents state (absent for a delete); a secret as its fingerprint")
    secret: bool = Field(False, description="The field is a secret: `before` and `after` are fingerprints, never values")


class ConfigResourceRef(_Doc):
    kind: str
    name: str
    resource_id: Optional[str] = None


class ConfigBundle(_Doc):
    """A bundle as the server received it (the digest covers its bytes)."""

    filename: str = Field(..., description="`<name>.zip`")
    sha256: str = Field(..., description="`sha256:<hex>` of the archive's bytes")
    bytes: int = Field(..., description="The archive's size")


class ConfigSkillAdmission(_Doc):
    """Admission's decision on the version the document delivers, as the
    product's publish would take it (`POST /agent-skills/{id}/publish`)."""

    state: Literal["published", "admitted", "pending", "refused", "not_requested"] = Field(
        ...,
        description=(
            "published (the version is already), admitted (the apply publishes it), pending (a requirement "
            "waits on a scan that has not run or finished, or on the version's first validation: the apply "
            "leaves the publication, and what rests on it, for an apply after admission clears it), refused "
            "(a requirement is not met: findings, an untrusted origin, a publisher who is an author; the "
            "apply leaves the publication for later too), not_requested (`publish: false`)"
        ),
    )
    requirements: List[Dict[str, Any]] = Field(
        default_factory=list, description="Each requirement of the admission policy: requirement, satisfied, state, detail",
    )
    policy_version: Optional[int] = None


class ConfigSkillPlan(_Doc):
    """What a `Skill` document delivers."""

    version: str = Field(..., description="The version, from the bundle's `brutor.skill.yaml`")
    new_version: bool = Field(..., description="The apply imports it (no version of that number exists)")
    bundle: ConfigBundle
    bundle_digest: str = Field(..., description="The portable bundle digest of the content the version holds")
    settings_digest: str = Field(..., description="The digest of the version's `brutor.skill.yaml` settings")
    content_hash: Optional[str] = Field(
        None, description="The version's content hash, as the database computes it when the version leaves draft",
    )
    admission: ConfigSkillAdmission


class ConfigUnmanagedField(_Doc):
    path: str = Field(..., description="The field, as a path into the document (`spec.routingGroup`)")
    value: Any = Field(None, description="Its live value")
    reason: str = Field(..., description="Why files do not manage it: the writer that does")


class ConfigPlannedResource(_Doc):
    kind: str
    name: str
    action: Literal["create", "update", "delete", "adopt", "noop", "pending", "conflict"] = Field(
        ...,
        description=(
            "pending: the documents differ from the live resource only in what waits on something outside "
            "the apply (`deferred`: a skill version admission has not cleared); the apply writes nothing for it"
        ),
    )
    resource_id: Optional[str] = Field(None, description="The live resource's id (absent for a create)")
    owner_stack: Optional[str] = Field(None, description="The stack that owns the live resource, if any")
    live_digest: Optional[str] = Field(None, description="Digest of the live resource's normalized document")
    desired_digest: Optional[str] = Field(None, description="Digest of the document's normalized form")
    changed_outside: Optional[bool] = Field(
        None,
        description=(
            "The live resource differs from what the stack last applied: someone changed it another way. "
            "Null when unknown (not owned, or the fingerprints' key version has been retired)."
        ),
    )
    generated_by: Optional[str] = Field(None, description="The `ai.brutor/generated-by` label of the document")
    changes: List[ConfigFieldChange] = Field(default_factory=list)
    dependents: List[ConfigResourceRef] = Field(
        default_factory=list, description="For a delete: what refers to the resource (bindings that go with it)"
    )
    effects: List[str] = Field(
        default_factory=list, description="What else the write changes (another resource stops being the default)"
    )
    conflict: Optional[str] = Field(None, description="For a conflict: `owned_by_other_stack`")
    deferred: List[str] = Field(
        default_factory=list,
        description=(
            "The fields of `changes` the apply leaves for later, and why (`spec.publish: pending_admission`): "
            "a version admission has not cleared is never published, selected or pinned"
        ),
    )
    skill: Optional[ConfigSkillPlan] = Field(None, description="For a `Skill`: the version, its bundle and admission")
    required_permission: Optional[str] = Field(None, description="The permission the write needs")
    additional_permissions: List[str] = Field(
        default_factory=list,
        description=(
            "The other permissions the write needs: of a part of the resource another permission guards, "
            "of another resource the write changes (a policy a group attaches, a skill version it pins)"
        ),
    )
    unmanaged: List[ConfigUnmanagedField] = Field(
        default_factory=list,
        description=(
            "Fields of the live resource the kind does not manage, with their live values: not managed by files, "
            "never changed by an apply. Part of `live_digest`, so a change to one since the last apply makes "
            "`changed_outside` true."
        ),
    )


class ConfigPlanSummary(_Doc):
    create: int = 0
    update: int = 0
    delete: int = 0
    adopt: int = 0
    noop: int = 0
    pending: int = 0
    conflict: int = 0
    retained: int = Field(0, description="Resources the stack owns that the documents no longer name, kept (no prune)")


#: The follow-ups an apply runs after its commit, through the product's
#: existing paths.
FOLLOWUP_KINDS = ("proxy_cache_invalidation", "mcp_capability_discovery", "contract_mint", "skill_scan",
                  "skill_publication")


class ConfigFollowup(_Doc):
    kind: Literal[FOLLOWUP_KINDS] = Field(  # type: ignore[valid-type]
        ...,
        description="`proxy_cache_invalidation`: the core reloads what changed (published at the commit); "
                    "`mcp_capability_discovery`: the control plane discovers the MCP server's tools, resources "
                    "and prompts (run after the commit); `contract_mint`: a draft contract of the AI System is "
                    "minted from its resolved configuration when that changed (run after the commit, asked "
                    "for with `mint_contracts`); `skill_scan`: admission's scanners scan the version the apply validated "
                    "(queued after the commit, run by the Core Gateway); `skill_publication`: a version the "
                    "documents publish waits on admission (state pending until an apply after it clears)",
    )
    resource: ConfigResourceRef
    state: Literal["planned", "queued", "pending", "done", "skipped", "failed"] = Field(
        ..., description="planned (in a plan), queued (published at the commit), pending (waits on something "
                         "outside the apply: admission; apply again when it clears), done, skipped (nothing to "
                         "do, `detail` says why) or failed (`detail` and `code` say why; the commit stands)",
    )
    detail: Optional[str] = Field(None, description="Why it was skipped or failed; never a secret")
    code: Optional[str] = Field(None, description="The refusal code of a failed follow-up")


class ConfigPlan(_Doc):
    """A plan (`ai.brutor/config-plan/v1`, kind `ConfigPlan`). Nothing is written
    to make one. A saved plan is this document, applied as it is."""

    api_version: Literal["ai.brutor/config-plan/v1"] = PLAN_API_VERSION
    kind: Literal["Plan"] = "Plan"
    tenant_id: str
    stack: str
    prune: bool
    prune_only: Optional[List[ConfigResourceKey]] = Field(
        None, description="The only owned resources the plan may prune (null: every one the documents no longer name)"
    )
    adopt: bool
    mint_contracts: bool = Field(False, description="Whether the apply mints draft contracts after the commit")
    generated_at: str
    expires_at: str
    fingerprint_kid: Optional[str] = Field(None, description="The key version of the plan's secret fingerprints")
    plan_digest: str = Field(..., description="Digest of everything the plan decides (not its times or signature)")
    signature: str = Field(..., description="The server's signature of the digest, tenant and expiry")
    resources: List[ConfigPlannedResource]
    retained: List[ConfigResourceRef] = Field(
        default_factory=list, description="Owned resources the documents no longer name, kept (no prune)"
    )
    forgotten: List[ConfigResourceRef] = Field(
        default_factory=list,
        description="Ownership of resources deleted another way: the apply removes it",
    )
    summary: ConfigPlanSummary
    required_permissions: List[str] = Field(default_factory=list, description="What an apply of this plan needs")
    missing_permissions: List[str] = Field(
        default_factory=list, description="What of that the caller lacks: an apply refuses with 403 `permissions_missing`"
    )
    warnings: List[str] = Field(default_factory=list)
    followups: List[ConfigFollowup] = Field(default_factory=list)


class ConfigAppliedResource(_Doc):
    kind: str
    name: str
    action: Literal["create", "update", "delete", "adopt", "noop", "pending"]
    resource_id: Optional[str] = None
    applied_digest: Optional[str] = None


class ConfigApplyResult(_Doc):
    """The result of an apply (`ai.brutor/config-plan/v1`, kind `ConfigApplyResult`)."""

    api_version: Literal["ai.brutor/config-plan/v1"] = PLAN_API_VERSION
    kind: Literal["ApplyResult"] = "ApplyResult"
    tenant_id: str
    stack: str
    plan_digest: str
    committed: bool = Field(..., description="Whether anything was written (false: the plan was empty)")
    resources: List[ConfigAppliedResource]
    summary: ConfigPlanSummary
    followups: List[ConfigFollowup] = Field(default_factory=list)


# ── Export, kinds, stacks ───────────────────────────────────────────────────


class ConfigExport(_Doc):
    api_version: Literal["ai.brutor/config-export/v1"] = EXPORT_API_VERSION
    kind: Literal["Export"] = "Export"
    tenant_id: str
    documents: List[Dict[str, Any]] = Field(..., description="`ai.brutor/config/v1` documents, camelCase")
    skipped_kinds: List[str] = Field(default_factory=list, description="Kinds left out: the caller may not read them")
    warnings: List[str] = Field(default_factory=list)


class ConfigKindPermissions(_Doc):
    read: str
    create: str
    update: str
    delete: str


class ConfigKind(_Doc):
    kind: str
    api_version: str = API_VERSION
    order: int = Field(..., description="Apply order: creates and updates go down it, deletes up it")
    description: str
    feature: Optional[str] = Field(None, description="The Enterprise Edition feature the kind belongs to, if any")
    natural_key: str = Field(
        ..., description="The key a resource of the kind is planned, owned and listed by (a plan's `name`): a "
        "template of the document's fields. `{path}` is that field, other text is literal; ` | ` separates "
        "alternatives, the first whose fields the document sets applies. `{metadata.name}` for most kinds; "
        "`{spec.systemRef.name}/{metadata.name}` for a kind named within its AI System")
    references: List[str] = Field(default_factory=list, description="The kinds this kind's documents may reference")
    permissions: ConfigKindPermissions
    applies: bool = Field(True, description="False for a kind that may only be referenced here (a later feature applies it)")


class ConfigKindList(_Doc):
    kinds: List[ConfigKind]


class ConfigSchema(_Doc):
    api_version: str = API_VERSION
    kinds: Dict[str, Dict[str, Any]] = Field(..., description="The JSON Schema of each kind's document")
    contract: Dict[str, Dict[str, Any]] = Field(
        ..., description="The JSON Schemas of the plan and apply documents: the configuration provider contract"
    )


class ConfigStackMember(_Doc):
    kind: str
    name: str
    resource_id: str
    exists: bool
    applied_digest: str
    applied_at: Optional[str] = None
    applied_by: str
    channel: str
    generated_by: Optional[str] = None


class ConfigStack(_Doc):
    name: str
    managed_by: Optional[str] = Field(
        None, description="The feature that keeps the stack (`policy_bundle`): only it may apply or release it"
    )
    document: Optional[Dict[str, Any]] = Field(
        None, description="The stack's own `Stack` document as stored (every field; never `spec.include`), or "
        "none when no Stack document was applied for it. A `metadata.labels` `ai.brutor/generated-by` makes the "
        "stack generated: a plan of it takes only documents of that generator (409 `stack_generated`)")
    resources: int = Field(..., description="How many resources the stack owns (its own Stack document apart)")
    kinds: Dict[str, int]
    last_applied_at: Optional[str] = None
    last_applied_by: Optional[str] = None
    generated_by: List[str] = Field(default_factory=list)


class ConfigStackList(_Doc):
    stacks: List[ConfigStack]
    total: int


class ConfigStackDetail(ConfigStack):
    members: List[ConfigStackMember]


class ConfigOwnedResource(_Doc):
    """A resource a stack owns: what the Admin Console marks "Managed as code"."""

    kind: str
    name: str
    resource_id: str = Field(..., description="The resource's id (a Skill's is its name: every version of it)")
    stack: str
    managed_by: Optional[str] = Field(
        None, description="The feature that keeps the stack (`policy_bundle`), when it is not the configuration API"
    )
    applied_at: Optional[str] = None
    applied_by: Optional[str] = None
    generated_by: Optional[str] = None


class ConfigOwnershipList(_Doc):
    resources: List[ConfigOwnedResource]
    total: int


class ConfigStackReleased(_Doc):
    name: str
    released: int = Field(..., description="How many resources the stack no longer owns (none was deleted)")
    document_deleted: bool = Field(False, description="Whether the stack's stored Stack document was deleted")


ConfigPlanRequest.model_rebuild()
ConfigApplyRequest.model_rebuild()
