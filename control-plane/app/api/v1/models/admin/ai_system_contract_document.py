# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The portable AI System Contract document (`ai.brutor/ai-system-contract`)
and the stored diff of a contract version, as declared answers.

The export handler returns the document `app.standards.contract_document`
builds, byte for byte (the hash and the approval trail depend on it), so
these models only *describe* it: they never filter it. They agree with the
vendored schema `app/standards/ai_system_contract.schema.json`
(`tests/test_typed_answers_ai_systems_and_runs.py` checks that every property the standard
declares is declared here).

The closure is hash-pinned and grows by additive, conditional members, so
each of its sections is an open object or list; the members the closure
builder can write are all named.
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional

from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel


class ContractDocumentSystem(BrutorModel):
    model_config = ConfigDict(extra="allow")

    id: str
    name: str
    system_kind: Optional[str] = None


class ContractDocumentContract(BrutorModel):
    model_config = ConfigDict(extra="allow")

    version: int = Field(..., ge=1)
    hash: str = Field(..., min_length=16)
    hash_algorithm: Optional[str] = None
    status: Literal["draft", "active", "superseded", "rejected"]
    created_at: Optional[str] = None
    created_by: Optional[str] = None
    approved_by: Optional[str] = None
    self_approved: bool = Field(
        False,
        description="The approver is the person who minted the contract: no second person approved it.",
    )
    approved_at: Optional[str] = None
    promoted_at: Optional[str] = None
    diff_from_version: Optional[int] = None
    diff_summary: Optional["ContractDiffSummary"] = None


class ContractClosure(BrutorModel):
    """The resolved authorization closure the hash covers."""

    model_config = ConfigDict(extra="allow")

    schema_version: int
    ai_system: Dict[str, Any]
    composition: Dict[str, Any]
    limits: Dict[str, Any]
    governance: Dict[str, Any]
    autonomy_level: Optional[str] = None
    identity_policy: Optional[Dict[str, Any]] = None
    inheritance_chain: Optional[List[str]] = None
    inherits_from_parent: Optional[bool] = None
    response_policies: Optional[List[Dict[str, Any]]] = None
    operating_envelope: Optional[Dict[str, Any]] = None
    run_continuity: Optional[str] = None
    skill_activation: Optional[Dict[str, Any]] = None
    outcomes: Optional[List[Dict[str, Any]]] = None
    approval_window_seconds: Optional[int] = None
    approval_reminders: Optional[Dict[str, Any]] = None
    a2a_pending_timeout_seconds: Optional[int] = None
    agent_grants: Optional[List[Dict[str, Any]]] = None
    mcp_capability_gates: Optional[List[Dict[str, Any]]] = None
    dependencies: Optional[List[Dict[str, Any]]] = None
    data_scope: Optional[Dict[str, Any]] = None
    run_policies: Optional[List[Dict[str, Any]]] = None
    fact_extractors: Optional[List[Dict[str, Any]]] = None
    trusted_agent_cards: Optional[List[str]] = None
    # An Enterprise feature's section (the agent runtime hooks) is an
    # additional member (`extra="allow"`): kept whole, and the Community
    # document names no Enterprise-only value.


class ContractDocument(BrutorModel):
    """`GET .../contracts/{version}/export`."""

    model_config = ConfigDict(extra="allow")

    spec: Literal["ai.brutor/ai-system-contract"]
    spec_version: str = Field(..., pattern=r"^1\.\d+$")
    generated_at: str
    tenant_id: Optional[str] = None
    system: ContractDocumentSystem
    contract: ContractDocumentContract
    closure: ContractClosure


class ContractDiffItem(BrutorModel):
    """One change between two contract versions. Every item names its
    `bucket` and `kind`; the other members depend on the kind (the field
    changed, its old and new value, the resource)."""

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    bucket: Optional[str] = None
    kind: Optional[str] = None
    section: Optional[str] = None
    field: Optional[str] = None
    detail: Optional[str] = None
    id: Optional[str] = None
    #: The value before and after, for a change of a value (any JSON value).
    from_value: Optional[Any] = Field(None, alias="from")
    to: Optional[Any] = None
    agent: Optional[Any] = None
    agent_id: Optional[str] = None
    capability: Optional[Any] = None
    change: Optional[Any] = None
    name: Optional[str] = None
    path: Optional[Any] = None
    policy: Optional[Any] = None
    server_config_id: Optional[str] = None
    skill: Optional[Any] = None
    source: Optional[Any] = None
    subject: Optional[Any] = None


class ContractDiffSummary(BrutorModel):
    """What changed in a contract version, split by direction."""

    model_config = ConfigDict(extra="allow")

    widened: List[ContractDiffItem] = Field(default_factory=list)
    narrowed: List[ContractDiffItem] = Field(default_factory=list)
    changed: List[ContractDiffItem] = Field(default_factory=list)
    widened_count: int = 0
    narrowed_count: int = 0
    changed_count: int = 0
    has_widened_permissions: bool = False


class ContractDiffResponse(BrutorModel):
    """`GET .../contracts/{version}/diff`: the STORED diff of the version."""

    ai_system_id: str
    version: int
    diff_from_version: Optional[int] = None
    summary: ContractDiffSummary


ContractDocumentContract.model_rebuild()
