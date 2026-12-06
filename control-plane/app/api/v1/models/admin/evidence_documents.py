# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
The evidence documents the Admin API serves: the sealed action record, the
evidence bundle (`ai.brutor/evidence-bundle/v1`), the answer that builds one,
the verifier's result, and the Evidence Report a monthly bundle carries.

A bundle is a signed, hashed document: its digest covers every member but the
countersignatures, so a handler that serves one never filters it through a
response model (a model that dropped a member would break the digest). These
models DESCRIBE the document for the OpenAPI schema (`responses={200:
{"model": EvidenceBundleDocument}}`); `tests/test_typed_answers_assurance_and_evidence.py` proves that
every member the core and the control plane put in a bundle is declared here.
The shapes follow `brutor-evidence` in the core (`bundle.rs`, `record.rs`).
"""

from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional, Union

from pydantic import ConfigDict, Field
from app.core.model_base import BrutorModel

# -- the sealed record ------------------------------------------------------


class SealedSystem(BrutorModel):
    ai_system_id: str
    contract_version: Optional[int] = None
    contract_hash: Optional[str] = None


class SealedDisposition(BrutorModel):
    decision: str
    approver: str
    human_disposed: bool
    authority: Optional[str] = None
    reason_digest: Optional[str] = None


class SealedEffect(BrutorModel):
    type: str
    status: str
    request_digest: Optional[str] = None
    response_digest: Optional[str] = None
    attestation: str
    irreversibility: Optional[str] = None


class SealedControl(BrutorModel):
    id: str
    result: str
    blocking: bool
    severity: Optional[str] = None
    kind: Optional[str] = None
    evidence_digest: Optional[str] = None


class SealedModel(BrutorModel):
    model_id: Optional[str] = None
    provider: Optional[str] = None
    deciding_model: Optional[str] = None


class SealedAttestation(BrutorModel):
    runtime: str
    observation: str
    input_digest: Optional[str] = None
    output_digest: Optional[str] = None
    digest_salt: Optional[str] = None
    numbers_canonicalized: bool


class SealedChain(BrutorModel):
    parent_record_id: str
    relation: str


class SealedReference(BrutorModel):
    type: str
    digest_alg: str
    digest: str
    purpose: Optional[str] = None


#: A `context` member is a short opaque scalar, the tag list, or (for the
#: skill and activation facts) an object of such members.
ContextValue = Union[str, int, float, bool, List[str], Dict[str, Any]]


class SealedRecord(BrutorModel):
    """The body of one sealed action record (`ai.brutor/action-record`)."""

    model_config = ConfigDict(populate_by_name=True)

    schema_: str = Field(..., alias="schema")
    record_id: str
    action_id: str
    kind: str = Field(..., description="decide | fyi")
    operator: str
    system: Union[SealedSystem, Literal["ungoverned"]]
    timestamp: str
    epoch: Optional[str] = None
    verdict: str
    disposition: Optional[SealedDisposition] = None
    effect: Optional[SealedEffect] = None
    controls: Optional[List[SealedControl]] = None
    model: Optional[SealedModel] = None
    attestation: Optional[SealedAttestation] = None
    context: Optional[Dict[str, ContextValue]] = Field(
        None, description="The record type's own facts: a set of short opaque members, by name"
    )
    chain: Optional[SealedChain] = None
    references: Optional[List[SealedReference]] = None


# -- the evidence bundle ----------------------------------------------------


class BundleRecordEntry(BrutorModel):
    record: SealedRecord
    statement_b64: str
    seq: int


class BundleProof(BrutorModel):
    record_id: str
    leaf_index: int
    tree_size: int
    path: List[str]


class BundleReceipt(BrutorModel):
    kind: str
    receipt_b64: str
    grade: str


class BundleHead(BrutorModel):
    statement_b64: str
    transparent_statement_b64: Optional[str] = None
    receipts: List[BundleReceipt] = Field(default_factory=list)


class BundleConsistency(BrutorModel):
    from_size: int
    to_size: int
    path: List[str]


class BundleSelectorDoc(BrutorModel):
    """Exactly one of: `record_ids`, `root_task_id`, or `ai_system_id` with a window."""

    model_config = ConfigDict(populate_by_name=True)

    record_ids: Optional[List[str]] = None
    root_task_id: Optional[str] = None
    ai_system_id: Optional[str] = None
    from_: Optional[str] = Field(None, alias="from")
    to: Optional[str] = None


class BundleCompleteness(BrutorModel):
    closure_depth: int
    records_mode: Literal["complete", "declared_incomplete"]
    selection: Literal["contiguous", "producer-selected"]
    payloads_mode: Literal["none"]
    suppressed_fields: List[str]
    missing: List[str]


class BundleSelfReport(BrutorModel):
    records: int
    proofs: int
    heads: int


class BundleVerificationBlock(BrutorModel):
    self_report: BundleSelfReport


class BundleManifest(BrutorModel):
    kind: str
    version: int
    bundle_id: str
    selector: BundleSelectorDoc
    produced_at: str
    issuer: str
    log_id: str
    kids: List[str]
    completeness: BundleCompleteness
    verification: BundleVerificationBlock
    root_record_id: Optional[str] = None
    framework_id: Optional[str] = None
    catalog_version: Optional[str] = None


# -- the Evidence Report a monthly bundle carries ---------------------------


class HumanAgreement(BrutorModel):
    """A judged check's agreement with human graders, over the trailing window
    (`app/services/compliance/agreement.py::summarize`). A check with no
    human grade yet states only what it has."""

    n: Optional[int] = None
    agreements: Optional[int] = None
    observed_agreement: Optional[float] = None
    kappa: Optional[float] = None
    ci95: Optional[List[Optional[float]]] = None
    mae: Optional[float] = None
    numeric_n: Optional[int] = None
    blind: Optional[bool] = None
    insufficient_sample: Optional[bool] = None
    below_threshold: Optional[bool] = None
    threshold: Optional[float] = None


#: A resolver parameter is a short scalar or a list of them.
ParamValue = Union[str, int, float, bool, List[str], None]


class ReportRowOut(BrutorModel):
    """One statement of one obligation for one AI System."""

    ai_system_id: str
    ai_system_name: str
    obligation_key: str
    obligation_title: str
    reference: Optional[str] = None
    provision_note: str
    applicability: str
    applicability_reason: str
    applies_from: str
    obligation_limit: Optional[str] = None
    statement_key: Optional[str] = None
    statement: Optional[str] = None
    resolver: Optional[str] = None
    params: Optional[Dict[str, ParamValue]] = None
    basis: Optional[str] = Field(None, description="recomputed | judged | indicator | declared; null: not covered")
    status: str
    n: Optional[int] = None
    m: Optional[int] = None
    detail: Optional[str] = None
    limit: Optional[str] = None
    citations: Optional[List[str]] = None
    catalog_version: Optional[str] = None
    human_agreement: Optional[Dict[str, HumanAgreement]] = Field(
        None, description="Judged rows only: the agreement of each check's evaluator, by check id"
    )


class ReportNotCovered(BrutorModel):
    ai_system_id: str
    obligation_key: str


class ReportFramework(BrutorModel):
    id: str
    title: str
    kind: str
    reference: Optional[str] = None
    verified_against_instrument: Optional[bool] = None


class ReportSystemRef(BrutorModel):
    id: str
    name: str


class ReportHead(BrutorModel):
    id: str
    tree_size: int
    root: Optional[str] = None
    grade: str


class ReportWitness(BrutorModel):
    heads_by_grade: Dict[str, int]
    latest_head: Optional[ReportHead] = None


class ReportDeclaredPrune(BrutorModel):
    ai_system_id: str
    status: str
    detail: Optional[str] = None


class ReportScopeCensus(BrutorModel):
    human_signed: bool
    signed_by: Optional[str] = None
    signed_at: Optional[str] = None
    note: str


class ReportSummaryDoc(BrutorModel):
    """What an Evidence Report concluded, by basis (never summed). A report
    that failed carries no members at all, and one whose bundle could not be
    built says why in `bundle_error`."""

    obligations_in_scope: Optional[int] = None
    statements: Optional[int] = None
    recomputed: Optional[Dict[str, int]] = Field(None, description="Statements by status")
    judged: Optional[Dict[str, int]] = Field(None, description="Statements by status")
    indicator: Optional[Dict[str, int]] = Field(None, description="Statements by status")
    declared: Optional[Dict[str, int]] = Field(None, description="Statements by status")
    not_covered: Optional[List[ReportNotCovered]] = None
    stated_limits: Optional[List[str]] = None
    schema_version: Optional[int] = None
    framework: Optional[ReportFramework] = None
    catalog_version: Optional[str] = None
    systems: Optional[List[ReportSystemRef]] = None
    window_start: Optional[str] = None
    window_end: Optional[str] = None
    witness: Optional[ReportWitness] = None
    runs_sealed: Optional[int] = None
    declared_prunes: Optional[List[ReportDeclaredPrune]] = None
    scope_census: Optional[ReportScopeCensus] = None
    provision_note: Optional[str] = None
    bundle_error: Optional[str] = None


class EvidenceReportExtension(BrutorModel):
    """`extensions["ai.brutor/evidence-report/v1"]` of a monthly bundle."""

    framework_id: str
    catalog_version: Optional[str] = None
    report_id: str
    report_record_id: Optional[str] = None
    ai_system_id: Optional[str] = None
    cadence: str
    period_start: str
    period_end: str
    summary: ReportSummaryDoc
    rows: List[ReportRowOut]


class BundleExtensions(BrutorModel):
    """Vendor extensions of a bundle, by namespaced key. The control plane
    sets one: the Evidence Report a monthly bundle is rooted at."""

    model_config = ConfigDict(populate_by_name=True)

    evidence_report: Optional[EvidenceReportExtension] = Field(None, alias="ai.brutor/evidence-report/v1")


class EvidenceBundleDocument(BrutorModel):
    """`ai.brutor/evidence-bundle/v1`: everything a relying party needs to
    check a set of records offline. `bundle_digest = hex(SHA-256(JCS(bundle
    minus countersignatures)))`."""

    manifest: BundleManifest
    records: List[BundleRecordEntry]
    proofs: List[BundleProof]
    tree_heads: List[BundleHead]
    consistency: List[BundleConsistency]
    prunes: List[Dict[str, str]] = Field(
        ..., description="Declared prunes; none today (the member is part of the sealed format)"
    )
    disclosures: Dict[str, List[str]] = Field(
        ..., description="Disclosed record ids by audience digest; empty in a bundle as built"
    )
    extensions: BundleExtensions
    countersignatures: List[Dict[str, str]] = Field(
        ..., description="Auditor countersignatures appended after sealing; outside the digest"
    )


class BuiltBundle(BrutorModel):
    """What the core answers to a build: the bundle with its identity."""

    bundle_id: str
    bundle_digest: str
    record_id: Optional[str] = Field(None, description="The `ai.brutor.bundle` record sealing the digest")
    persisted: bool
    disclosure_id: Optional[str] = Field(None, description="Set when an audience was named")
    bundle: EvidenceBundleDocument


# -- the verifier's result --------------------------------------------------


class BundleFinding(BrutorModel):
    code: str
    severity: Literal["error", "warning", "info"]
    detail: str
    record_id: Optional[str] = None
    check: Optional[str] = Field(None, description="Set when the verifier itself could not run: `verifier`")


class BundleVerificationResult(BrutorModel):
    ok: bool
    findings: List[BundleFinding]
    bundle_digest: Optional[str] = None
    records_verified: Optional[int] = None
    proofs_verified: Optional[int] = None
    heads_verified: Optional[int] = None
    missing: List[str]
    digest_matches: Optional[bool] = Field(
        None, description="Present when the request named an expected digest: whether it equals the computed one"
    )


__all__ = [
    "BuiltBundle",
    "BundleFinding",
    "BundleVerificationResult",
    "EvidenceBundleDocument",
    "ReportRowOut",
    "ReportSummaryDoc",
    "SealedRecord",
]
