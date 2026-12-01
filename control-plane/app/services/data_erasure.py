# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
Data-subject erasure.

One transaction; the line between what goes and what stays is documented in
the data-handling page (https://docs.brutor.ai/governance/data-handling/) and repeated in the code below where each decision is
made. The short version: content and direct identifiers are removed,
pseudonymous keys that the audit hash chain covers are kept, and the
`end_users` record that linked those keys to a person is deleted.

A request names a person (by any identifier the ledger holds), business
records (the kind and id a delegate named in an outcome basis), or both. A
business record reaches the outbound delegation rows whose sealed basis
names it: the chain seals the record id only as a keyed hash, so the hash is
recomputed under every key version the tenant retains and the rows that
sealed one of them are erased like a person's rows. The sealed hash stays
(the chain covers it); the clear id beside it goes.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Dict, List, Optional, Sequence, Tuple

from sqlalchemy import and_, delete, func, null, or_, select, update
from sqlalchemy.orm import Session
from ulid import ULID

from app.api.v1.models.admin.data_erasure import DataErasureRequest
from app.database.models.ai_system_run_feedback import AISystemRunFeedback
from app.database.models.batch_job import BatchJob
from app.database.models.batch_request import BatchRequest
from app.database.models.data_erasure import DataErasureEvent
from app.database.models.end_user import EndUser
from app.database.models.oauth_token import OAuthToken
from app.database.models.proxy_log import ProxyLog
from app.database.models.run_event_fact import RunEventFact
from app.database.models.run_policy_decision import RunPolicyDecision
from app.database.models.tool_approval_request import ToolApprovalRequest
from app.database.models.usage_log import UsageLog
from app.database.names import same_name
from app.services import record_id as record_ids


def subject_fingerprint(identifiers: Dict[str, str], sealed_records: Sequence[str] = ()) -> str:
    """Stable hash over the identifiers named, so the event row can be matched
    to a later request for the same person without storing who they were.
    Business records enter only as their keyed hashes (`sealed_records`),
    never as the clear id."""
    doc: Dict[str, object] = {k: str(v).strip().lower() for k, v in sorted(identifiers.items()) if v}
    if sealed_records:
        doc["records"] = sorted(set(sealed_records))
    canonical = json.dumps(doc, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(canonical.encode()).hexdigest()


class ErasurePlan:
    """The identifiers, resolved. Built once so dry-run and real run agree."""

    def __init__(self, db: Session, tenant_id: str, req: DataErasureRequest):
        self.tenant_id = tenant_id
        self.end_user: Optional[EndUser] = None
        if req.end_user_id is not None:
            self.end_user = (
                db.query(EndUser)
                .filter(EndUser.tenant_id == tenant_id, EndUser.id == req.end_user_id)
                .first()
            )
        elif req.email:
            self.end_user = (
                db.query(EndUser)
                .filter(
                    EndUser.tenant_id == tenant_id,
                    same_name(EndUser.email, req.email),
                )
                .first()
            )

        self.end_user_id: Optional[int] = self.end_user.id if self.end_user else req.end_user_id
        self.idp_user_id = req.idp_user_id
        # Every subject the person's identity providers know them as (their
        # federation links), and the one the request names.
        self.idp_user_ids: List[str] = sorted({
            *([req.idp_user_id] if req.idp_user_id else []),
            *(link.idp_subject for link in (self.end_user.federation_links if self.end_user else [])),
        })
        self.email = (req.email or (self.end_user.email if self.end_user else None) or "").strip().lower() or None
        # Delegation subject: the proxy stamps `subject_id` as the api-key user
        # id when an agent acts for a person. Accept an explicit one too.
        self.subject_id = req.subject_id or (str(self.end_user_id) if self.end_user_id is not None else None)

        # Business records: each one's sealed form under every retained key
        # version of the tenant (a row sealed before a rotation is reached
        # too). Raises RecordKeyUnavailable: nothing is erased by a hash
        # that cannot be recomputed.
        self.records: List[Tuple[str, str]] = sorted({(r.kind, r.id) for r in (req.records or [])})
        self.sealed_records: List[Tuple[str, str]] = []
        fingerprint_hashes: List[str] = []
        if self.records:
            current = record_ids.keys().current(tenant_id).kid
            for kind, rid in self.records:
                hashes = record_ids.seal_under_every_version(tenant_id, kind, rid)
                self.sealed_records.extend((kind, h) for h in hashes)
                fingerprint_hashes.append(record_ids.seal_record(tenant_id, kind, rid, current))

        self.kinds: List[str] = [
            k for k, v in (
                ("end_user_id", req.end_user_id),
                ("idp_user_id", req.idp_user_id),
                ("email", req.email),
                ("subject_id", req.subject_id),
                ("record", req.records),
            ) if v
        ]
        self.fingerprint = subject_fingerprint({
            "end_user_id": self.end_user_id,
            "idp_user_id": self.idp_user_id,
            "email": self.email,
            "subject_id": self.subject_id,
        }, fingerprint_hashes)

    @property
    def names_person(self) -> bool:
        return any((self.end_user_id is not None, self.idp_user_id, self.email, self.subject_id))

    def record_predicate(self):
        """Outbound delegation rows whose sealed basis names one of the
        records (containment on the sealed basis: the partial GIN index)."""
        if not self.sealed_records:
            return None
        # `IS NOT NULL` is the partial index's own predicate, so the planner
        # can use it for every containment below.
        return and_(ProxyLog.outcome_basis.is_not(None), or_(*(
            ProxyLog.outcome_basis.contains({"records": [{"kind": kind, "id_hmac": h}]})
            for kind, h in self.sealed_records
        )))

    def row_predicate(self):
        """Every proxy-log row this request reaches: the person's and the
        records'."""
        clauses = [c for c in (self.log_predicate(), self.record_predicate()) if c is not None]
        return or_(*clauses) if clauses else None

    def log_predicate(self):
        """Rows attributed to this subject, by any identifier we hold."""
        clauses = []
        if self.end_user_id is not None:
            clauses.append(ProxyLog.gateway_user_id == str(self.end_user_id))
        if self.idp_user_ids:
            clauses.append(ProxyLog.idp_user_id.in_(self.idp_user_ids))
        if self.email:
            clauses.append(same_name(ProxyLog.idp_user_email, self.email))
        if self.subject_id:
            clauses.append(ProxyLog.subject_id == self.subject_id)
        return or_(*clauses) if clauses else None


def erase(
    db: Session,
    tenant_id: str,
    req: DataErasureRequest,
    *,
    requested_by: str,
) -> DataErasureEvent:
    """Execute (or dry-run) an erasure and record it. Caller commits."""
    plan = ErasurePlan(db, tenant_id, req)
    counts: Dict[str, int] = {}
    pred = plan.row_predicate()

    # --- the run history of those steps: keyed hashes of the person's
    # values, deleted rather than redacted (every reached row's, erased
    # before or not). Read before the redaction below marks the rows
    # erased. ---
    from app.database.models.run_event_fact import RunEventFact
    from app.database.models.run_policy_decision import RunPolicyDecision

    if pred is not None:
        steps = select(ProxyLog.id).where(ProxyLog.tenant_id == tenant_id, pred)
        for key, model in (("run_event_facts", RunEventFact), ("run_policy_decisions", RunPolicyDecision)):
            hbase = (model.tenant_id == tenant_id, model.proxy_log_id.in_(steps))
            if req.dry_run:
                counts[key] = int(db.execute(select(func.count()).select_from(model).where(*hbase)).scalar() or 0)
            else:
                res = db.execute(delete(model).where(*hbase).execution_options(synchronize_session=False))
                counts[key] = int(res.rowcount or 0)
    else:
        counts["run_event_facts"] = 0
        counts["run_policy_decisions"] = 0

    # --- replay cases: copies of the subject's requests and runs ---
    #
    # A replay suite freezes production runs: the root request as sent and
    # the run's recorded facts. A case whose source request was the
    # subject's (by the keys the case stored at freeze time), or whose run
    # contains a step of theirs, is deleted, and every stored replay result
    # loses that case's step detail; its suite is marked stale, so the gate
    # cannot pass on a suite missing cases silently (app/services/replay_data.py).
    # First, while the subject's log rows still carry their email.
    from app.services.replay_data import erase_subject

    counts.update(erase_subject(db, tenant_id, plan, dry_run=req.dry_run))

    # --- proxy_logs: content + direct identifiers go; the record stays ---
    if pred is not None:
        # The clear outcome basis of every reached row, erased or not yet
        # (counted on its own: the rows that named a record in clear).
        cbase = (ProxyLog.tenant_id == tenant_id, pred, ProxyLog.outcome_basis_clear.is_not(None))
        base = (ProxyLog.tenant_id == tenant_id, pred, ProxyLog.erased_at.is_(None))
        if req.dry_run:
            counts["outcome_basis_clear"] = int(
                db.execute(select(func.count()).select_from(ProxyLog).where(*cbase)).scalar() or 0
            )
            counts["proxy_logs"] = int(
                db.execute(select(func.count()).select_from(ProxyLog).where(*base)).scalar() or 0
            )
        else:
            res = db.execute(
                update(ProxyLog)
                .where(*cbase)
                .values(outcome_basis_clear=null())
                .execution_options(synchronize_session=False)
            )
            counts["outcome_basis_clear"] = int(res.rowcount or 0)
            # What erasure removes from a proxy-log row it reaches, by person
            # or by record, every column named here (no splat: the chain's
            # guard reads each one). The pseudonymous ids (gateway_user_id,
            # idp_user_id, subject_id) stay: subject_id is hashed into the
            # audit chain, and all three stop identifying anyone once the
            # end_users row is gone. Every column here is outside the chain,
            # so the chain still verifies after an erasure.
            res = db.execute(
                update(ProxyLog)
                .where(*base)
                .values(
                    request_body_preview=None,
                    response_body_preview=None,
                    # The placeholders go with the bodies: the row cites no key version.
                    pii_placeholder_kids=None,
                    request_headers=None,
                    response_headers=None,
                    # Direct identifiers.
                    idp_user_email=None,
                    idp_user_username=None,
                    gateway_user_username=None,
                    client_ip=None,
                    user_agent=None,
                    # The client network is an identifier (a /24 can be one
                    # household) and its label can narrow it; the class
                    # (private, cloud, other ...) is not, and stays.
                    source_network=None,
                    network_label=None,
                    # The clear record ids and raw text of a delegate's
                    # outcome basis; the sealed keyed hashes stay. `null()`:
                    # SQL NULL, not the JSON value null.
                    outcome_basis_clear=null(),
                    erased_at=func.now(),
                )
                .execution_options(synchronize_session=False)
            )
            counts["proxy_logs"] = int(res.rowcount or 0)
    else:
        counts["proxy_logs"] = 0
        counts["outcome_basis_clear"] = 0

    # --- usage_logs: direct identifiers; user_id nulls via FK on user delete ---
    if plan.end_user_id is not None:
        ubase = (UsageLog.tenant_id == tenant_id, UsageLog.user_id == plan.end_user_id)
        if req.dry_run:
            counts["usage_logs"] = int(
                db.execute(select(func.count()).select_from(UsageLog).where(*ubase)).scalar() or 0
            )
        else:
            res = db.execute(
                update(UsageLog)
                .where(*ubase)
                .values(client_ip=None, user_agent=None)
                .execution_options(synchronize_session=False)
            )
            counts["usage_logs"] = int(res.rowcount or 0)
    else:
        counts["usage_logs"] = 0

    # --- the daily cost roll-up: the subject's rows lose their user ---
    # Each is merged into the row of the same grain without a user, so the
    # day's figures stay whole. (Audit rows the subject's erasure marks
    # carry no user into a roll-up either.)
    if plan.end_user_id is not None:
        from app.database.models.cost_rollup import CostRollupDaily

        cbase = (CostRollupDaily.tenant_id == tenant_id, CostRollupDaily.user_id == str(plan.end_user_id))
        if req.dry_run:
            counts["cost_rollup"] = int(
                db.execute(select(func.count()).select_from(CostRollupDaily).where(*cbase)).scalar() or 0
            )
        else:
            from app.services.cost_rollup import erase_user

            counts["cost_rollup"] = erase_user(db, tenant_id, str(plan.end_user_id))
    else:
        counts["cost_rollup"] = 0

    # --- feedback: free text authored by the subject ---
    fb_ids = [v for v in (str(plan.end_user_id) if plan.end_user_id is not None else None,
                          *plan.idp_user_ids, plan.subject_id) if v]
    if fb_ids:
        fbase = (AISystemRunFeedback.tenant_id == tenant_id, AISystemRunFeedback.user_id.in_(fb_ids))
        if req.dry_run:
            counts["run_feedback"] = int(
                db.execute(select(func.count()).select_from(AISystemRunFeedback).where(*fbase)).scalar() or 0
            )
        else:
            res = db.execute(
                delete(AISystemRunFeedback).where(*fbase).execution_options(synchronize_session=False)
            )
            counts["run_feedback"] = int(res.rowcount or 0)
    else:
        counts["run_feedback"] = 0

    # --- record accesses: who reached which record reference ---
    # The reference is keyed, never the value, but the row says this person
    # (through an agent) reached a record: it goes with the rest.
    from app.database.models.ai_system_data_scope import AISystemRecordAccess

    ra_ids = [v for v in (plan.subject_id, str(plan.end_user_id) if plan.end_user_id is not None else None) if v]
    if ra_ids:
        rbase = (AISystemRecordAccess.tenant_id == tenant_id, AISystemRecordAccess.subject_id.in_(ra_ids))
        if req.dry_run:
            counts["record_access"] = int(
                db.execute(select(func.count()).select_from(AISystemRecordAccess).where(*rbase)).scalar() or 0
            )
        else:
            res = db.execute(
                delete(AISystemRecordAccess).where(*rbase).execution_options(synchronize_session=False)
            )
            counts["record_access"] = int(res.rowcount or 0)
    else:
        counts["record_access"] = 0

    # --- oauth_tokens: a live credential, not a log row ---
    #
    # `oauth_tokens` has no FK to `end_users` (it is keyed by the
    # `gateway_user_id` / `idp_user_id` *strings*, written by the proxy's
    # token manager), so deleting the person below leaves these rows
    # behind. Two reasons they cannot stay:
    #
    #   1. They hold the subject's encrypted third-party access and
    #      refresh tokens. A credential that still works is not erased
    #      data by any reading of Art. 17.
    #   2. `idp_user_id` on a surviving row is a direct link back to the
    #      person at the IdP, which defeats the pseudonymisation argument
    #      the "Keeps" list above rests on.
    #
    # DELETE rather than null-out: unlike proxy_logs there is no record
    # layer worth preserving here — the row *is* the credential, and it is
    # not covered by the audit hash chain.
    ot_clauses = []
    if plan.end_user_id is not None:
        ot_clauses.append(OAuthToken.gateway_user_id == str(plan.end_user_id))
    if plan.idp_user_ids:
        ot_clauses.append(OAuthToken.idp_user_id.in_(plan.idp_user_ids))
    if ot_clauses:
        obase = (OAuthToken.tenant_id == tenant_id, or_(*ot_clauses))
        if req.dry_run:
            counts["oauth_tokens"] = int(
                db.execute(select(func.count()).select_from(OAuthToken).where(*obase)).scalar() or 0
            )
        else:
            res = db.execute(
                delete(OAuthToken).where(*obase).execution_options(synchronize_session=False)
            )
            counts["oauth_tokens"] = int(res.rowcount or 0)
    else:
        counts["oauth_tokens"] = 0

    # --- tool_approval_requests: the subject's tool-call arguments ---
    #
    # `call_arguments` is "tool call arguments for reviewer inspection" —
    # the subject's own request content, in the clear — and
    # `requester_display` is a human-readable identifier snapshot (name /
    # email at the time of the request), which survives the end_users
    # delete because it is a denormalised copy. `request_metadata` carries
    # the requester's IP — the same direct identifier we null as
    # `client_ip` on proxy_logs, so it goes for the same reason. All three
    # go; the approval *decision* (who approved, when, the resolution
    # note) stays, for the same reason the inbox trail stays: it is the
    # record that a human made a call, not the content they made it about.
    #
    # Matched on `requester_user_id`, which holds a gateway user id — the
    # same namespace as `subject_id` (the api-key user id the proxy
    # stamps when an agent acts for a person). The IdP subject is
    # deliberately NOT matched here: it lives in a different namespace and
    # a cross-namespace string match would erase a different person's row.
    tar_ids = sorted({
        v for v in (
            str(plan.end_user_id) if plan.end_user_id is not None else None,
            plan.subject_id,
        ) if v
    })
    if tar_ids:
        tbase = (
            ToolApprovalRequest.tenant_id == tenant_id,
            ToolApprovalRequest.requester_user_id.in_(tar_ids),
        )
        if req.dry_run:
            counts["tool_approval_requests"] = int(
                db.execute(
                    select(func.count()).select_from(ToolApprovalRequest).where(*tbase)
                ).scalar() or 0
            )
        else:
            res = db.execute(
                update(ToolApprovalRequest)
                .where(*tbase)
                .values(call_arguments=None, request_metadata=None, requester_display=None)
                .execution_options(synchronize_session=False)
            )
            counts["tool_approval_requests"] = int(res.rowcount or 0)
    else:
        counts["tool_approval_requests"] = 0

    # --- batch_requests: full prompts and completions ---
    #
    # `batch_requests.request_body` / `.response_body` are the same class
    # of data as the proxy-log body previews — the subject's prompts and
    # the provider's completions — but stored whole, written by the
    # proxy's batch poller. `batch_jobs.user_id` is `ondelete="SET NULL"`,
    # so deleting the person below would orphan this content rather than
    # remove it: it survives, unattributed and unfindable by a second
    # erasure request. So this MUST run before the end_users delete —
    # the subquery below is the only remaining way to reach these rows.
    if plan.end_user_id is not None:
        job_ids = select(BatchJob.id).where(
            BatchJob.tenant_id == tenant_id,
            BatchJob.user_id == plan.end_user_id,
        )
        bbase = (
            BatchRequest.tenant_id == tenant_id,
            BatchRequest.batch_job_id.in_(job_ids),
        )
        if req.dry_run:
            counts["batch_requests"] = int(
                db.execute(select(func.count()).select_from(BatchRequest).where(*bbase)).scalar() or 0
            )
        else:
            res = db.execute(
                update(BatchRequest)
                .where(*bbase)
                # `null()`, not `None`: SQLAlchemy's JSON type persists a
                # Python None as the JSON value `null`, which is not SQL
                # NULL — an auditor checking `request_body IS NULL` would
                # be told the content is still there.
                .values(request_body=null(), response_body=null())
                .execution_options(synchronize_session=False)
            )
            counts["batch_requests"] = int(res.rowcount or 0)
    else:
        counts["batch_requests"] = 0

    # --- video_generation_jobs: the prompts the subject submitted ---
    #
    # `actor_id` is the user the core resolved the caller to (the same id
    # space as `gateway_user_id`). A finished job loses its prompt; a job
    # still pending is abandoned (failed, "erased"), since its prompt is what
    # the core would submit next. The job record and its cost stay.
    from app.database.models.video_generation_job import (
        VIDEO_JOB_FAILED,
        VIDEO_JOB_PENDING,
        VideoGenerationJob,
    )
    from app.services.data_retention.sweeper import PROMPT_REMOVED

    vg_ids = sorted({v for v in (
        str(plan.end_user_id) if plan.end_user_id is not None else None, plan.subject_id,
    ) if v})
    if vg_ids:
        vbase = (
            VideoGenerationJob.tenant_id == tenant_id,
            VideoGenerationJob.actor_id.in_(vg_ids),
            VideoGenerationJob.prompt != PROMPT_REMOVED,
        )
        if req.dry_run:
            counts["video_generation_prompts"] = int(
                db.execute(select(func.count()).select_from(VideoGenerationJob).where(*vbase)).scalar() or 0
            )
        else:
            db.execute(
                update(VideoGenerationJob)
                .where(*vbase, VideoGenerationJob.status == VIDEO_JOB_PENDING)
                .values(status=VIDEO_JOB_FAILED, error="erased: the requester's data was erased")
                .execution_options(synchronize_session=False)
            )
            res = db.execute(
                update(VideoGenerationJob)
                .where(*vbase)
                .values(prompt=PROMPT_REMOVED)
                .execution_options(synchronize_session=False)
            )
            counts["video_generation_prompts"] = int(res.rowcount or 0)
    else:
        counts["video_generation_prompts"] = 0

    # --- a2a_tasks: the messages and artifacts of the person's A2A tasks ---
    #
    # The Core Gateway records each task's caller as it resolved it: the
    # gateway user, the identity-provider subject, the person an agent acted
    # for, the API key. A task is the subject's when any of them is: the
    # whole task goes (its JSON is the conversation), with its push
    # settings (`ON DELETE CASCADE`). Before the end_users delete, which is
    # the only link to the person's personal keys.
    from app.database.models.a2a_task import A2aPushNotificationConfig, A2aTask
    from app.services.identity_detection.privacy import personal_key_refs

    person_ids = sorted({v for v in (
        str(plan.end_user_id) if plan.end_user_id is not None else None, plan.subject_id,
    ) if v})
    task_clauses = []
    if person_ids:
        task_clauses.append(A2aTask.gateway_user_id.in_(person_ids))
        task_clauses.append(A2aTask.subject_id.in_(person_ids))
    # Every subject the person's identity providers know them as (their
    # federation links), and the one the request names.
    if plan.idp_user_ids:
        task_clauses.append(A2aTask.idp_user_id.in_(plan.idp_user_ids))
    key_ids = [ref.split(":", 1)[1] for ref in personal_key_refs(db, tenant_id, plan.end_user_id)]
    if key_ids:
        task_clauses.append(A2aTask.api_key_id.in_(key_ids))
    if task_clauses:
        task_ids = select(A2aTask.id).where(A2aTask.tenant_id == tenant_id, or_(*task_clauses))
        if req.dry_run:
            counts["a2a_tasks"] = int(
                db.execute(select(func.count()).select_from(task_ids.subquery())).scalar() or 0
            )
        else:
            # Explicitly as well as by the cascade: SQLite enforces a
            # foreign key only when told to.
            db.execute(
                delete(A2aPushNotificationConfig)
                .where(A2aPushNotificationConfig.tenant_id == tenant_id,
                       A2aPushNotificationConfig.task_id.in_(task_ids))
                .execution_options(synchronize_session=False)
            )
            res = db.execute(
                delete(A2aTask)
                .where(A2aTask.tenant_id == tenant_id, or_(*task_clauses))
                .execution_options(synchronize_session=False)
            )
            counts["a2a_tasks"] = int(res.rowcount or 0)
    else:
        counts["a2a_tasks"] = 0

    # --- the person's personal keys: where they were used from ---
    #
    # Network and client sightings of the subject's personal API keys, the
    # address and network of their last use, and the networks and clients
    # named in their identity findings: where this person worked from is
    # personal data. The findings themselves stay (with "erased" in place of
    # the networks): something was found, and a human may have reviewed it.
    # Before the end_users delete, which is the only link to the keys.
    from app.services.identity_detection.privacy import erase_personal_keys

    counts.update(erase_personal_keys(db, tenant_id, plan.end_user_id, dry_run=req.dry_run))

    # --- the person: deleting the record severs every pseudonymous key ---
    if plan.end_user is not None:
        counts["end_users"] = 1
        if not req.dry_run:
            db.delete(plan.end_user)
    else:
        counts["end_users"] = 0

    event = DataErasureEvent(
        id=f"erase-{ULID()}",
        tenant_id=tenant_id,
        subject_fingerprint=plan.fingerprint,
        subject_kinds=plan.kinds,
        requested_by=requested_by,
        requested_at=datetime.now(timezone.utc),
        dry_run=req.dry_run,
        counts=counts,
    )
    db.add(event)
    db.flush()
    return event
