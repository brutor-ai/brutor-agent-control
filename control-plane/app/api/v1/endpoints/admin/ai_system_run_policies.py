# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Run policies and fact extractors of an AI System — admin API

* `GET/POST /admin/ai-systems/{id}/run-policies`, `GET/PUT/DELETE
  /admin/ai-systems/{id}/run-policies/{policy_id}`: rules over what happened
  earlier in the same run. A write is validated whole (`422
  run_policy_invalid` with every problem and its path), keeps the actions the
  policies name in the same transaction, and reaches the core within 30
  seconds (`applies_within_seconds`). The list carries each policy's
  non-pass verdicts of the last seven days.
* Every write and read carries each rule's save-time `checks` (`{code,
  severity, reason, message, field, related_policy_ids, docs_url}`): a rule
  whose check is `blocking_in_enforce` cannot be saved enabled in `enforce`
  (`422 run_policy_check_failed` with the checks). A rule with a `condition`
  is compiled by the core; a compile error is a problem of `422
  run_policy_invalid`, an unreachable core `503
  condition_evaluator_unavailable`. `POST .../run-policies/check` runs all of
  that on a draft and saves nothing; `GET .../run-policies/condition-schema`
  is what a condition can read.
* `POST /admin/ai-systems/{id}/run-policies/{policy_id}/backtest` (and `.../run-policies/backtest`
  for an unsaved draft) starts a backtest job (`202`); `GET .../run-policies/backtest-jobs/{job_id}`
  and `.../samples` read it, `DELETE` cancels it. `POST .../run-policies/propose` drafts policies
  from the observed baseline. All through the core, which does the judging; an unreadable core is
  `503 backtest_unavailable`, never "would refuse nothing". Starting and cancelling a job each
  file an admin audit record (`run_policy_backtest_start`, `run_policy_backtest_cancel`).
* `GET/POST /admin/ai-systems/{id}/fact-extractors`, `GET/PUT/DELETE
  /admin/ai-systems/{id}/fact-extractors/{extractor_id}`: the facts the core
  reads out of a trusted source's result, per action and phase.
* `POST /admin/ai-systems/{id}/fact-extractors/test`: what an extractor
  reads from a pasted result or a recorded call of the system, computed as
  the core computes it. A sensitive fact is shown as "(sensitive)".

Reads (a backtest job and its samples included) need `run_policy:read`; writes, starting or
cancelling a backtest (a job holds one of the tenant's backtest slots in the core) and a
proposal need `run_policy:manage`.
"""

from __future__ import annotations

import json
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from sqlalchemy.orm import Session

from app.api.v1.models.admin.run_policy import (
    BacktestBody,
    ConditionSchemaResponse,
    ProposeBody,
    RunPolicyCheckBody,
    RunPolicyCheckResponse,
    FactExtractorBody,
    FactExtractorListResponse,
    FactExtractorResponse,
    FactExtractorTestBody,
    FactExtractorTestResponse,
    NamedAction,
    RunPolicyBody,
    RunPolicyHits,
    RunPolicyListResponse,
    RunPolicyResponse,
)
from app.core.admin_user.dependencies import get_current_admin, require_permission
from app.core.admin_user.dependencies import resolve_tenant_id as _resolve_tenant_id
from app.core.admin_user.permissions import Permission
from app.core.logging_system import BrutorLogger
from app.core.refusal import Refusal
from app.core.sync_bridge import block_on
from app.database import get_db
from app.database.models.agent_card import AgentCard
from app.database.models.agent_skill import AgentSkill
from app.database.models.mcp_server import MCPServer
from app.database.models.mcp_server_tool_fact_trust import MCPServerToolFactTrust
from app.database.models.proxy_log import ProxyLog
from app.database.models.resource_group import GroupType, ResourceGroup
from app.database.models.run_event_fact import RunEventFact
from app.services import admin_audit
from app.services import run_fact_extractors as extractors_service
from app.services import run_policies as policies_service
from app.services import run_policy_core_client as core_client
from app.services.cache_invalidation import INVALIDATION_RUN_POLICY, invalidate_proxy_cache
from app.services.run_fact_extraction import (
    SOURCE_A2A,
    SOURCE_HOST,
    SOURCE_MCP,
    SOURCE_SKILL,
    NotJson,
    Trust,
    extract,
)
from app.services.run_policies import RunPolicyRefusal


def _refuse(refusal: RunPolicyRefusal) -> Refusal:
    return Refusal(refusal.status, refusal.code, refusal.message, problems=refusal.problems, **refusal.extra)


def _with_checks(db: Session, system: ResourceGroup, rows: list, *, only: Optional[str] = None) -> None:
    """Put each rule's current checks on it (`rows` are every rule of the
    system), and keep the Assurance Inbox items of an active system's
    blocked enforce rules in step (`only`: the one rule read)."""
    from app.services import run_policy_check_findings, run_policy_checks

    results, refs = run_policy_checks.reads_by_policy(db, system, rows)
    for row in rows:
        row.checks = results.get(row.id, [])
        row.references = refs.get(row.id, {})
    shown = {k: v for k, v in results.items() if only is None or k == only}
    run_policy_check_findings.sync(db, system, [run_policy_checks.policy_row(r) for r in rows], shown,
                                   complete=only is None)
    db.commit()


def _sync_written(db: Session, system: ResourceGroup, row) -> None:
    """After a write of an active system's rule: its Inbox items."""
    from app.services import run_policy_check_findings, run_policy_checks

    if row is None:
        return
    run_policy_check_findings.sync(db, system, [run_policy_checks.policy_row(row)],
                                   {row.id: list(getattr(row, "checks", None) or [])}, complete=False)


def _load_system(db: Session, tenant_id: str, ai_system_id: str) -> ResourceGroup:
    system = (
        db.query(ResourceGroup)
        .filter(ResourceGroup.id == ai_system_id, ResourceGroup.tenant_id == tenant_id)
        .first()
    )
    if system is None or system.group_type != GroupType.AI_SYSTEM:
        raise HTTPException(status_code=404, detail=f"AI System {ai_system_id!r} not found")
    return system


def _core_refusal(error: core_client.RunPolicyCoreError) -> Refusal:
    """What the core's answer means to the console: its own refusals pass
    through (bounded), a busy core is `429` with `Retry-After`, an unreadable
    one is `503` (never "would refuse nothing")."""
    if isinstance(error, core_client.RunPolicyCoreRefused):
        context = {k: v for k, v in error.detail.items() if k not in ("code", "message", "error", "detail")}
        message = error.detail.get("message")
        return Refusal(422, error.code, message if isinstance(message, str) and message.strip()
                       else "The run policy service refused the request.", **context)
    if isinstance(error, core_client.RunPolicyCoreBusy):
        return Refusal(429, "backtest_busy", "The backtest service is busy: try again shortly.",
                       headers={"Retry-After": str(error.retry_after)}, retry_after_seconds=error.retry_after)
    if isinstance(error, core_client.BacktestJobNotFound):
        return Refusal(404, core_client.JOB_NOT_FOUND, "No such backtest job for this AI System.")
    if isinstance(error, core_client.BacktestNotFinished):
        return Refusal(409, core_client.JOB_NOT_FINISHED, "The backtest has not succeeded yet: it has no samples.")
    if isinstance(error, core_client.RunPolicyCoreUnavailable):
        return Refusal(503, error.code, "The run policy service could not answer: nothing is known about the "
                                        "policy's effect; try again.")
    raise error


def _draft_for_backtest(db: Session, tenant_id: str, system_id: str, rule: Any, *,
                        path_id: Optional[str]) -> Dict[str, Any]:
    """The definition a backtest runs, validated as at save (nothing is stored)."""
    ctx = policies_service._context(db, tenant_id, system_id, path_id=path_id,
                                    excluding=(rule.get("id") if isinstance(rule, dict) else None), rule=rule)
    stored, _warnings = policies_service.validate_rule_with_warnings(rule, ctx)
    return stored


def _policy_response(row, hits: Optional[Dict[str, int]] = None, *, written: bool = False) -> RunPolicyResponse:
    data = row.to_dict()
    return RunPolicyResponse(
        **data,
        hits_7d=RunPolicyHits(**(hits or policies_service.EMPTY_HITS)),
        applies_within_seconds=policies_service.APPLIES_WITHIN_SECONDS if written else None,
    )


def _extractor_response(row, *, written: bool = False) -> FactExtractorResponse:
    return FactExtractorResponse(
        **row.to_dict(),
        applies_within_seconds=policies_service.APPLIES_WITHIN_SECONDS if written else None,
    )


# --- the test panel ----------------------------------------------------------


#: The action prefix of a host tool (Enterprise, runtime hooks): accepted
#: only where its family is registered (`run_fact_extractors.validate_extractor`).
_HOST_PREFIX = "host:"


def _source_of(action: str) -> str:
    if action.startswith("mcp:"):
        return SOURCE_MCP
    if action.startswith("skill:"):
        return SOURCE_SKILL
    if action.startswith(_HOST_PREFIX):
        return SOURCE_HOST
    return SOURCE_A2A


def _registered_trust(db: Session, tenant_id: str, system_id: str, action: str) -> Trust:
    """A registered family's source (a host tool), as the extension that
    registered it says the AI System declares it now: the first boolean any
    `run_policy.fact_source_trust` hook answers; untrusted when none does."""
    from app.composition.hooks import HOOKS, RUN_POLICY_FACT_SOURCE_TRUST

    for hook in HOOKS.all(RUN_POLICY_FACT_SOURCE_TRUST):
        answer = hook(db=db, tenant_id=tenant_id, ai_system_id=system_id, action=action)
        if isinstance(answer, bool):
            return Trust(flag=answer)
    return Trust(flag=False)


def _current_trust(db: Session, tenant_id: str, system_id: str, action: str) -> Trust:
    """The source's trust as the core would judge a call now."""
    kind = _source_of(action)
    if kind == SOURCE_HOST:
        return _registered_trust(db, tenant_id, system_id, action)
    rest = action.split(":", 1)[1]
    if kind == SOURCE_MCP:
        server_name, _, tool = rest.partition("/")
        server = db.query(MCPServer).filter(MCPServer.tenant_id == tenant_id, MCPServer.name == server_name).first()
        if server is None:
            return Trust(flag=False)
        override = (
            db.query(MCPServerToolFactTrust)
            .filter(
                MCPServerToolFactTrust.tenant_id == tenant_id,
                MCPServerToolFactTrust.mcp_server_id == server.id,
                MCPServerToolFactTrust.tool_name == tool,
            )
            .first()
        )
        return Trust(flag=bool(server.trusted_fact_source), tool_override=None if override is None else override.trusted)
    model = AgentSkill if kind == SOURCE_SKILL else AgentCard
    row = db.query(model).filter(model.tenant_id == tenant_id, model.name == rest).first()
    return Trust(flag=bool(row is not None and row.trusted_fact_source))


def _recorded_result(db: Session, tenant_id: str, system_id: str, proxy_log_id: str, action: str) -> Any:
    """The result of a recorded call of the system, as the gateway relayed it,
    when its preview holds it whole."""
    from app.services.compliance.sealing_hooks import nearest_ai_system

    log = db.query(ProxyLog).filter(ProxyLog.tenant_id == tenant_id, ProxyLog.id == proxy_log_id).first()
    recorded_for = None
    if log is not None:
        event = (
            db.query(RunEventFact.ai_system_id)
            .filter(RunEventFact.tenant_id == tenant_id, RunEventFact.proxy_log_id == proxy_log_id)
            .first()
        )
        recorded_for = event[0] if event is not None else nearest_ai_system(db, tenant_id, log.resource_group_id)
    if recorded_for != system_id:
        raise HTTPException(status_code=404, detail=f"Call {proxy_log_id!r} of this AI System not found")
    if _source_of(action) == SOURCE_HOST:
        # The gateway never saw a host tool's result: its host reported it.
        raise Refusal(422, "recorded_result_incomplete",
                      "A host tool's result is what its host reported, not a call the gateway relayed; paste the result.")
    preview = log.response_body_preview
    if not preview:
        raise Refusal(422, "recorded_result_incomplete", "The call's recorded response is empty or was erased.")
    try:
        body = json.loads(preview)
    except ValueError:
        raise Refusal(
            422, "recorded_result_incomplete",
            "The call's recorded response is not complete JSON (it may have been truncated); paste the result instead.",
        )
    kind = _source_of(action)
    if kind == SOURCE_SKILL and isinstance(body, dict) and "output" not in body and "result" in body:
        body = {"output": body.get("result"), "status": body.get("status")}
    return body


def create_ai_system_run_policies_router(logger: BrutorLogger) -> APIRouter:
    router = APIRouter(tags=["AI System Run Policies"])

    # -- run policies ------------------------------------------------------

    @router.get(
        "/admin/ai-systems/{ai_system_id}/run-policies",
        response_model=RunPolicyListResponse,
        summary="The AI System's run policies, their recent verdicts and the actions they name",
    )
    def list_run_policies(
        ai_system_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_READ)),
    ) -> RunPolicyListResponse:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        system = _load_system(db, resolved, ai_system_id)
        hits = policies_service.hits_7d(db, resolved, ai_system_id)
        rows = policies_service.list_policies(db, resolved, ai_system_id)
        _with_checks(db, system, rows)
        return RunPolicyListResponse(
            ai_system_id=ai_system_id,
            policies=[_policy_response(r, hits.get(r.id)) for r in rows],
            named_actions=[NamedAction(**n) for n in policies_service.named_actions(db, resolved, ai_system_id)],
            max_policies=policies_service.POLICIES_PER_SYSTEM,
        )

    @router.post(
        "/admin/ai-systems/{ai_system_id}/run-policies/check",
        response_model=RunPolicyCheckResponse,
        summary="Check a draft run policy without saving it",
        description=(
            "Validates the draft as a save would, compiles its conditions in the core and runs the save-time "
            "checks against the AI System's other rules. Saves nothing. `save` says what a save would do. "
            "503 `condition_evaluator_unavailable` when the draft has a condition and the core cannot be reached."
        ),
    )
    def check_run_policy(
        ai_system_id: str,
        payload: RunPolicyCheckBody,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_READ)),
    ) -> RunPolicyCheckResponse:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        _load_system(db, resolved, ai_system_id)
        try:
            result = policies_service.dry_run(db, resolved, ai_system_id, payload.definition,
                                              enabled=payload.enabled)
        except RunPolicyRefusal as refusal:
            raise _refuse(refusal) from None
        finally:
            db.rollback()
        return RunPolicyCheckResponse(**result)

    @router.get(
        "/admin/ai-systems/{ai_system_id}/run-policies/condition-schema",
        response_model=ConditionSchemaResponse,
        summary="What a run-policy condition can read",
        description=(
            "The core's condition profiles (variables, members, functions, limits) and, for this AI System, "
            "the actions its rules can name, with the facts their extractors declare and their known argument "
            "schemas. 503 `condition_evaluator_unavailable` when the core cannot be reached."
        ),
    )
    def get_condition_schema(
        ai_system_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_READ)),
    ) -> ConditionSchemaResponse:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        system = _load_system(db, resolved, ai_system_id)
        try:
            return ConditionSchemaResponse(**policies_service.condition_schema(db, system))
        except RunPolicyRefusal as refusal:
            raise _refuse(refusal) from None

    # -- backtest jobs and proposals --------------------------------------
    # Declared before the `{policy_id}` routes; none of them clash (a policy id is one segment).

    def _start(request: Request, db: Session, admin: Any, admin_type: Any, tenant_id: str, ai_system_id: str,
               payload: BacktestBody, *, policy_id: Optional[str]) -> core_client.BacktestJob:
        definition: Any = payload.definition
        if policy_id is not None:
            row = policies_service.get_policy(db, tenant_id, ai_system_id, policy_id)
            if row is None:
                raise Refusal(404, policies_service.CODE_NOT_FOUND, f"Run policy {policy_id!r} not found.")
            if definition is None:
                definition = {**policies_service.rule_of(row)}
        elif definition is None:
            raise Refusal(422, "backtest_definition_required", "An unsaved draft is backtested with its `definition`.")
        try:
            stored = _draft_for_backtest(db, tenant_id, ai_system_id, definition, path_id=policy_id)
            job = core_client.start_backtest(tenant_id, ai_system_id, stored, window_days=payload.window_days,
                                             policy_id=policy_id)
        except RunPolicyRefusal as refusal:
            raise _refuse(refusal) from None
        except core_client.RunPolicyCoreError as error:
            raise _core_refusal(error) from None
        # The job is state in the core (it holds one of the tenant's backtest
        # slots): its record is committed now, and a job whose record cannot
        # be is cancelled again, so no job runs that the trail does not show.
        try:
            admin_audit.record(request, db, admin, admin_type, action="run_policy_backtest_start",
                               resource_type="run_policy_backtest_job", resource_id=f"{ai_system_id}/{job.job_id}",
                               tenant_id=tenant_id, after=core_client.job_audit_state(job),
                               details={"draft": policy_id is None, "definition": dict(stored)})
            db.commit()
        except BaseException:
            db.rollback()
            try:
                core_client.cancel_backtest(tenant_id, job.job_id, ai_system_id=ai_system_id)
            except Exception:  # noqa: BLE001 - the start's own failure is what the caller sees
                logger.error(f"backtest job {job.job_id} of {ai_system_id} started without its audit record and "
                             "could not be cancelled")
            raise
        return job

    @router.post(
        "/admin/ai-systems/{ai_system_id}/run-policies/backtest",
        response_model=core_client.BacktestJob,
        status_code=202,
        summary="Backtest an unsaved run policy draft",
        description=(
            "Starts a job that replays the AI System's runs of the last `window_days` through the draft and "
            "reports what it would have refused. Poll the job; a draft is validated as at save (422)."
        ),
    )
    def backtest_draft(
        request: Request,
        ai_system_id: str,
        payload: BacktestBody,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_MANAGE)),
    ) -> core_client.BacktestJob:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        _load_system(db, resolved, ai_system_id)
        return _start(request, db, admin, admin_type, resolved, ai_system_id, payload, policy_id=None)

    @router.post(
        "/admin/ai-systems/{ai_system_id}/run-policies/propose",
        response_model=core_client.Proposal,
        summary="Propose run policies from the baseline",
        description=(
            "Drafts policies from what the system usually does (`tool_call_count`, `tool_mix`) or an envelope "
            "ceiling (`cost_per_run`), each with its backtest already run. Nothing is saved. 422 `not_enough_runs` "
            "under 50 runs in the window."
        ),
    )
    def propose_policies(
        ai_system_id: str,
        payload: ProposeBody,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_MANAGE)),
    ) -> core_client.Proposal:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        _load_system(db, resolved, ai_system_id)
        try:
            return core_client.propose(resolved, ai_system_id, metric_key=payload.metric_key,
                                       window_days=payload.window_days, margin=payload.margin)
        except core_client.RunPolicyCoreError as error:
            raise _core_refusal(error) from None

    @router.post(
        "/admin/ai-systems/{ai_system_id}/run-policies/{policy_id}/backtest",
        response_model=core_client.BacktestJob,
        status_code=202,
        summary="Backtest a run policy",
        description=(
            "Starts a job over the last `window_days` for the stored policy, or for `definition` in its place "
            "(the draft's id must be the policy's). Poll the job."
        ),
    )
    def backtest_policy(
        request: Request,
        ai_system_id: str,
        policy_id: str,
        payload: BacktestBody,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_MANAGE)),
    ) -> core_client.BacktestJob:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        _load_system(db, resolved, ai_system_id)
        return _start(request, db, admin, admin_type, resolved, ai_system_id, payload, policy_id=policy_id)

    @router.get(
        "/admin/ai-systems/{ai_system_id}/run-policies/backtest-jobs/{job_id}",
        response_model=core_client.BacktestJob,
        summary="A backtest job",
        description="State, progress and, once it succeeded, the result. 404 for a job of another AI System.",
    )
    def get_backtest_job(
        ai_system_id: str,
        job_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_READ)),
    ) -> core_client.BacktestJob:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        _load_system(db, resolved, ai_system_id)
        try:
            return core_client.get_backtest(resolved, job_id, ai_system_id=ai_system_id)
        except ValueError:
            raise Refusal(404, core_client.JOB_NOT_FOUND, "No such backtest job for this AI System.") from None
        except core_client.RunPolicyCoreError as error:
            raise _core_refusal(error) from None

    @router.get(
        "/admin/ai-systems/{ai_system_id}/run-policies/backtest-jobs/{job_id}/samples",
        response_model=core_client.BacktestSamplesPage,
        summary="Every step a backtest would have refused",
        description="One page, newest run first then by step; `next` is the cursor of the next page. 409 until the job succeeded.",
    )
    def get_backtest_samples(
        ai_system_id: str,
        job_id: str,
        after: Optional[str] = Query(None, max_length=256),
        limit: int = Query(core_client.SAMPLES_PAGE_DEFAULT, ge=1, le=core_client.SAMPLES_PAGE_MAX),
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_READ)),
    ) -> core_client.BacktestSamplesPage:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        _load_system(db, resolved, ai_system_id)
        try:
            return core_client.backtest_samples(resolved, job_id, ai_system_id=ai_system_id, after=after, limit=limit)
        except ValueError:
            raise Refusal(404, core_client.JOB_NOT_FOUND, "No such backtest job for this AI System.") from None
        except core_client.RunPolicyCoreError as error:
            raise _core_refusal(error) from None

    @router.delete(
        "/admin/ai-systems/{ai_system_id}/run-policies/backtest-jobs/{job_id}",
        response_model=core_client.BacktestJob,
        summary="Cancel a backtest job",
        description="A queued or running job becomes `cancelled`; a finished one is returned unchanged.",
    )
    def cancel_backtest_job(
        request: Request,
        ai_system_id: str,
        job_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_MANAGE)),
    ) -> core_client.BacktestJob:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        _load_system(db, resolved, ai_system_id)
        try:
            cancelled = core_client.cancel_backtest(resolved, job_id, ai_system_id=ai_system_id)
        except ValueError:
            raise Refusal(404, core_client.JOB_NOT_FOUND, "No such backtest job for this AI System.") from None
        except core_client.RunPolicyCoreError as error:
            raise _core_refusal(error) from None
        admin_audit.record(request, db, admin, admin_type, action="run_policy_backtest_cancel",
                           resource_type="run_policy_backtest_job", resource_id=f"{ai_system_id}/{job_id}",
                           tenant_id=resolved, before=core_client.job_audit_state(cancelled.before),
                           after=core_client.job_audit_state(cancelled.after))
        return cancelled.after

    @router.post(
        "/admin/ai-systems/{ai_system_id}/run-policies",
        response_model=RunPolicyResponse,
        status_code=201,
        summary="Create a run policy",
        description=(
            "`mode` defaults to `audit`: watch what the policy would refuse before enforcing it. "
            "422 `run_policy_invalid` lists every problem with its path; 409 `run_policy_exists`."
        ),
    )
    def create_run_policy(
        request: Request,
        ai_system_id: str,
        payload: RunPolicyBody,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_MANAGE)),
    ) -> RunPolicyResponse:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        system = _load_system(db, resolved, ai_system_id)
        try:
            row = policies_service.create_policy(db, resolved, ai_system_id, payload.rule(), enabled=payload.enabled)
        except RunPolicyRefusal as refusal:
            raise _refuse(refusal) from None
        _sync_written(db, system, row)
        admin_audit.record(request, db, admin, admin_type, action="run_policy_create", resource_type="run_policy",
                           resource_id=f"{ai_system_id}/{row.id}", after=row)
        block_on(invalidate_proxy_cache(request, INVALIDATION_RUN_POLICY, resolved, ai_system_id, "create"))
        logger.info(f"run policy {row.id} created on {ai_system_id}: {row.kind} {row.effect} {row.mode}")
        return _policy_response(row, written=True)

    @router.get(
        "/admin/ai-systems/{ai_system_id}/run-policies/{policy_id}",
        response_model=RunPolicyResponse,
        summary="One run policy",
    )
    def get_run_policy(
        ai_system_id: str,
        policy_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_READ)),
    ) -> RunPolicyResponse:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        system = _load_system(db, resolved, ai_system_id)
        rows = policies_service.list_policies(db, resolved, ai_system_id)
        row = next((r for r in rows if r.id == policy_id), None)
        if row is None:
            raise Refusal(404, policies_service.CODE_NOT_FOUND, f"Run policy {policy_id!r} not found.")
        _with_checks(db, system, rows, only=policy_id)
        return _policy_response(row, policies_service.hits_7d(db, resolved, ai_system_id).get(row.id))

    @router.put(
        "/admin/ai-systems/{ai_system_id}/run-policies/{policy_id}",
        response_model=RunPolicyResponse,
        summary="Replace a run policy",
        description="Full replace; the body's `id` must equal the path. `version` moves when the rule changes.",
    )
    def put_run_policy(
        request: Request,
        ai_system_id: str,
        policy_id: str,
        payload: RunPolicyBody,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_MANAGE)),
    ) -> RunPolicyResponse:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        system = _load_system(db, resolved, ai_system_id)
        before = admin_audit.snapshot(policies_service.get_policy(db, resolved, ai_system_id, policy_id))
        try:
            row = policies_service.update_policy(db, resolved, ai_system_id, policy_id, payload.rule(),
                                                 enabled=payload.enabled)
        except RunPolicyRefusal as refusal:
            raise _refuse(refusal) from None
        _sync_written(db, system, row)
        admin_audit.record(request, db, admin, admin_type, action="run_policy_update", resource_type="run_policy",
                           resource_id=f"{ai_system_id}/{row.id}", before=before, after=row)
        block_on(invalidate_proxy_cache(request, INVALIDATION_RUN_POLICY, resolved, ai_system_id, "update"))
        return _policy_response(row, policies_service.hits_7d(db, resolved, ai_system_id).get(row.id), written=True)

    @router.delete(
        "/admin/ai-systems/{ai_system_id}/run-policies/{policy_id}",
        status_code=204,
        summary="Delete a run policy",
    )
    def delete_run_policy(
        request: Request,
        ai_system_id: str,
        policy_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_MANAGE)),
    ) -> Response:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        _load_system(db, resolved, ai_system_id)
        before = admin_audit.snapshot(policies_service.get_policy(db, resolved, ai_system_id, policy_id))
        try:
            policies_service.delete_policy(db, resolved, ai_system_id, policy_id)
        except RunPolicyRefusal as refusal:
            raise _refuse(refusal) from None
        admin_audit.record(request, db, admin, admin_type, action="run_policy_delete", resource_type="run_policy",
                           resource_id=f"{ai_system_id}/{policy_id}", before=before)
        block_on(invalidate_proxy_cache(request, INVALIDATION_RUN_POLICY, resolved, ai_system_id, "delete"))
        return Response(status_code=204)

    # -- fact extractors ---------------------------------------------------

    @router.get(
        "/admin/ai-systems/{ai_system_id}/fact-extractors",
        response_model=FactExtractorListResponse,
        summary="The AI System's fact extractors",
    )
    def list_fact_extractors(
        ai_system_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_READ)),
    ) -> FactExtractorListResponse:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        _load_system(db, resolved, ai_system_id)
        return FactExtractorListResponse(
            ai_system_id=ai_system_id,
            extractors=[_extractor_response(r) for r in extractors_service.list_extractors(db, resolved, ai_system_id)],
            max_extractors=extractors_service.EXTRACTORS_PER_SYSTEM,
        )

    @router.post(
        "/admin/ai-systems/{ai_system_id}/fact-extractors/test",
        response_model=FactExtractorTestResponse,
        summary="Try a fact extractor on a pasted result or a recorded call",
        description=(
            "Body `{extractor, result}` or `{extractor, proxy_log_id}`. A recorded call's response must be "
            "complete JSON (else 422 `recorded_result_incomplete`). Sensitive facts are shown as \"(sensitive)\"."
        ),
    )
    def test_fact_extractor(
        ai_system_id: str,
        payload: FactExtractorTestBody,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_READ)),
    ) -> FactExtractorTestResponse:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        _load_system(db, resolved, ai_system_id)
        try:
            extractor = extractors_service.validate_extractor(
                payload.extractor, [], extractors_service.registered_fact_sources())
        except RunPolicyRefusal as refusal:
            raise _refuse(refusal) from None
        given = "result" in payload.model_fields_set
        if given == (payload.proxy_log_id is not None):
            raise Refusal(422, "fact_extractor_test_invalid", "Send exactly one of result and proxy_log_id.")
        if given:
            result = payload.result
            if isinstance(result, str):
                try:
                    result = json.loads(result)
                except ValueError:
                    result = NotJson()
        else:
            result = _recorded_result(db, resolved, ai_system_id, payload.proxy_log_id, extractor["action"])
        trust = _current_trust(db, resolved, ai_system_id, extractor["action"])
        if payload.trusted is not None:
            trust = Trust(flag=payload.trusted)
        kind = _source_of(extractor["action"])
        got = extract(kind, extractor, trust, result, extractor["phase"], key=None)
        return FactExtractorTestResponse(
            facts=got.facts, absent=got.absent, facts_state=got.facts_state, source_trusted=trust.trusted(kind),
        )

    @router.post(
        "/admin/ai-systems/{ai_system_id}/fact-extractors",
        response_model=FactExtractorResponse,
        status_code=201,
        summary="Create a fact extractor",
        description="422 `fact_extractor_invalid` or `fact_source_unsupported`; 409 `fact_extractor_exists`.",
    )
    def create_fact_extractor(
        request: Request,
        ai_system_id: str,
        payload: FactExtractorBody,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_MANAGE)),
    ) -> FactExtractorResponse:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        _load_system(db, resolved, ai_system_id)
        try:
            row = extractors_service.create_extractor(db, resolved, ai_system_id, payload.extractor())
        except RunPolicyRefusal as refusal:
            raise _refuse(refusal) from None
        admin_audit.record(request, db, admin, admin_type, action="fact_extractor_create",
                           resource_type="fact_extractor", resource_id=row.id, after=row)
        block_on(invalidate_proxy_cache(request, INVALIDATION_RUN_POLICY, resolved, ai_system_id, "create"))
        return _extractor_response(row, written=True)

    @router.get(
        "/admin/ai-systems/{ai_system_id}/fact-extractors/{extractor_id}",
        response_model=FactExtractorResponse,
        summary="One fact extractor",
    )
    def get_fact_extractor(
        ai_system_id: str,
        extractor_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_READ)),
    ) -> FactExtractorResponse:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        _load_system(db, resolved, ai_system_id)
        row = extractors_service.get_extractor(db, resolved, ai_system_id, extractor_id)
        if row is None:
            raise Refusal(404, extractors_service.CODE_NOT_FOUND, f"Fact extractor {extractor_id!r} not found.")
        return _extractor_response(row)

    @router.put(
        "/admin/ai-systems/{ai_system_id}/fact-extractors/{extractor_id}",
        response_model=FactExtractorResponse,
        summary="Replace a fact extractor",
    )
    def put_fact_extractor(
        request: Request,
        ai_system_id: str,
        extractor_id: str,
        payload: FactExtractorBody,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_MANAGE)),
    ) -> FactExtractorResponse:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        _load_system(db, resolved, ai_system_id)
        before = admin_audit.snapshot(extractors_service.get_extractor(db, resolved, ai_system_id, extractor_id))
        try:
            row = extractors_service.update_extractor(db, resolved, ai_system_id, extractor_id, payload.extractor())
        except RunPolicyRefusal as refusal:
            raise _refuse(refusal) from None
        admin_audit.record(request, db, admin, admin_type, action="fact_extractor_update",
                           resource_type="fact_extractor", resource_id=row.id, before=before, after=row)
        block_on(invalidate_proxy_cache(request, INVALIDATION_RUN_POLICY, resolved, ai_system_id, "update"))
        return _extractor_response(row, written=True)

    @router.delete(
        "/admin/ai-systems/{ai_system_id}/fact-extractors/{extractor_id}",
        status_code=204,
        summary="Delete a fact extractor",
    )
    def delete_fact_extractor(
        request: Request,
        ai_system_id: str,
        extractor_id: str,
        tenant_id: Optional[str] = Query(None),
        db: Session = Depends(get_db),
        admin_and_type: tuple = Depends(get_current_admin),
        _perm=Depends(require_permission(Permission.RUN_POLICY_MANAGE)),
    ) -> Response:
        admin, admin_type = admin_and_type
        resolved = _resolve_tenant_id(admin, admin_type, tenant_id)
        _load_system(db, resolved, ai_system_id)
        before = admin_audit.snapshot(extractors_service.get_extractor(db, resolved, ai_system_id, extractor_id))
        try:
            extractors_service.delete_extractor(db, resolved, ai_system_id, extractor_id)
        except RunPolicyRefusal as refusal:
            raise _refuse(refusal) from None
        admin_audit.record(request, db, admin, admin_type, action="fact_extractor_delete",
                           resource_type="fact_extractor", resource_id=extractor_id, before=before)
        block_on(invalidate_proxy_cache(request, INVALIDATION_RUN_POLICY, resolved, ai_system_id, "delete"))
        return Response(status_code=204)

    return router


__all__ = ["create_ai_system_run_policies_router"]
