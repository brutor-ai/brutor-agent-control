# Copyright 2026 Brutor AI Ltd.
# SPDX-License-Identifier: Apache-2.0

"""
# Client for the core's run-policy assurance routes

One engine: the Core Gateway judges a run policy over recorded runs (a
backtest) and drafts policies from what an AI System usually does (a
proposal). This module only transports, with the service key and the
tenant, as the check evaluator's client does.

## Backtests are jobs

A backtest can read every run of a 30-day window, so it does not answer in
one request. The core runs it as a job and pages through the window's runs;
the client starts the job, reads its state and progress, pages through every
refused step it found (not only the summary's twenty), and can cancel it:

| Call | Core route |
|---|---|
| `start_backtest` | `POST /v1/assurance/run-policies/backtest-jobs` → `202` the job |
| `get_backtest` | `GET /v1/assurance/run-policies/backtest-jobs/{job_id}` |
| `backtest_samples` | `GET /v1/assurance/run-policies/backtest-jobs/{job_id}/samples?after=&limit=` |
| `cancel_backtest` | `DELETE /v1/assurance/run-policies/backtest-jobs/{job_id}` |
| `propose` | `POST /v1/assurance/run-policies/propose` (drafts with their backtests) |

A job belongs to its tenant (the core answers `404` to any other) and to
its AI System: the client reads a job before it pages or cancels it, and a
job of another AI System is "not found", never another system's result.

## Fail closed

A backtest that says "would refuse nothing" because the core could not be
read is worse than no backtest. So every answer is read through its schema
and its counts are checked against each other (the refusals by reason add
up to the refused steps, no count of runs exceeds its steps or the runs
evaluated, ...). An unreachable core, a `5xx`, an unexpected status, a body
that is not the schema, or counts that contradict each other raise
`RunPolicyCoreUnavailable` (`backtest_unavailable` / `propose_unavailable`),
which a route answers with `503`. The core's own refusals pass through:
`422` with its coded detail (`not_enough_runs`, `metric_not_proposable`, a
definition's problems) as `RunPolicyCoreRefused`, and `429` with a bounded
`Retry-After` as `RunPolicyCoreBusy`.

Nothing here raises the service key or a body of the core's into an error
message: messages name the status only.
"""

from __future__ import annotations

import json
import logging
import math
import re
from typing import Annotated, Any, Dict, List, Literal, Mapping, NamedTuple, Optional, Union
from urllib.parse import quote

import httpx
from pydantic import ConfigDict, Field, StrictBool, StrictFloat, StrictInt, StrictStr, ValidationError
from app.core.model_base import BrutorModel

from app.constants.proxy import gateway_service_api_key, proxy_internal_url
from app.services.tenant import share
from app.services.first_party_http import first_party_request

logger = logging.getLogger(__name__)

# ── bounds (the core applies the same; the client refuses before sending) ──

BACKTEST_MIN_WINDOW_DAYS = 1
BACKTEST_MAX_WINDOW_DAYS = 30
#: The summary of a backtest carries at most this many samples, one per
#: reason first; every refused step is read through `backtest_samples`.
BACKTEST_SUMMARY_SAMPLES = 20
SAMPLES_PAGE_MAX = 500
SAMPLES_PAGE_DEFAULT = 100

PROPOSE_MIN_WINDOW_DAYS = 7
PROPOSE_MAX_WINDOW_DAYS = 30
PROPOSE_DEFAULT_WINDOW_DAYS = 14
PROPOSE_DEFAULT_MARGIN = 0.2
PROPOSE_MIN_RUNS = 50
PROPOSE_MAX_DRAFTS = 5
#: The run-policy kind a proposal drafts for each baseline metric; the cost
#: metric drafts an envelope ceiling instead (`ENVELOPE_DRAFT_METRIC`).
PROPOSE_DRAFT_KINDS = {"tool_call_count": "at_most", "tool_mix": "exclusive"}
ENVELOPE_DRAFT_METRIC = "cost_per_run"
ENVELOPE_DRAFT_TERM = "max_cost_per_run"

RETRY_AFTER_DEFAULT_SECONDS = 5
RETRY_AFTER_MAX_SECONDS = 300

# ── timeouts (seconds) ──
#: Starting a job validates the definition and queues it.
START_TIMEOUT_SECONDS = 15.0
#: A job's state, a page of samples, a cancel.
READ_TIMEOUT_SECONDS = 10.0
#: A proposal counts the window's runs and backtests each draft.
PROPOSE_TIMEOUT_SECONDS = 120.0

MAX_DETAIL_CHARS = 300
#: A refusal's detail is passed on to the console; bounded.
MAX_REFUSAL_DETAIL_BYTES = 8192

BACKTEST_UNAVAILABLE = "backtest_unavailable"
PROPOSE_UNAVAILABLE = "propose_unavailable"
JOB_NOT_FOUND = "backtest_job_not_found"
JOB_NOT_FINISHED = "backtest_not_finished"

_PREFIX = "/v1/assurance/run-policies"
_JOB_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_CURSOR = re.compile(r"^[A-Za-z0-9_-]{1,256}$")
_METRIC_KEY = re.compile(r"^[a-z0-9_]{1,64}$")
_CODE = re.compile(r"^[a-z0-9_:/.-]{1,128}$")
_REASON = re.compile(r"^[a-z_]{1,32}$")


# ── errors ─────────────────────────────────────────────────────────────────


class RunPolicyCoreError(Exception):
    """Base of every error of this module."""


class RunPolicyCoreUnavailable(RunPolicyCoreError):
    """The core could not be read, or its answer could not be trusted. A
    route answers `503 {"detail": {"code": <code>}}`."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(_bounded(message))
        self.code = code


class RunPolicyCoreRefused(RunPolicyCoreError):
    """The core refused the request (`422`): `detail` is its coded detail,
    bounded, for the route to pass on."""

    def __init__(self, detail: Dict[str, Any]) -> None:
        super().__init__(f"the core refused the request: {detail.get('code')}")
        self.detail = detail
        self.code: str = detail["code"]


class RunPolicyCoreBusy(RunPolicyCoreError):
    """The core runs as many backtests as it allows (`429`); retry after
    `retry_after` seconds."""

    def __init__(self, retry_after: int) -> None:
        super().__init__(f"the core is busy; retry after {retry_after} s")
        self.retry_after = retry_after


class BacktestJobNotFound(RunPolicyCoreError):
    """No such job for this tenant and AI System."""


class BacktestNotFinished(RunPolicyCoreError):
    """The job has no result yet (queued, running, failed or cancelled)."""


# ── the answers, read through their schema ────────────────────────────────

Count = Annotated[StrictInt, Field(ge=0)]
Number = Union[StrictInt, StrictFloat]


class _Model(BrutorModel):
    # Undeclared members are dropped; declared ones are required unless a
    # default says otherwise, and typed strictly ("14" is not a count).
    model_config = ConfigDict(extra="ignore")

    def to_dict(self) -> Dict[str, Any]:
        return self.model_dump(mode="json")


class StepRunCount(_Model):
    steps: Count
    runs: Count


class BacktestSample(_Model):
    root_task_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    seq: Annotated[StrictInt, Field(ge=1)]
    action: Annotated[StrictStr, Field(min_length=1, max_length=512)]
    reason: Annotated[StrictStr, Field(pattern=_REASON.pattern)]
    relied_on_seqs: Annotated[List[Annotated[StrictInt, Field(ge=1)]], Field(max_length=64)]
    requested_at: Annotated[StrictStr, Field(min_length=1, max_length=64)]


class BacktestResult(_Model):
    """What a backtest found: the counts of the steps the policy would have
    refused, held or warned on, those refused that were allowed live, the
    refusals by reason, and up to twenty samples, one per reason first."""

    ok: Literal[True]
    policy_id: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    window_days: Annotated[StrictInt, Field(ge=BACKTEST_MIN_WINDOW_DAYS, le=BACKTEST_MAX_WINDOW_DAYS)]
    evaluated_runs: Count
    evaluated_steps: Count
    max_runs: Annotated[StrictInt, Field(ge=1)]
    truncated: StrictBool
    would_refuse: StepRunCount
    would_hold: StepRunCount
    would_warn: StepRunCount
    newly_refused: StepRunCount
    by_reason: Dict[Annotated[StrictStr, Field(pattern=_REASON.pattern)], Count]
    unreadable_runs: Count
    # Steps whose retained request body is erased or gone: seen, never judged,
    # never "would pass" (a retained body that is gone is not a pass).
    unreadable_steps: Count
    samples: Annotated[List[BacktestSample], Field(max_length=BACKTEST_SUMMARY_SAMPLES)]


class BacktestProgress(_Model):
    runs_done: Count
    runs_total: Optional[Count]


class BacktestJobError(_Model):
    code: Annotated[StrictStr, Field(pattern=_CODE.pattern)]
    detail: Annotated[StrictStr, Field(max_length=1000)]


JobState = Literal["queued", "running", "succeeded", "failed", "cancelled"]


class BacktestJob(_Model):
    job_id: Annotated[StrictStr, Field(pattern=_JOB_ID.pattern)]
    ai_system_id: Annotated[StrictStr, Field(min_length=1, max_length=255)]
    policy_id: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    window_days: Annotated[StrictInt, Field(ge=BACKTEST_MIN_WINDOW_DAYS, le=BACKTEST_MAX_WINDOW_DAYS)]
    state: JobState
    progress: BacktestProgress
    result: Optional[BacktestResult]
    error: Optional[BacktestJobError]
    created_at: Annotated[StrictStr, Field(min_length=1, max_length=64)]
    finished_at: Optional[Annotated[StrictStr, Field(min_length=1, max_length=64)]]


#: The members of a job an admin audit record carries: what it is and where
#: it stands, never its result (its samples are the tenant's run history).
JOB_AUDIT_FIELDS = ("job_id", "ai_system_id", "policy_id", "window_days", "state", "created_at", "finished_at")


def job_audit_state(job: BacktestJob) -> Dict[str, Any]:
    """A job's state as an admin audit record's `before` or `after`."""
    return {name: getattr(job, name) for name in JOB_AUDIT_FIELDS}


class BacktestCancellation(NamedTuple):
    """A cancel: the job as read before it, and as the core answered it."""

    before: BacktestJob
    after: BacktestJob


class BacktestSamplesPage(_Model):
    samples: List[BacktestSample]
    next: Optional[Annotated[StrictStr, Field(pattern=_CURSOR.pattern)]]
    total: Count


class DraftRationale(_Model):
    metric_key: StrictStr
    p99: Optional[Number]
    margin: Number
    share: Optional[Number]


class PolicyDraft(_Model):
    definition: Dict[str, Any]
    rationale: DraftRationale
    backtest: BacktestResult


class EnvelopeRationale(_Model):
    metric_key: StrictStr
    p99: Number
    margin: Number


class EnvelopeDraft(_Model):
    term: Literal["max_cost_per_run"]
    value: Annotated[StrictInt, Field(ge=1)]
    rationale: EnvelopeRationale
    runs_above: Count


class Proposal(_Model):
    window_days: Annotated[StrictInt, Field(ge=PROPOSE_MIN_WINDOW_DAYS, le=PROPOSE_MAX_WINDOW_DAYS)]
    runs: Count
    drafts: List[PolicyDraft] = Field(default_factory=list)
    envelope_draft: Optional[EnvelopeDraft] = None


# ── the counts must agree with each other ─────────────────────────────────


class _Contradiction(ValueError):
    pass


def check_result(result: BacktestResult, *, window_days: int) -> None:
    """Raise `ValueError` when a result's counts contradict each other or
    the request: such a result is never shown."""

    def need(condition: bool, what: str) -> None:
        if not condition:
            raise _Contradiction(what)

    need(result.window_days == window_days, "the result is for another window")
    need(sum(result.by_reason.values()) == result.would_refuse.steps,
         "the refusals by reason do not add up to the refused steps")
    for name in ("would_refuse", "would_hold", "would_warn", "newly_refused"):
        count: StepRunCount = getattr(result, name)
        need(count.runs <= count.steps, f"{name} has more runs than steps")
        need(count.runs <= result.evaluated_runs, f"{name} has more runs than were evaluated")
        need(count.steps <= result.evaluated_steps, f"{name} has more steps than were evaluated")
    need(result.newly_refused.steps <= result.would_refuse.steps, "more newly refused steps than refused steps")
    need(result.newly_refused.runs <= result.would_refuse.runs, "more newly refused runs than refused runs")
    need(result.unreadable_steps <= result.evaluated_steps, "more unreadable steps than steps seen")
    need(result.evaluated_runs <= result.max_runs, "more runs evaluated than the bound")
    need(not result.truncated or result.evaluated_runs == result.max_runs, "truncated below the bound")
    need(len(result.samples) <= result.would_refuse.steps, "more samples than refused steps")
    need(all(s.reason in result.by_reason for s in result.samples), "a sample's reason is not among the refusals")


def check_job(job: BacktestJob) -> None:
    def need(condition: bool, what: str) -> None:
        if not condition:
            raise _Contradiction(what)

    finished = job.state in ("succeeded", "failed", "cancelled")
    need((job.result is not None) == (job.state == "succeeded"), "a result belongs to a succeeded job only")
    need((job.error is not None) == (job.state == "failed"), "an error belongs to a failed job only")
    need(finished == (job.finished_at is not None), "only a finished job has a finish time")
    total = job.progress.runs_total
    need(total is None or job.progress.runs_done <= total, "more runs done than in the window")
    if job.result is not None:
        need(job.result.policy_id == job.policy_id, "the result is for another policy")
        check_result(job.result, window_days=job.window_days)


def check_proposal(proposal: Proposal, *, metric_key: str, window_days: int, margin: float) -> None:
    """Raise `ValueError` when a proposal does not answer the request it was
    asked, or a draft is not a reviewable draft."""

    def need(condition: bool, what: str) -> None:
        if not condition:
            raise _Contradiction(what)

    need(proposal.window_days == window_days, "the proposal is for another window")
    need(proposal.runs >= PROPOSE_MIN_RUNS, "a proposal below the minimum of runs")
    if metric_key == ENVELOPE_DRAFT_METRIC:
        need(proposal.envelope_draft is not None, "a cost proposal without its envelope draft")
        need(not proposal.drafts, "a cost proposal with run-policy drafts")
        draft = proposal.envelope_draft
        need(draft.rationale.metric_key == metric_key, "the envelope draft is for another metric")
        need(float(draft.rationale.margin) == float(margin), "the envelope draft used another margin")
        need(draft.runs_above <= proposal.runs, "more runs above the ceiling than runs")
        return
    kind = PROPOSE_DRAFT_KINDS.get(metric_key)
    need(kind is not None, "a proposal for a metric this control plane does not draft for")
    need("drafts" in proposal.model_fields_set, "a proposal without its drafts")
    need(proposal.envelope_draft is None, "a run-policy proposal with an envelope draft")
    need(len(proposal.drafts) <= PROPOSE_MAX_DRAFTS, "more drafts than proposed")
    prefix = f"proposed-{metric_key.replace('_', '-')}-"
    ids = set()
    for draft in proposal.drafts:
        definition = draft.definition
        policy_id = definition.get("id")
        need(isinstance(policy_id, str) and policy_id.startswith(prefix), "a draft without its proposed id")
        need(policy_id not in ids, "two drafts with one id")
        ids.add(policy_id)
        need(definition.get("kind") == kind, "a draft of another kind")
        need(definition.get("mode") == "audit", "a draft that is not in audit mode")
        need(definition.get("effect") == "deny", "a draft whose effect is not deny")
        need(draft.rationale.metric_key == metric_key, "a draft for another metric")
        need(float(draft.rationale.margin) == float(margin), "a draft with another margin")
        need(draft.backtest.policy_id == policy_id, "a draft's backtest is for another policy")
        check_result(draft.backtest, window_days=window_days)


# ── transport ─────────────────────────────────────────────────────────────


def _bounded(text: Any) -> str:
    return str(text).replace("\n", " ").strip()[:MAX_DETAIL_CHARS]


def _headers(tenant_id: str) -> Dict[str, str]:
    headers = {"Content-Type": "application/json", "X-Tenant-ID": tenant_id}
    key = gateway_service_api_key()
    if key:
        headers["Authorization"] = f"Bearer {key}"
    return headers


def _seg(value: str) -> str:
    return quote(value, safe="")


def _body(resp: httpx.Response) -> Any:
    try:
        return resp.json()
    except ValueError:
        return None


def _coded_detail(resp: httpx.Response) -> Optional[Dict[str, Any]]:
    body = _body(resp)
    if isinstance(body, dict) and isinstance(body.get("detail"), dict):
        code = body["detail"].get("code")
        if isinstance(code, str) and _CODE.match(code):
            return body["detail"]
    return None


def _bounded_detail(detail: Mapping[str, Any]) -> Dict[str, Any]:
    """The refusal's detail, at most `MAX_REFUSAL_DETAIL_BYTES` as JSON: the
    code always, then each member while it fits; a list is kept as long a
    prefix as fits, and `truncated` says something was left out."""

    def size(value: Any) -> int:
        return len(json.dumps(value, separators=(",", ":"), default=str))

    out: Dict[str, Any] = {"code": detail["code"]}
    budget = MAX_REFUSAL_DETAIL_BYTES - size({"truncated": True})
    truncated = False
    for key, value in detail.items():
        if key == "code":
            continue
        if size({**out, key: value}) <= budget:
            out[key] = value
            continue
        truncated = True
        if isinstance(value, list):
            kept: List[Any] = []
            for item in value:
                if size({**out, key: kept + [item]}) > budget:
                    break
                kept.append(item)
            if kept:
                out[key] = kept
    if truncated:
        out["truncated"] = True
    return out


def _retry_after(resp: httpx.Response) -> int:
    raw = resp.headers.get("Retry-After")
    try:
        seconds = int(str(raw).strip())
    except (TypeError, ValueError):
        return RETRY_AFTER_DEFAULT_SECONDS
    return max(1, min(RETRY_AFTER_MAX_SECONDS, seconds))


def _request(
    unavailable: str,
    method: str,
    path: str,
    tenant_id: str,
    *,
    timeout: float,
    ok: tuple,
    json_body: Optional[Mapping[str, Any]] = None,
    params: Optional[Mapping[str, Any]] = None,
    job_route: bool = False,
) -> Any:
    """One request; the JSON body of an expected status, else the error
    this module raises for it."""
    try:
        url = f"{proxy_internal_url()}{_PREFIX}{path}"
    except Exception as exc:  # noqa: BLE001 - an unconfigured core is unavailable
        raise RunPolicyCoreUnavailable(unavailable, "the core's internal address is not configured") from exc
    kwargs: Dict[str, Any] = {"headers": _headers(tenant_id), "timeout": timeout}
    if json_body is not None:
        kwargs["json"] = dict(json_body)
    if params:
        kwargs["params"] = dict(params)
    try:
        resp = first_party_request("core-gateway", method, url, **kwargs)
    except httpx.HTTPError as exc:
        logger.warning("run-policy %s %s: the core is unreachable (%s)", method, path, exc.__class__.__name__)
        raise RunPolicyCoreUnavailable(
            unavailable, f"the core is unreachable ({exc.__class__.__name__})") from exc

    status = resp.status_code
    if status in ok:
        return _body(resp)
    if status == 429:
        in_use = share.refusal_in(resp)
        if in_use is not None:
            raise in_use
        raise RunPolicyCoreBusy(_retry_after(resp))
    if status == 422:
        detail = _coded_detail(resp)
        if detail is not None:
            raise RunPolicyCoreRefused(_bounded_detail(detail))
    if job_route and status == 404:
        detail = _coded_detail(resp)
        if detail is not None and detail["code"] == JOB_NOT_FOUND:
            raise BacktestJobNotFound("no such backtest job")
    if job_route and status == 409:
        detail = _coded_detail(resp)
        if detail is not None and detail["code"] == JOB_NOT_FINISHED:
            raise BacktestNotFinished("the backtest has no result yet")
    logger.warning("run-policy %s %s: the core answered HTTP %s", method, path, status)
    raise RunPolicyCoreUnavailable(unavailable, f"the core answered HTTP {status}")


def _read(model: type, body: Any, unavailable: str, what: str) -> Any:
    if not isinstance(body, dict):
        raise RunPolicyCoreUnavailable(unavailable, f"the core's {what} is not an object")
    try:
        return model.model_validate(body)
    except ValidationError as exc:
        logger.warning("run-policy %s does not match its schema: %s error(s)", what, exc.error_count())
        raise RunPolicyCoreUnavailable(unavailable, f"the core's {what} does not match its schema") from exc


def _checked(check, unavailable: str, what: str, *args: Any, **kwargs: Any) -> None:
    try:
        check(*args, **kwargs)
    except _Contradiction as exc:
        logger.warning("run-policy %s contradicts itself: %s", what, exc)
        raise RunPolicyCoreUnavailable(unavailable, f"the core's {what} contradicts itself: {exc}") from exc


# ── arguments ─────────────────────────────────────────────────────────────


def _required(name: str, value: Any, max_length: int = 255) -> str:
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise ValueError(f"{name} is required (1 to {max_length} characters)")
    return value


def _whole(name: str, value: Any, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not low <= value <= high:
        raise ValueError(f"{name} must be a whole number from {low} to {high}")
    return value


def _job_id(job_id: Any) -> str:
    if not isinstance(job_id, str) or not _JOB_ID.match(job_id):
        # An id outside the grammar names no job; it never reaches the core.
        raise BacktestJobNotFound("no such backtest job")
    return job_id


# ── backtest jobs ─────────────────────────────────────────────────────────


def start_backtest(
    tenant_id: str,
    ai_system_id: str,
    definition: Mapping[str, Any],
    *,
    window_days: int,
    policy_id: Optional[str] = None,
) -> BacktestJob:
    """Start a backtest of `definition` (the full authoring form, with its
    `id` and `kind`) over the AI System's runs of the last `window_days`.
    `policy_id` names the stored policy it was read from, if any. Returns
    the queued job."""
    _required("tenant_id", tenant_id)
    _required("ai_system_id", ai_system_id)
    _whole("window_days", window_days, BACKTEST_MIN_WINDOW_DAYS, BACKTEST_MAX_WINDOW_DAYS)
    if not isinstance(definition, Mapping):
        raise ValueError("definition must be an object")
    _required("definition.id", definition.get("id"), 64)
    _required("definition.kind", definition.get("kind"), 24)
    body: Dict[str, Any] = {"ai_system_id": ai_system_id}
    if policy_id is not None:
        body["policy_id"] = _required("policy_id", policy_id, 64)
    body["definition"] = dict(definition)
    body["window_days"] = window_days

    raw = _request(BACKTEST_UNAVAILABLE, "POST", "/backtest-jobs", tenant_id,
                   timeout=START_TIMEOUT_SECONDS, ok=(200, 201, 202), json_body=body)
    job: BacktestJob = _read(BacktestJob, raw, BACKTEST_UNAVAILABLE, "backtest job")
    _checked(check_job, BACKTEST_UNAVAILABLE, "backtest job", job)
    if (job.ai_system_id, job.policy_id, job.window_days) != (ai_system_id, definition["id"], window_days):
        raise RunPolicyCoreUnavailable(BACKTEST_UNAVAILABLE, "the core started a job for another request")
    return job


def get_backtest(tenant_id: str, job_id: str, *, ai_system_id: str) -> BacktestJob:
    """The job's state, progress and, once it succeeded, its result.
    `BacktestJobNotFound` for a job of another tenant or AI System."""
    _required("tenant_id", tenant_id)
    _required("ai_system_id", ai_system_id)
    job_id = _job_id(job_id)
    raw = _request(BACKTEST_UNAVAILABLE, "GET", f"/backtest-jobs/{_seg(job_id)}", tenant_id,
                   timeout=READ_TIMEOUT_SECONDS, ok=(200,), job_route=True)
    job: BacktestJob = _read(BacktestJob, raw, BACKTEST_UNAVAILABLE, "backtest job")
    if job.job_id != job_id:
        raise RunPolicyCoreUnavailable(BACKTEST_UNAVAILABLE, "the core answered for another job")
    if job.ai_system_id != ai_system_id:
        raise BacktestJobNotFound("no such backtest job")
    _checked(check_job, BACKTEST_UNAVAILABLE, "backtest job", job)
    return job


def backtest_samples(
    tenant_id: str,
    job_id: str,
    *,
    ai_system_id: str,
    after: Optional[str] = None,
    limit: int = SAMPLES_PAGE_DEFAULT,
) -> BacktestSamplesPage:
    """One page of every step the backtest would have refused, in the
    core's order; `next` is the cursor of the following page, `None` on the
    last. `BacktestNotFinished` until the job succeeded."""
    _required("tenant_id", tenant_id)
    _required("ai_system_id", ai_system_id)
    _whole("limit", limit, 1, SAMPLES_PAGE_MAX)
    if after is not None and (not isinstance(after, str) or not _CURSOR.match(after)):
        raise ValueError("after must be a cursor the previous page returned")
    job_id = _job_id(job_id)
    job = get_backtest(tenant_id, job_id, ai_system_id=ai_system_id)
    if job.state != "succeeded" or job.result is None:
        raise BacktestNotFinished("the backtest has no result yet")

    params: Dict[str, Any] = {}
    if after is not None:
        params["after"] = after
    params["limit"] = limit
    raw = _request(BACKTEST_UNAVAILABLE, "GET", f"/backtest-jobs/{_seg(job_id)}/samples", tenant_id,
                   timeout=READ_TIMEOUT_SECONDS, ok=(200,), params=params, job_route=True)
    page: BacktestSamplesPage = _read(BacktestSamplesPage, raw, BACKTEST_UNAVAILABLE, "samples page")

    def consistent() -> None:
        if len(page.samples) > limit:
            raise _Contradiction("a page larger than asked")
        if len(page.samples) > page.total:
            raise _Contradiction("a page larger than the total")
        if page.total != job.result.would_refuse.steps:
            raise _Contradiction("the samples' total is not the refused steps")
        if any(s.reason not in job.result.by_reason for s in page.samples):
            raise _Contradiction("a sample's reason is not among the refusals")

    _checked(consistent, BACKTEST_UNAVAILABLE, "samples page")
    return page


def cancel_backtest(tenant_id: str, job_id: str, *, ai_system_id: str) -> BacktestCancellation:
    """Cancel a queued or running job; a finished one is returned as it is.
    The job is read first, so a job of another AI System is never touched;
    that read is the cancellation's `before`."""
    job_id = _job_id(job_id)
    before = get_backtest(tenant_id, job_id, ai_system_id=ai_system_id)
    raw = _request(BACKTEST_UNAVAILABLE, "DELETE", f"/backtest-jobs/{_seg(job_id)}", tenant_id,
                   timeout=READ_TIMEOUT_SECONDS, ok=(200,), job_route=True)
    job: BacktestJob = _read(BacktestJob, raw, BACKTEST_UNAVAILABLE, "backtest job")
    if job.job_id != job_id or job.ai_system_id != ai_system_id:
        raise RunPolicyCoreUnavailable(BACKTEST_UNAVAILABLE, "the core answered for another job")
    _checked(check_job, BACKTEST_UNAVAILABLE, "backtest job", job)
    return BacktestCancellation(before=before, after=job)


# ── propose ───────────────────────────────────────────────────────────────


def propose(
    tenant_id: str,
    ai_system_id: str,
    *,
    metric_key: str,
    window_days: int = PROPOSE_DEFAULT_WINDOW_DAYS,
    margin: float = PROPOSE_DEFAULT_MARGIN,
) -> Proposal:
    """Drafts from the AI System's observed baseline of `metric_key` over
    the last `window_days`, each with its backtest; nothing is saved. The
    cost metric answers an envelope draft instead of run-policy drafts."""
    _required("tenant_id", tenant_id)
    _required("ai_system_id", ai_system_id)
    if not isinstance(metric_key, str) or not _METRIC_KEY.match(metric_key):
        raise ValueError("metric_key must be a baseline metric key")
    _whole("window_days", window_days, PROPOSE_MIN_WINDOW_DAYS, PROPOSE_MAX_WINDOW_DAYS)
    if isinstance(margin, bool) or not isinstance(margin, (int, float)) or not math.isfinite(margin) \
            or not 0 <= margin <= 1:
        raise ValueError("margin must be a number from 0 to 1")
    margin = float(margin)
    body = {"ai_system_id": ai_system_id, "metric_key": metric_key, "window_days": window_days, "margin": margin}
    raw = _request(PROPOSE_UNAVAILABLE, "POST", "/propose", tenant_id,
                   timeout=PROPOSE_TIMEOUT_SECONDS, ok=(200,), json_body=body)
    proposal: Proposal = _read(Proposal, raw, PROPOSE_UNAVAILABLE, "proposal")
    _checked(check_proposal, PROPOSE_UNAVAILABLE, "proposal", proposal,
             metric_key=metric_key, window_days=window_days, margin=margin)
    return proposal


__all__ = [
    "BACKTEST_UNAVAILABLE",
    "PROPOSE_UNAVAILABLE",
    "BacktestJob",
    "BacktestJobNotFound",
    "BacktestNotFinished",
    "BacktestCancellation",
    "BacktestResult",
    "BacktestSamplesPage",
    "Proposal",
    "JOB_AUDIT_FIELDS",
    "RunPolicyCoreBusy",
    "RunPolicyCoreError",
    "RunPolicyCoreRefused",
    "RunPolicyCoreUnavailable",
    "backtest_samples",
    "cancel_backtest",
    "check_job",
    "check_proposal",
    "check_result",
    "get_backtest",
    "job_audit_state",
    "propose",
    "start_backtest",
]
