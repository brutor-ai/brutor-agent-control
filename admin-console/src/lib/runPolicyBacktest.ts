/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A run policy's backtest and the policies proposed from a baseline, as the
 * console reads them.
 *
 * A backtest is a job: the console starts it, polls it and reads its result
 * and, when asked, every step it would have refused. Every answer is read
 * from `unknown`; a count that is not a count is refused, never shown as 0,
 * because "would have refused nothing" is a claim.
 */

import { getArray, getNumber, getRecord, getString, isRecord } from './narrow';
import { serverRefusal } from './serverRefusal';

export const BACKTEST_WINDOWS = [7, 14, 30] as const;
export type BacktestWindow = (typeof BACKTEST_WINDOWS)[number];
export const BACKTEST_POLL_MS = 2000;
export const SAMPLES_PAGE_SIZE = 100;

export type BacktestState = 'queued' | 'running' | 'succeeded' | 'failed' | 'cancelled';
const STATES: readonly string[] = ['queued', 'running', 'succeeded', 'failed', 'cancelled'];

export interface StepRunCount {
    steps: number;
    runs: number;
}

export interface BacktestSample {
    rootTaskId: string;
    seq: number;
    action: string;
    reason: string;
    reliedOnSeqs: number[];
    requestedAt: string;
}

export interface BacktestResult {
    policyId: string;
    windowDays: number;
    evaluatedRuns: number;
    evaluatedSteps: number;
    maxRuns: number;
    truncated: boolean;
    wouldRefuse: StepRunCount;
    wouldHold: StepRunCount;
    wouldWarn: StepRunCount;
    newlyRefused: StepRunCount;
    byReason: Record<string, number>;
    unreadableRuns: number;
    /** Steps of readable runs the rule could not be judged on: not counted either way. */
    unreadableSteps: number;
    /** Decisions that read an input not recorded at the time: counted neither way, never guessed. */
    undetermined: number;
    /** Why, by reason (`unrecorded_input`). */
    undeterminedReasons: Record<string, number>;
    samples: BacktestSample[];
}

export interface BacktestJob {
    jobId: string;
    policyId: string;
    windowDays: number;
    state: BacktestState;
    runsDone: number;
    runsTotal: number | null;
    result: BacktestResult | null;
    error: { code: string; detail: string } | null;
    createdAt: string;
    finishedAt: string | null;
}

export interface BacktestSamplesPage {
    samples: BacktestSample[];
    next: string | null;
    total: number;
}

export interface PolicyProposalDraft {
    definition: Record<string, unknown>;
    rationale: { metricKey: string; p99: number | null; margin: number; share: number | null };
    backtest: BacktestResult;
}

export interface EnvelopeProposalDraft {
    term: string;
    value: number;
    rationale: { metricKey: string; p99: number; margin: number };
    runsAbove: number;
}

export interface PolicyProposal {
    windowDays: number;
    runs: number;
    drafts: PolicyProposalDraft[];
    envelopeDraft: EnvelopeProposalDraft | null;
}

function need(value: unknown, what: string): Record<string, unknown> {
    if (!isRecord(value)) throw new Error(`The Control Plane's answer for ${what} was not an object`);
    return value;
}

function count(value: unknown, key: string, what: string): number {
    const n = getNumber(value, key);
    if (n === undefined || !Number.isInteger(n) || n < 0) throw new Error(`The Control Plane's answer for ${what} had no valid ${key}`);
    return n;
}

function stepRun(value: unknown, key: string, what: string): StepRunCount {
    const o = getRecord(value, key);
    return { steps: count(o, 'steps', what), runs: count(o, 'runs', what) };
}

function parseSample(value: unknown): BacktestSample {
    const rootTaskId = getString(value, 'root_task_id');
    const action = getString(value, 'action');
    const reason = getString(value, 'reason');
    if (!rootTaskId || !action || !reason) throw new Error('A backtest sample came back incomplete');
    return {
        rootTaskId,
        seq: count(value, 'seq', 'a backtest sample'),
        action,
        reason,
        reliedOnSeqs: (getArray(value, 'relied_on_seqs') ?? []).filter((n): n is number => typeof n === 'number'),
        requestedAt: getString(value, 'requested_at') ?? '',
    };
}

function reasonCounts(value: Record<string, unknown> | undefined, what: string): Record<string, number> {
    const out: Record<string, number> = {};
    for (const [reason, n] of Object.entries(value ?? {})) {
        if (typeof n !== 'number' || !Number.isInteger(n) || n < 0) throw new Error(`A backtest ${what} count was not a count`);
        out[reason] = n;
    }
    return out;
}

export function parseBacktestResult(value: unknown): BacktestResult {
    const body = need(value, 'a backtest result');
    const byReason: Record<string, number> = {};
    for (const [reason, n] of Object.entries(getRecord(body, 'by_reason') ?? {})) {
        if (typeof n !== 'number' || !Number.isInteger(n) || n < 0) throw new Error('A backtest reason count was not a count');
        byReason[reason] = n;
    }
    return {
        policyId: getString(body, 'policy_id') ?? '',
        windowDays: count(body, 'window_days', 'a backtest result'),
        evaluatedRuns: count(body, 'evaluated_runs', 'a backtest result'),
        evaluatedSteps: count(body, 'evaluated_steps', 'a backtest result'),
        maxRuns: count(body, 'max_runs', 'a backtest result'),
        truncated: body.truncated === true,
        wouldRefuse: stepRun(body, 'would_refuse', 'a backtest result'),
        wouldHold: stepRun(body, 'would_hold', 'a backtest result'),
        wouldWarn: stepRun(body, 'would_warn', 'a backtest result'),
        newlyRefused: stepRun(body, 'newly_refused', 'a backtest result'),
        byReason,
        unreadableRuns: count(body, 'unreadable_runs', 'a backtest result'),
        unreadableSteps: count(body, 'unreadable_steps', 'a backtest result'),
        undetermined: body.undetermined === undefined ? 0 : count(body, 'undetermined', 'a backtest result'),
        undeterminedReasons: reasonCounts(getRecord(body, 'undetermined_reasons'), 'an undetermined reason'),
        samples: (getArray(body, 'samples') ?? []).map(parseSample),
    };
}

export function parseBacktestJob(value: unknown): BacktestJob {
    const body = need(value, 'a backtest job');
    const jobId = getString(body, 'job_id');
    const state = getString(body, 'state');
    if (!jobId || !state || !STATES.includes(state)) throw new Error('A backtest job came back without an id or a state');
    const progress = getRecord(body, 'progress');
    const result = body.result;
    const error = getRecord(body, 'error');
    return {
        jobId,
        policyId: getString(body, 'policy_id') ?? '',
        windowDays: count(body, 'window_days', 'a backtest job'),
        state: state as BacktestState,
        runsDone: count(progress, 'runs_done', 'a backtest job'),
        runsTotal: getNumber(progress, 'runs_total') ?? null,
        result: isRecord(result) ? parseBacktestResult(result) : null,
        error: error ? { code: getString(error, 'code') ?? 'backtest_failed', detail: getString(error, 'detail') ?? '' } : null,
        createdAt: getString(body, 'created_at') ?? '',
        finishedAt: getString(body, 'finished_at') ?? null,
    };
}

export function parseBacktestSamplesPage(value: unknown): BacktestSamplesPage {
    const body = need(value, 'the backtest samples');
    return {
        samples: (getArray(body, 'samples') ?? []).map(parseSample),
        next: getString(body, 'next') ?? null,
        total: count(body, 'total', 'the backtest samples'),
    };
}

export function parseProposal(value: unknown): PolicyProposal {
    const body = need(value, 'a proposal');
    const envelope = getRecord(body, 'envelope_draft');
    return {
        windowDays: count(body, 'window_days', 'a proposal'),
        runs: count(body, 'runs', 'a proposal'),
        drafts: (getArray(body, 'drafts') ?? []).map((d) => {
            const definition = getRecord(d, 'definition');
            if (!definition) throw new Error('A proposed policy came back without its definition');
            const r = getRecord(d, 'rationale');
            return {
                definition,
                rationale: {
                    metricKey: getString(r, 'metric_key') ?? '',
                    p99: getNumber(r, 'p99') ?? null,
                    margin: getNumber(r, 'margin') ?? 0,
                    share: getNumber(r, 'share') ?? null,
                },
                backtest: parseBacktestResult(getRecord(d, 'backtest')),
            };
        }),
        envelopeDraft: envelope
            ? {
                  term: getString(envelope, 'term') ?? '',
                  value: count(envelope, 'value', 'a proposed envelope'),
                  rationale: {
                      metricKey: getString(getRecord(envelope, 'rationale'), 'metric_key') ?? '',
                      p99: getNumber(getRecord(envelope, 'rationale'), 'p99') ?? 0,
                      margin: getNumber(getRecord(envelope, 'rationale'), 'margin') ?? 0,
                  },
                  runsAbove: count(envelope, 'runs_above', 'a proposed envelope'),
              }
            : null,
    };
}

/** "This rule would have refused 14 calls in 3 runs (of 412 runs in the last 7 days)." */
export function backtestSentence(r: BacktestResult): string {
    const calls = (n: number) => `${n.toLocaleString()} ${n === 1 ? 'call' : 'calls'}`;
    const runs = (n: number) => `${n.toLocaleString()} ${n === 1 ? 'run' : 'runs'}`;
    const days = r.windowDays === 1 ? 'day' : 'days';
    const scope = `of ${runs(r.evaluatedRuns)} in the last ${r.windowDays} ${days}`;
    if (r.wouldRefuse.steps === 0) return `This rule would have refused nothing (${scope}).`;
    return `This rule would have refused ${calls(r.wouldRefuse.steps)} in ${runs(r.wouldRefuse.runs)} (${scope}).`;
}

/** What the start or a read of a backtest was refused with, in words the page shows. */
export type BacktestFailure =
    | { kind: 'busy'; message: string }
    | { kind: 'unavailable'; message: string }
    | { kind: 'not_found'; message: string }
    | { kind: 'not_enough_runs'; message: string }
    | { kind: 'refused'; message: string };

export function backtestFailure(error: unknown, status: number | undefined): BacktestFailure {
    const refusal = serverRefusal(error);
    const code = refusal?.code;
    if (status === 429 || code === 'backtest_busy') {
        return { kind: 'busy', message: 'The backtest service is busy. Try again in a few seconds.' };
    }
    if (status === 503 || code === 'backtest_unavailable') {
        return { kind: 'unavailable', message: 'The backtest is not available right now, so nothing is claimed about what this rule would refuse. Try again shortly.' };
    }
    if (code === 'backtest_job_not_found') {
        return { kind: 'not_found', message: 'The backtest is no longer kept. Start it again.' };
    }
    if (code === 'not_enough_runs') {
        const runs = getNumber(refusal?.context, 'runs');
        const needed = getNumber(refusal?.context, 'needed') ?? 50;
        return {
            kind: 'not_enough_runs',
            message: `Only ${runs ?? 'a few'} runs were recorded in this window; at least ${needed} are needed. Try a longer window.`,
        };
    }
    return { kind: 'refused', message: refusal?.message ?? 'The backtest was refused.' };
}

/** Why a finished job did not succeed. */
export function jobEndSentence(job: BacktestJob): string {
    if (job.state === 'cancelled') return 'The backtest was cancelled.';
    if (job.error?.code === 'backtest_too_large') {
        return 'This rule would refuse more than 100,000 steps in this window, too many to count. Choose a shorter window, or narrow the rule.';
    }
    return `The backtest failed${job.error?.detail ? `: ${job.error.detail}` : '.'}`;
}

/** The share of the window's runs, as a percentage. */
export const percent = (share: number) => `${(share * 100).toFixed(share < 0.1 ? 1 : 0)} %`;

export function rationaleText(d: PolicyProposalDraft, runs: number): string {
    const r = d.rationale;
    if (r.p99 !== null) return `The 99th percentile of calls per run is ${r.p99} over ${runs.toLocaleString()} runs, plus ${percent(r.margin)} headroom.`;
    return `These actions never ran in the same run (the rarer in ${r.share === null ? 'few' : percent(r.share)} of ${runs.toLocaleString()} runs).`;
}

