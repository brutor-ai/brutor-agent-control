/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';

import {
    backtestFailure,
    backtestSentence,
    jobEndSentence,
    parseBacktestJob,
    parseBacktestSamplesPage,
    parseProposal,
} from '../runPolicyBacktest';

const result = {
    policy_id: 'p', window_days: 7, evaluated_runs: 412, evaluated_steps: 9210, max_runs: 2000, truncated: false,
    would_refuse: { steps: 14, runs: 3 }, would_hold: { steps: 0, runs: 0 }, would_warn: { steps: 0, runs: 0 },
    newly_refused: { steps: 14, runs: 3 }, by_reason: { expired: 9, version_mismatch: 5 }, unreadable_runs: 0, unreadable_steps: 0,
    samples: [{ root_task_id: 'r1', seq: 17, action: 'mcp:a/b', reason: 'expired', relied_on_seqs: [12], requested_at: 't' }],
};

describe('backtestSentence', () => {
    it('says the contract sentence', () => {
        const r = parseBacktestJob({ job_id: 'j', state: 'succeeded', window_days: 7, progress: { runs_done: 1, runs_total: 1 }, result }).result;
        expect(backtestSentence(r!)).toBe('This rule would have refused 14 calls in 3 runs (of 412 runs in the last 7 days).');
    });
    it('says nothing refused only when the count is a zero', () => {
        const r = parseBacktestJob({ job_id: 'j', state: 'succeeded', window_days: 7, progress: { runs_done: 1, runs_total: 1 }, result: { ...result, would_refuse: { steps: 0, runs: 0 } } }).result;
        expect(backtestSentence(r!)).toBe('This rule would have refused nothing (of 412 runs in the last 7 days).');
    });
    it('is singular for one', () => {
        const r = parseBacktestJob({ job_id: 'j', state: 'succeeded', window_days: 7, progress: { runs_done: 1, runs_total: 1 }, result: { ...result, would_refuse: { steps: 1, runs: 1 }, evaluated_runs: 1 } }).result;
        expect(backtestSentence(r!)).toBe('This rule would have refused 1 call in 1 run (of 1 run in the last 7 days).');
    });
});

describe('parsers', () => {
    it('reads a running job with an unknown total', () => {
        const j = parseBacktestJob({ job_id: 'j', state: 'running', window_days: 7, progress: { runs_done: 0, runs_total: null }, result: null });
        expect(j.runsTotal).toBeNull();
        expect(j.result).toBeNull();
    });
    it('refuses a negative or fractional count and a count of the wrong type', () => {
        for (const bad of [-1, 1.5, '3', null]) {
            expect(() => parseBacktestJob({ job_id: 'j', state: 'succeeded', window_days: 7, progress: { runs_done: bad, runs_total: 1 } })).toThrow();
        }
        expect(() => parseBacktestJob({ job_id: 'j', state: 'succeeded', window_days: 7, progress: { runs_done: 1, runs_total: 1 }, result: { ...result, by_reason: { x: -2 } } })).toThrow();
    });
    it('refuses a result without its unreadable step count', () => {
        const { unreadable_steps: _drop, ...rest } = result;
        expect(() => parseBacktestJob({ job_id: 'j', state: 'succeeded', window_days: 7, progress: { runs_done: 1, runs_total: 1 }, result: rest })).toThrow();
    });
    it('reads a samples page and refuses one without a total', () => {
        expect(parseBacktestSamplesPage({ samples: result.samples, next: 'abc', total: 14 }).next).toBe('abc');
        expect(() => parseBacktestSamplesPage({ samples: [] })).toThrow();
    });
    it('reads a proposal with a null p99 and an envelope draft', () => {
        const p = parseProposal({
            window_days: 14, runs: 90,
            drafts: [{ definition: { id: 'proposed-tool-mix-1' }, rationale: { metric_key: 'tool_mix', p99: null, margin: 0.2, share: 0.1 }, backtest: result }],
            envelope_draft: { term: 'max_cost_per_run', value: 120, rationale: { metric_key: 'cost_per_run', p99: 100, margin: 0.2 }, runs_above: 2 },
        });
        expect(p.drafts[0].rationale.p99).toBeNull();
        expect(p.envelopeDraft?.runsAbove).toBe(2);
        expect(() => parseProposal({ window_days: 14, runs: 1, drafts: [{ rationale: {}, backtest: result }] })).toThrow();
    });
});

describe('failures', () => {
    it('names busy, unavailable, gone and too few runs', () => {
        expect(backtestFailure({ status: 429 }, 429).kind).toBe('busy');
        expect(backtestFailure({}, 503).kind).toBe('unavailable');
        expect(backtestFailure({ detail: { code: 'backtest_job_not_found' } }, 404).kind).toBe('not_found');
        const few = backtestFailure({ detail: { code: 'not_enough_runs', runs: 12, needed: 50 } }, 422);
        expect(few.kind).toBe('not_enough_runs');
        expect(few.message).toContain('12');
        expect(few.message).toContain('50');
    });
    it('explains a finished job that did not succeed', () => {
        const base = { job_id: 'j', window_days: 7, progress: { runs_done: 0, runs_total: 1 } };
        expect(jobEndSentence(parseBacktestJob({ ...base, state: 'cancelled' }))).toMatch(/cancelled/);
        expect(jobEndSentence(parseBacktestJob({ ...base, state: 'failed', error: { code: 'backtest_too_large', detail: '' } }))).toMatch(/shorter window/);
        expect(jobEndSentence(parseBacktestJob({ ...base, state: 'failed', error: { code: 'backtest_failed', detail: 'boom' } }))).toContain('boom');
    });
});

describe('undetermined decisions', () => {
    const parsed = (extra: object) => parseBacktestJob({ job_id: 'j', state: 'succeeded', window_days: 7, progress: { runs_done: 1, runs_total: 1 }, result: { ...result, ...extra } }).result;
    it('reads the count and its reasons', () => {
        const r = parsed({ undetermined: 3, undetermined_reasons: { unrecorded_input: 3 } });
        expect(r?.undetermined).toBe(3);
        expect(r?.undeterminedReasons).toEqual({ unrecorded_input: 3 });
    });
    it('is zero for a result that does not carry the fields', () => {
        const r = parsed({});
        expect(r?.undetermined).toBe(0);
        expect(r?.undeterminedReasons).toEqual({});
    });
    it('refuses a count that is not one, rather than showing a guess', () => {
        expect(() => parsed({ undetermined: -1 })).toThrow();
        expect(() => parsed({ undetermined: '3' })).toThrow();
        expect(() => parsed({ undetermined: 1, undetermined_reasons: { unrecorded_input: 'x' } })).toThrow();
    });
});
