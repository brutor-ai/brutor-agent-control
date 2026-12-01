/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';

const mocks = vi.hoisted(() => ({
    start: vi.fn<(...a: unknown[]) => Promise<unknown>>(),
    get: vi.fn<(...a: unknown[]) => Promise<unknown>>(),
    samples: vi.fn<(...a: unknown[]) => Promise<unknown>>(),
    cancel: vi.fn<(...a: unknown[]) => Promise<unknown>>(),
    manage: true,
}));
const session = vi.hoisted(() => ({
    gatewayClient: {
        startRunPolicyBacktest: (...a: unknown[]) => mocks.start(...a),
        fetchRunPolicyBacktest: (...a: unknown[]) => mocks.get(...a),
        fetchRunPolicyBacktestSamples: (...a: unknown[]) => mocks.samples(...a),
        cancelRunPolicyBacktest: (...a: unknown[]) => mocks.cancel(...a),
    },
    hasPermission: (p: string) => (p === 'run_policy:manage' ? mocks.manage : true),
}));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => session }));

import RunPolicyBacktestPanel from '../RunPolicyBacktestPanel';
import { parseBacktestJob, parseBacktestSamplesPage } from '../../../lib/runPolicyBacktest';

const result = {
    policy_id: 'p', window_days: 7, evaluated_runs: 412, evaluated_steps: 9210, max_runs: 2000, truncated: false,
    would_refuse: { steps: 14, runs: 3 }, would_hold: { steps: 0, runs: 0 }, would_warn: { steps: 0, runs: 0 },
    newly_refused: { steps: 14, runs: 3 }, by_reason: { expired: 9, version_mismatch: 5 }, unreadable_runs: 0, unreadable_steps: 0,
    samples: [
        { root_task_id: 'run-a', seq: 17, action: 'mcp:apps/set_recommendation', reason: 'expired', relied_on_seqs: [12], requested_at: '2026-11-18T10:02:11Z' },
        { root_task_id: 'run-b', seq: 3, action: 'mcp:apps/set_recommendation', reason: 'version_mismatch', relied_on_seqs: [], requested_at: '2026-11-18T10:05:00Z' },
    ],
};
const job = (state: string, extra: Record<string, unknown> = {}) => parseBacktestJob({
    job_id: 'rpbj_1', policy_id: 'p', window_days: 7, state, progress: { runs_done: 0, runs_total: null }, result: null, error: null, created_at: 't', finished_at: null, ...extra,
});
const sample = (n: number) => ({ root_task_id: `run-${n}`, seq: n, action: 'mcp:a/b', reason: 'expired', relied_on_seqs: [], requested_at: 't' });

async function tick(ms = 2100) {
    await act(async () => {
        await vi.advanceTimersByTimeAsync(ms);
    });
}

beforeEach(() => {
    vi.useFakeTimers();
    for (const m of [mocks.start, mocks.get, mocks.samples, mocks.cancel]) m.mockReset();
    mocks.manage = true;
});
afterEach(() => vi.useRealTimers());

const open = (props: Partial<React.ComponentProps<typeof RunPolicyBacktestPanel>> = {}) =>
    render(<RunPolicyBacktestPanel aiSystemId="sys-1" policyId="p" {...props} />);
const click = async (id: string) => {
    await act(async () => {
        fireEvent.click(screen.getByTestId(id));
        await Promise.resolve();
    });
};

describe('RunPolicyBacktestPanel', () => {
    it('starts a job over the chosen window, polls its progress and shows the sentence on success', async () => {
        mocks.start.mockResolvedValue(job('queued'));
        mocks.get
            .mockResolvedValueOnce(job('running', { progress: { runs_done: 200, runs_total: 412 } }))
            .mockResolvedValueOnce(job('succeeded', { progress: { runs_done: 412, runs_total: 412 }, result, finished_at: 't2' }));
        open();
        fireEvent.change(screen.getByTestId('bt-window'), { target: { value: '14' } });
        await click('bt-start');
        expect(mocks.start).toHaveBeenCalledWith('sys-1', 'p', 14, undefined);
        expect(screen.getByTestId('bt-progress')).toHaveTextContent('Waiting for a free slot');
        await tick();
        expect(screen.getByTestId('bt-progress')).toHaveTextContent('200 of 412 runs');
        expect(screen.getByRole('progressbar')).toHaveAttribute('aria-valuenow', '200');
        await tick();
        expect(screen.getByTestId('bt-sentence')).toHaveTextContent('This rule would have refused 14 calls in 3 runs (of 412 runs in the last 7 days).');
        expect(screen.getByTestId('bt-reason-expired')).toHaveTextContent('9');
        expect(screen.getByTestId('bt-sample-run-a-17')).toBeInTheDocument();
        expect(screen.queryByTestId('bt-progress')).toBeNull();
        await tick(10000);
        expect(mocks.get).toHaveBeenCalledTimes(2);
    });

    it('keeps polling while the progress does not change', async () => {
        mocks.start.mockResolvedValue(job('running', { progress: { runs_done: 5, runs_total: 10 } }));
        // Each read is a new object, as the client makes it.
        mocks.get.mockImplementation(() => Promise.resolve(job('running', { progress: { runs_done: 5, runs_total: 10 } })));
        open();
        await click('bt-start');
        await tick(2500); await tick(2500); await tick(2500);
        expect(mocks.get).toHaveBeenCalledTimes(3);
    });

    it('backtests a draft definition made by the editor, and shows the editor\'s problem instead of starting', async () => {
        mocks.start.mockResolvedValue(job('queued'));
        const prepare = vi.fn<() => string | Record<string, unknown>>().mockReturnValueOnce('Fix the marked fields.').mockReturnValue({ id: 'd', kind: 'at_most' });
        open({ policyId: null, prepare });
        await click('bt-start');
        expect(screen.getByTestId('bt-problem')).toHaveTextContent('Fix the marked fields.');
        expect(mocks.start).not.toHaveBeenCalled();
        await click('bt-start');
        expect(mocks.start).toHaveBeenCalledWith('sys-1', null, 7, { id: 'd', kind: 'at_most' });
        expect(screen.queryByTestId('bt-problem')).toBeNull();
    });

    it('cancels a running job, only with run_policy:manage', async () => {
        mocks.start.mockResolvedValue(job('running'));
        mocks.get.mockResolvedValue(job('running'));
        mocks.cancel.mockResolvedValue(job('cancelled', { finished_at: 't' }));
        open();
        await click('bt-start');
        await click('bt-cancel');
        expect(mocks.cancel).toHaveBeenCalledWith('sys-1', 'rpbj_1');
        expect(screen.getByTestId('bt-cancelled')).toHaveTextContent('cancelled');
        expect(screen.queryByTestId('bt-progress')).toBeNull();
        await tick(10000);
        expect(mocks.get).not.toHaveBeenCalled();
    });

    it('offers no cancel without run_policy:manage', async () => {
        mocks.manage = false;
        mocks.start.mockResolvedValue(job('running'));
        open();
        await click('bt-start');
        expect(screen.queryByTestId('bt-cancel')).toBeNull();
    });

    it('says a failed job failed, and a too-large one suggests a shorter window', async () => {
        mocks.start.mockResolvedValueOnce(job('failed', { error: { code: 'backtest_failed', detail: 'the replay broke' } }));
        open();
        await click('bt-start');
        expect(screen.getByTestId('bt-failed')).toHaveTextContent('the replay broke');
        mocks.start.mockResolvedValueOnce(job('failed', { error: { code: 'backtest_too_large', detail: '' } }));
        await click('bt-start');
        expect(screen.getByTestId('bt-failed')).toHaveTextContent('shorter window');
    });

    it('says 429 and 503 as retry messages and never as an empty result', async () => {
        mocks.start.mockRejectedValueOnce({ status: 429 });
        open();
        await click('bt-start');
        expect(screen.getByTestId('bt-failure-busy')).toHaveTextContent(/busy/);
        expect(screen.queryByTestId('bt-result')).toBeNull();
        mocks.start.mockRejectedValueOnce({ status: 503, details: { detail: { code: 'backtest_unavailable' } } });
        await click('bt-retry');
        expect(screen.getByTestId('bt-failure-unavailable')).toHaveTextContent(/nothing is claimed/);
        mocks.start.mockResolvedValueOnce(job('succeeded', { result }));
        await click('bt-retry');
        expect(screen.getByTestId('bt-sentence')).toBeInTheDocument();
        expect(screen.queryByTestId('bt-failure-unavailable')).toBeNull();
    });

    it('shows a poll that failed as a retry, and resumes polling on retry', async () => {
        mocks.start.mockResolvedValue(job('running'));
        mocks.get.mockRejectedValueOnce({ status: 503 }).mockResolvedValueOnce(job('succeeded', { result }));
        open();
        await click('bt-start');
        await tick();
        expect(screen.getByTestId('bt-failure-unavailable')).toBeInTheDocument();
        await click('bt-retry');
        await tick();
        expect(screen.getByTestId('bt-sentence')).toBeInTheDocument();
    });

    it('says the job is gone when the poll finds none', async () => {
        mocks.start.mockResolvedValue(job('running'));
        mocks.get.mockRejectedValueOnce({ status: 404, details: { detail: { code: 'backtest_job_not_found' } } });
        open();
        await click('bt-start');
        await tick();
        expect(screen.getByTestId('bt-failure-not_found')).toBeInTheDocument();
    });

    it('pages every refused step with the cursor and links each to its run', async () => {
        mocks.start.mockResolvedValue(job('succeeded', { result }));
        mocks.samples
            .mockResolvedValueOnce(parseBacktestSamplesPage({ samples: [sample(1), sample(2), sample(3)], next: 'cur1', total: 14 }))
            .mockResolvedValueOnce(parseBacktestSamplesPage({ samples: [sample(4)], next: null, total: 14 }));
        const onOpenRun = vi.fn();
        open({ onOpenRun });
        await click('bt-start');
        fireEvent.click(screen.getByTestId('bt-open-run-a-17'));
        expect(onOpenRun).toHaveBeenCalledWith('run-a');
        await click('bt-all');
        expect(mocks.samples).toHaveBeenCalledWith('sys-1', 'rpbj_1', { after: undefined, limit: 100 });
        expect(screen.getByTestId('bt-all-count')).toHaveTextContent('Showing 3 of 14 refused steps.');
        expect(screen.queryByTestId('bt-all')).toBeNull();
        await click('bt-more');
        expect(mocks.samples).toHaveBeenLastCalledWith('sys-1', 'rpbj_1', { after: 'cur1', limit: 100 });
        expect(screen.getByTestId('bt-all-count')).toHaveTextContent('Showing 4 of 14 refused steps.');
        expect(screen.queryByTestId('bt-more')).toBeNull();
        expect(screen.getByTestId('bt-sample-run-4-4')).toBeInTheDocument();
    });

    it('offers no paging when the summary already holds every refused step, and says a truncated window', async () => {
        mocks.start.mockResolvedValue(job('succeeded', { result: { ...result, would_refuse: { steps: 2, runs: 2 }, truncated: true, unreadable_runs: 4, unreadable_steps: 7 } }));
        open();
        await click('bt-start');
        expect(screen.queryByTestId('bt-all')).toBeNull();
        expect(screen.getByTestId('bt-truncated')).toHaveTextContent('2,000');
        expect(screen.getByTestId('bt-unreadable')).toHaveTextContent('4');
        expect(screen.getByTestId('bt-unreadable-steps')).toHaveTextContent('7 steps could not be judged');
    });

    it('shows the decisions that could not be judged and why, counted neither way', async () => {
        mocks.start.mockResolvedValue(job('succeeded', { result: { ...result, undetermined: 12, undetermined_reasons: { unrecorded_input: 12 } } }));
        open();
        await click('bt-start');
        expect(screen.getByTestId('bt-undetermined-sentence')).toHaveTextContent(/12 decisions could not be judged.*neither way/);
        expect(screen.getByTestId('bt-undetermined-unrecorded_input')).toHaveTextContent(/not recorded at the time.*12/);
    });

    it('shows no undetermined line for a result that has none, including one from before the field existed', async () => {
        mocks.start.mockResolvedValue(job('succeeded', { result }));
        open();
        await click('bt-start');
        expect(screen.queryByTestId('bt-undetermined')).toBeNull();
    });

    it('says refused nothing only from a result that counts zero', async () => {
        mocks.start.mockResolvedValue(job('succeeded', { result: { ...result, would_refuse: { steps: 0, runs: 0 }, by_reason: {}, samples: [] } }));
        open();
        await click('bt-start');
        expect(screen.getByTestId('bt-sentence')).toHaveTextContent('would have refused nothing');
        expect(screen.queryByTestId('bt-samples')).toBeNull();
    });

    it('drops the poll of an earlier job when a new one starts', async () => {
        mocks.start.mockResolvedValueOnce(job('running')).mockResolvedValueOnce(job('succeeded', { result }));
        mocks.get.mockResolvedValue(job('running'));
        open();
        await click('bt-start');
        // Poll in flight is replaced: the second start completes at once.
        act(() => { fireEvent.change(screen.getByTestId('bt-window'), { target: { value: '30' } }); });
        expect(screen.getByTestId('bt-start')).toBeDisabled();
    });

    it('stops polling when it is unmounted', async () => {
        mocks.start.mockResolvedValue(job('running'));
        mocks.get.mockResolvedValue(job('running'));
        const { unmount } = open();
        await click('bt-start');
        unmount();
        await tick(10000);
        expect(mocks.get).not.toHaveBeenCalled();
    });
});
