/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

const mocks = vi.hoisted(() => ({ propose: vi.fn<(...a: unknown[]) => Promise<unknown>>() }));
const gateway = vi.hoisted(() => ({
    fetchAISystemDrift: () => Promise.resolve({ events: [], total: 0, open_count: 0, unexplained_count: 0 }),
    fetchAISystemBaselines: () =>
        Promise.resolve({
            baselines: [
                { id: 'b1', ai_system_id: 's', metric_key: 'tool_call_count', bucket: 'all', distribution: {}, sample_count: 90, state: 'ready', is_ready: true },
                { id: 'b2', ai_system_id: 's', metric_key: 'tool_mix', bucket: 'all', distribution: {}, sample_count: 90, state: 'ready', is_ready: true },
                { id: 'b3', ai_system_id: 's', metric_key: 'cost_per_run', bucket: 'all', distribution: {}, sample_count: 90, state: 'ready', is_ready: true },
                { id: 'b4', ai_system_id: 's', metric_key: 'tool_call_count', bucket: 'all', caller_system_id: 'other', distribution: {}, sample_count: 9, state: 'ready', is_ready: true },
                { id: 'b5', ai_system_id: 's', metric_key: 'action_count', bucket: 'all', distribution: {}, sample_count: 90, state: 'ready', is_ready: true },
            ],
            total: 5, learning: 0,
        }),
    fetchAISystemBaselineEpochs: () => Promise.resolve({ epochs: [], total: 0 }),
    fetchAISystemIncidentWindows: () => Promise.resolve({ windows: [], total: 0 }),
    acknowledgeDriftEvent: () => Promise.resolve(),
    closeDriftEvent: () => Promise.resolve(),
}));
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => gateway }));
const session = vi.hoisted(() => ({ gatewayClient: { proposeRunPolicies: (...a: unknown[]): Promise<unknown> => mocks.propose(...a) } }));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => session }));

import DriftPanel from '../DriftPanel';
import { parseProposal } from '../../../lib/runPolicyBacktest';

const backtest = {
    policy_id: 'p', window_days: 14, evaluated_runs: 80, evaluated_steps: 800, max_runs: 2000, truncated: false,
    would_refuse: { steps: 2, runs: 1 }, would_hold: { steps: 0, runs: 0 }, would_warn: { steps: 0, runs: 0 },
    newly_refused: { steps: 2, runs: 1 }, by_reason: { limit_reached: 2 }, unreadable_runs: 0, unreadable_steps: 0, samples: [],
};
const toolCalls = parseProposal({
    window_days: 14, runs: 80,
    drafts: [{ definition: { id: 'proposed-tool-call-count-1', kind: 'at_most', n: 12 }, rationale: { metric_key: 'tool_call_count', p99: 9, margin: 0.2, share: null }, backtest }],
});
const cost = parseProposal({
    window_days: 14, runs: 80, drafts: [],
    envelope_draft: { term: 'max_cost_per_run', value: 250, rationale: { metric_key: 'cost_per_run', p99: 208, margin: 0.2 }, runs_above: 3 },
});

beforeEach(() => mocks.propose.mockReset());

describe('Propose a policy', () => {
    it('lists the three baselines once each and offers the button only to a manager', async () => {
        const { rerender } = render(<DriftPanel aiSystemId="s" onOpenProposal={vi.fn()} />);
        await screen.findByTestId('drift-baselines');
        expect(screen.getByTestId('baseline-row-tool_call_count')).toBeInTheDocument();
        expect(screen.queryByTestId('baseline-row-action_count')).toBeNull();
        expect(screen.queryByTestId('propose-tool_call_count')).toBeNull();
        rerender(<DriftPanel aiSystemId="s" canPropose onOpenProposal={vi.fn()} />);
        expect(screen.getByTestId('propose-tool_call_count')).toBeInTheDocument();
        expect(screen.getByTestId('propose-tool_mix')).toBeInTheDocument();
        expect(screen.getByTestId('propose-cost_per_run')).toBeInTheDocument();
    });

    it('proposes, shows the rationale and the backtest of each draft, and opens one in the editor', async () => {
        mocks.propose.mockResolvedValue(toolCalls);
        const open = vi.fn();
        render(<DriftPanel aiSystemId="s" canPropose onOpenProposal={open} />);
        fireEvent.click(await screen.findByTestId('propose-tool_call_count'));
        expect(mocks.propose).toHaveBeenCalledWith('s', 'tool_call_count', 14, 0.2);
        const draft = await screen.findByTestId('pp-draft-proposed-tool-call-count-1');
        expect(draft).toHaveTextContent('99th percentile of calls per run is 9 over 80 runs');
        expect(draft).toHaveTextContent('This rule would have refused 2 calls in 1 run (of 80 runs in the last 14 days).');
        fireEvent.click(screen.getByTestId('pp-use-proposed-tool-call-count-1'));
        expect(open).toHaveBeenCalledWith({ rule: { id: 'proposed-tool-call-count-1', kind: 'at_most', n: 12 } });
        expect(screen.queryByTestId('pp-dialog')).toBeNull();
    });

    it('asks again for another window and margin', async () => {
        mocks.propose.mockResolvedValue(toolCalls);
        render(<DriftPanel aiSystemId="s" canPropose onOpenProposal={vi.fn()} />);
        fireEvent.click(await screen.findByTestId('propose-tool_call_count'));
        await screen.findByTestId('pp-summary');
        fireEvent.change(screen.getByTestId('pp-window'), { target: { value: '30' } });
        await waitFor(() => expect(mocks.propose).toHaveBeenLastCalledWith('s', 'tool_call_count', 30, 0.2));
        fireEvent.change(screen.getByTestId('pp-margin'), { target: { value: '0.5' } });
        await waitFor(() => expect(mocks.propose).toHaveBeenLastCalledWith('s', 'tool_call_count', 30, 0.5));
    });

    it('offers no margin for the tool mix, whose draft has no percentile, and words its rationale by share', async () => {
        mocks.propose.mockResolvedValue(parseProposal({
            window_days: 14, runs: 80,
            drafts: [{ definition: { id: 'proposed-tool-mix-1', kind: 'exclusive' }, rationale: { metric_key: 'tool_mix', p99: null, margin: 0.2, share: 0.25 }, backtest }],
        }));
        render(<DriftPanel aiSystemId="s" canPropose onOpenProposal={vi.fn()} />);
        fireEvent.click(await screen.findByTestId('propose-tool_mix'));
        expect(await screen.findByTestId('pp-rationale')).toHaveTextContent('never ran in the same run (the rarer in 25 % of 80 runs)');
        expect(screen.queryByTestId('pp-margin')).toBeNull();
    });

    it('opens the envelope with the proposed ceiling in dollars, saying how many runs it would have cut', async () => {
        mocks.propose.mockResolvedValue(cost);
        const open = vi.fn();
        render(<DriftPanel aiSystemId="s" canPropose onOpenProposal={open} />);
        fireEvent.click(await screen.findByTestId('propose-cost_per_run'));
        expect(await screen.findByTestId('pp-runs-above')).toHaveTextContent('3 of 80 runs');
        expect(screen.getByTestId('pp-envelope')).toHaveTextContent('$2.50');
        fireEvent.click(screen.getByTestId('pp-use-envelope'));
        expect(open).toHaveBeenCalledWith({ envelope: { max_cost_per_run_usd: '2.5' } });
    });

    it('says too few runs, and nothing to propose', async () => {
        mocks.propose.mockRejectedValueOnce({ status: 422, details: { detail: { code: 'not_enough_runs', runs: 12, needed: 50 } } });
        render(<DriftPanel aiSystemId="s" canPropose onOpenProposal={vi.fn()} />);
        fireEvent.click(await screen.findByTestId('propose-tool_call_count'));
        expect(await screen.findByTestId('pp-error')).toHaveTextContent(/12 runs.*at least 50/);
        mocks.propose.mockResolvedValueOnce(parseProposal({ window_days: 14, runs: 80, drafts: [] }));
        fireEvent.change(screen.getByTestId('pp-window'), { target: { value: '30' } });
        expect(await screen.findByTestId('pp-none')).toBeInTheDocument();
        expect(screen.queryByTestId('pp-error')).toBeNull();
    });

    it('says an unavailable service as a retry, never as nothing to propose', async () => {
        mocks.propose.mockRejectedValueOnce({ status: 503 });
        render(<DriftPanel aiSystemId="s" canPropose onOpenProposal={vi.fn()} />);
        fireEvent.click(await screen.findByTestId('propose-tool_call_count'));
        expect(await screen.findByTestId('pp-error')).toHaveTextContent(/not available/);
        expect(screen.queryByTestId('pp-none')).toBeNull();
    });
});
