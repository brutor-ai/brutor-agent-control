/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Live runs view: every AI System's runs in flight (Mission Control) or
 * one system's (its Runs tab), each with its credential level and what that
 * attributes it to, and Stop for an administrator holding `run:abort`.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';

import LiveRunsPanel from '../LiveRunsPanel';
import { RUN_ABORT } from '../../../lib/liveRuns';
import type { LiveRun } from '../../../lib/aiSystemTypes';

const fetchLiveRuns = vi.fn();
const abortRun = vi.fn();
const granted = new Set<string>();
const toast = { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn(), showToast: vi.fn() };

vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ fetchLiveRuns, abortRun }) }));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: (p: string) => granted.has(p) }) }));
vi.mock('../../common/Toast', () => ({ useToast: () => toast }));

function run(overrides: Partial<LiveRun> = {}): LiveRun {
    return {
        root_task_id: 'task-live',
        ai_system_id: 'rg-claims',
        ai_system_name: 'Claims',
        resource_group_id: 'rg-claims-team',
        subject_id: 'u-42',
        subject_kind: 'end_user',
        client_label: null,
        agent_impl_name: 'claims-agent',
        agent_impl_version: '1.4.0',
        started_at: new Date(Date.now() - 300_000).toISOString(),
        last_step_at: new Date(Date.now() - 30_000).toISOString(),
        step_count: 3,
        llm_call_count: 2,
        tool_call_count: 1,
        error_count: 1,
        total_tokens: 30,
        total_cost_usd: 0.03,
        credential_assurance_min: 'bound_key',
        credential_mixed: true,
        credential_refs: ['token:idp:spiffe://claims', 'api_key:k-9'],
        credential_attribution: 'network',
        intervention: null,
        ...overrides,
    };
}

describe('LiveRunsPanel', () => {
    beforeEach(() => {
        fetchLiveRuns.mockReset();
        abortRun.mockReset();
        granted.clear();
        Object.values(toast).forEach((fn) => fn.mockReset());
    });

    it('lists every AI System\'s runs in flight with the credential level and attribution', async () => {
        fetchLiveRuns.mockResolvedValue({ runs: [run()], total: 1, window_seconds: 1800 });
        const open = vi.fn();
        render(<LiveRunsPanel setActiveTab={open} />);
        const row = await screen.findByTestId('live-run-task-live');
        expect(fetchLiveRuns).toHaveBeenCalledWith({ aiSystemId: undefined, windowSeconds: 1800, offset: 0, limit: 50 });
        expect(within(row).getByTestId('live-run-level-task-live')).toHaveTextContent('Bound key');
        expect(within(row).getByTestId('live-run-level-task-live')).toHaveTextContent('several credentials');
        expect(within(row).getByTestId('run-attribution-task-live')).toHaveTextContent('Network-attributed');
        expect(within(row).getByText('end_user u-42')).toBeInTheDocument();
        expect(within(row).getByText('claims-agent 1.4.0')).toBeInTheDocument();
        fireEvent.click(within(row).getByRole('button', { name: 'Claims' }));
        expect(open).toHaveBeenCalledWith('ai-systems:rg-claims:runs');
    });

    it('asks for one AI System\'s runs and leaves out the AI System column', async () => {
        fetchLiveRuns.mockResolvedValue({ runs: [run()], total: 1, window_seconds: 1800 });
        render(<LiveRunsPanel aiSystemId="rg-claims" />);
        await screen.findByTestId('live-run-task-live');
        expect(fetchLiveRuns).toHaveBeenCalledWith({ aiSystemId: 'rg-claims', windowSeconds: 1800, offset: 0, limit: 50 });
        expect(screen.queryByRole('columnheader', { name: 'AI System' })).toBeNull();
    });

    it('reaches the runs past the first page, and a wider window starts on page 1', async () => {
        const all = Array.from({ length: 70 }, (_, i) => run({ root_task_id: `task-${i}` }));
        fetchLiveRuns.mockImplementation((q: { offset: number; limit: number }) =>
            Promise.resolve({ runs: all.slice(q.offset, q.offset + q.limit), total: all.length, limit: q.limit, offset: q.offset, window_seconds: 1800 }),
        );
        render(<LiveRunsPanel />);
        expect(await screen.findByTestId('live-run-task-0')).toBeInTheDocument();
        expect(screen.queryByTestId('live-run-task-69')).toBeNull();
        expect(screen.getByTestId('live-runs-page')).toHaveTextContent('Page 1 of 2');

        fireEvent.click(screen.getByTestId('live-runs-next'));

        expect(await screen.findByTestId('live-run-task-69')).toBeInTheDocument();
        expect(fetchLiveRuns).toHaveBeenLastCalledWith({ aiSystemId: undefined, windowSeconds: 1800, offset: 50, limit: 50 });
        expect(screen.getByTestId('live-runs-range')).toHaveTextContent('Showing 51–70 of 70 runs.');

        fireEvent.change(screen.getByLabelText('Live window'), { target: { value: '7200' } });
        await waitFor(() =>
            expect(fetchLiveRuns).toHaveBeenLastCalledWith({ aiSystemId: undefined, windowSeconds: 7200, offset: 0, limit: 50 }),
        );
    });

    it('widens the window when asked', async () => {
        fetchLiveRuns.mockResolvedValue({ runs: [], total: 0, window_seconds: 1800 });
        render(<LiveRunsPanel />);
        await screen.findByTestId('live-runs-empty');
        fireEvent.change(screen.getByLabelText('Live window'), { target: { value: '7200' } });
        await waitFor(() => expect(fetchLiveRuns).toHaveBeenLastCalledWith({ aiSystemId: undefined, windowSeconds: 7200, offset: 0, limit: 50 }));
    });

    it('offers Stop only with the abort permission, and stops with a reason', async () => {
        fetchLiveRuns.mockResolvedValue({ runs: [run()], total: 1, window_seconds: 1800 });
        const { unmount } = render(<LiveRunsPanel />);
        await screen.findByTestId('live-run-task-live');
        expect(screen.queryByRole('button', { name: /Stop run/ })).toBeNull();
        unmount();

        granted.add(RUN_ABORT);
        abortRun.mockResolvedValue({ intervention: { id: 'ri-1' }, already_requested: false });
        render(<LiveRunsPanel />);
        fireEvent.click(await screen.findByRole('button', { name: /Stop run/ }));
        const dialog = await screen.findByTestId('abort-run-dialog');
        fireEvent.change(within(dialog).getByRole('textbox'), { target: { value: 'looping on one tool' } });
        fireEvent.click(within(dialog).getByRole('button', { name: /Stop run/ }));
        await waitFor(() => expect(abortRun).toHaveBeenCalledWith('task-live', 'looping on one tool'));
        expect(toast.success).toHaveBeenCalledWith('Stop requested', expect.any(String));
    });

    it('says whether an abort in force has bitten', async () => {
        fetchLiveRuns.mockResolvedValue({
            runs: [
                run({ root_task_id: 'a', intervention: { id: 'ri-1', status: 'requested', reason: 'x' } }),
                run({ root_task_id: 'b', intervention: { id: 'ri-2', status: 'effective', reason: 'y' } }),
            ],
            total: 2,
            window_seconds: 1800,
        });
        granted.add(RUN_ABORT);
        render(<LiveRunsPanel />);
        expect(await screen.findByTestId('live-run-intervention-a')).toHaveTextContent('Stop requested');
        expect(screen.getByTestId('live-run-intervention-b')).toHaveTextContent('Stopped at a step');
        expect(screen.queryByRole('button', { name: /Stop run/ })).toBeNull();
    });

    it('shows a run with no level and no AI System as such', async () => {
        fetchLiveRuns.mockResolvedValue({
            runs: [run({ ai_system_id: null, ai_system_name: null, credential_assurance_min: null,
                         credential_attribution: null, credential_mixed: false })],
            total: 1,
            window_seconds: 1800,
        });
        render(<LiveRunsPanel />);
        const row = await screen.findByTestId('live-run-task-live');
        expect(within(row).getByText('Unattributed')).toBeInTheDocument();
        expect(within(row).getByTestId('live-run-level-task-live')).toHaveTextContent('No level');
        expect(within(row).queryByTestId('run-attribution-task-live')).toBeNull();
    });

    it('says when the list cannot be read', async () => {
        fetchLiveRuns.mockRejectedValue(new Error('boom'));
        render(<LiveRunsPanel />);
        expect(await screen.findByRole('alert')).toHaveTextContent('boom');
    });
});
