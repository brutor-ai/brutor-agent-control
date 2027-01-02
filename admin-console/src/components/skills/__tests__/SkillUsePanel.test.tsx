/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "Used by": three counts on their own, who and where, a run to open, and an
 * honest word about how far back the records go.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';

import SkillUsePanel from '../SkillUsePanel';

const client = { getSkillUse: vi.fn(), listSkillUse: vi.fn() };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));
vi.mock('../../monitoring/TraceTimelineModal', () => ({ default: ({ rootTaskId }: { rootTaskId: string }) => <div data-testid="trace">{rootTaskId}</div> }));

const count = (n: number) => ({ count: n, callers: n ? 1 : 0, first_at: n ? '2026-12-01T10:00:00Z' : null, last_at: n ? '2026-12-20T10:00:00Z' : null });
const use = (over = {}) => ({ content_hash: 'a'.repeat(64), loads: count(3), script_runs: count(2), distributions: count(0), exports: count(4), records: { log_days: 90 }, versions: [], ...over });
const line = (over = {}) => ({ run_id: null, system: null, caller: null, callers: null, systems: null, loads: 3, script_runs: 2, distributions: 0, first_at: '2026-12-01T10:00:00Z', last_at: '2026-12-20T10:00:00Z', ...over });
const page = (entries: unknown[], total = entries.length) => ({ by: 'system', entries, total, limit: 20, offset: 0 });

beforeEach(() => {
    vi.clearAllMocks();
    client.getSkillUse.mockResolvedValue(use());
    client.listSkillUse.mockResolvedValue(page([line({ system: { id: 'g', name: 'Support Assistant', is_ai_system: true }, callers: 1 }), line({ system: { id: 'gone', name: null, is_ai_system: false } }), line()]));
});
afterEach(cleanup);

describe('SkillUsePanel', () => {
    it('shows the three counts and the AI Systems', async () => {
        render(<SkillUsePanel skillId="s1" />);
        expect(await screen.findByTestId('use-loads')).toHaveTextContent('3');
        expect(screen.getByTestId('use-runs')).toHaveTextContent('2');
        expect(screen.getByTestId('use-distributions')).toHaveTextContent('No record');
        expect(screen.getByTestId('use-exports')).toHaveTextContent('4');
        expect(screen.getByTestId('use-exports')).toHaveTextContent('1 administrator');
        const lines = await screen.findAllByTestId('use-entry');
        expect(lines[0]).toHaveTextContent('Support Assistant');
        expect(lines[0]).toHaveTextContent('3 loads, 2 script runs by 1 known caller');
        expect(lines[1]).toHaveTextContent('gone (deleted)');
        expect(lines[2]).toHaveTextContent('Outside any AI System');
        expect(screen.getByTestId('use-records')).toHaveTextContent('keeps 90 days');
        expect(client.getSkillUse).toHaveBeenCalledTimes(1);
        expect(client.listSkillUse).toHaveBeenCalledTimes(1);
    });

    it('opens a run', async () => {
        render(<SkillUsePanel skillId="s1" />);
        await screen.findAllByTestId('use-entry');
        client.listSkillUse.mockResolvedValue(page([line({ run_id: 'run-7', caller: { kind: 'agent', id: 'a', name: 'helper' }, callers: 1 })]));
        fireEvent.click(screen.getByTestId('use-by-run'));
        fireEvent.click(await screen.findByTestId('use-open-run'));
        expect(screen.getByTestId('trace')).toHaveTextContent('run-7');
        expect(client.listSkillUse).toHaveBeenLastCalledWith('s1', 'run', 0);
    });

    it('names callers by what they are, and one that was not recorded', async () => {
        render(<SkillUsePanel skillId="s1" />);
        await screen.findAllByTestId('use-entry');
        client.listSkillUse.mockResolvedValue(page([
            line({ caller: { kind: 'user', id: '7', name: 'kim' }, systems: 2 }), line({ caller: { kind: 'api_key', id: 'k', name: null } }), line()], 41));
        fireEvent.click(screen.getByTestId('use-by-caller'));
        await waitFor(() => expect(screen.getAllByTestId('use-entry')[0]).toHaveTextContent('Person kim'));
        const [, key, unknown] = screen.getAllByTestId('use-entry');
        expect(key).toHaveTextContent('API key k (deleted)');
        expect(unknown).toHaveTextContent('A caller that was not recorded');
        fireEvent.click(screen.getByTestId('use-older'));
        await waitFor(() => expect(client.listSkillUse).toHaveBeenLastCalledWith('s1', 'caller', 20));
    });

    it('never says "never used"', async () => {
        client.getSkillUse.mockResolvedValue(use({ loads: count(0), script_runs: count(0), records: { log_days: null } }));
        client.listSkillUse.mockResolvedValue(page([]));
        const { container } = render(<SkillUsePanel skillId="s1" />);
        expect(await screen.findByTestId('use-empty')).toHaveTextContent('No use of this version is recorded');
        expect(container.textContent).not.toMatch(/never/i);
    });

    it('says a draft has no use, and says when it could not be read', async () => {
        client.getSkillUse.mockResolvedValue(use({ content_hash: null }));
        render(<SkillUsePanel skillId="s1" />);
        expect(await screen.findByTestId('use-draft')).toBeInTheDocument();
        cleanup();
        client.getSkillUse.mockRejectedValue(new Error('no answer'));
        render(<SkillUsePanel skillId="s2" />);
        expect((await screen.findAllByTestId('read-failed'))[0]).toHaveTextContent('no answer');
    });
});
