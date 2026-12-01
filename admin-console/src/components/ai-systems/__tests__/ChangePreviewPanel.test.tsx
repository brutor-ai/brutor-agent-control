/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';

const mockOptions = vi.fn();
const mockCreate = vi.fn();
const mockList = vi.fn();
const mockGet = vi.fn();
const mockReplay = vi.fn();
const mockApply = vi.fn();
const mockDiscard = vi.fn();

vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({
        getChangeOptions: mockOptions,
        createChangePreview: mockCreate,
        listChangePreviews: mockList,
        getChangePreview: mockGet,
        replayChangePreview: mockReplay,
        applyChangePreview: mockApply,
        discardChangePreview: mockDiscard,
    }),
}));

import ChangePreviewPanel from '../ChangePreviewPanel';
import { CHANGE_LABELS, describeOp } from '../../../lib/changePreview';

const OPTIONS = {
    autonomy_level: 'autonomous',
    autonomy_levels: ['approval_required', 'autonomous', 'restricted', 'suspended'],
    operations: ['set_autonomy_level' as const],
    bound_models: [{ id: 'm-live', name: 'gpt-4o' }],
    other_models: [{ id: 'm-new', name: 'gpt-5' }],
    bound_server_configs: [],
    other_server_configs: [],
    agents: [
        { id: 'agent-1', name: 'refunds', default_deny: true, grants: [{ id: 'g1', action_type: 'mcp_tool', target: '*', effect: 'allow' }] },
    ],
    other_agents: [],
};

function preview(overrides: Record<string, unknown> = {}) {
    return {
        id: 'cpv-1',
        ai_system_id: 'sys',
        status: 'open',
        note: 'tighten refunds',
        changes: [{ op: 'set_autonomy_level', level: 'approval_required' }],
        base_hash: 'sha256:a',
        draft_hash: 'sha256:b',
        diff_summary: { narrowed: [{ detail: 'autonomy' }], widened: [] },
        agents_also_act_for: {},
        expires_at: '2026-11-29T00:00:00Z',
        replay: null,
        ...overrides,
    };
}

const FINISHED = {
    suite_id: 'suite-1',
    suite_name: 'prod',
    base_run: {},
    draft_run: {},
    finished: true,
    counts: { blocked: 1, unchanged: 2 },
    cases: [
        {
            case_id: 'c-1',
            change: 'blocked',
            is_critical: true,
            source_run_id: 'run-77',
            steps: [{ index: 2, target: 'refund', base: 'allowed', draft: 'denied', reason: 'refund denied' }],
        },
        { case_id: 'c-2', change: 'unchanged', is_critical: false, steps: [] },
    ],
};

describe('ChangePreviewPanel', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        mockOptions.mockResolvedValue(OPTIONS);
        mockList.mockResolvedValue({ previews: [], total: 0 });
    });

    it('drafts a change and builds a preview without saving anything', async () => {
        mockCreate.mockResolvedValue(preview());
        render(<ChangePreviewPanel aiSystemId="sys" />);
        fireEvent.click(screen.getByTestId('toggle-preview-form'));
        await waitFor(() => expect(mockOptions).toHaveBeenCalled());
        await screen.findByRole('option', { name: 'suspended' });
        fireEvent.change(screen.getByTestId('op-level'), { target: { value: 'approval_required' } });
        fireEvent.click(screen.getByTestId('add-op'));
        expect(screen.getByTestId('drafted-ops').textContent).toContain('Autonomy level: approval_required');
        fireEvent.click(screen.getByTestId('build-preview'));
        await waitFor(() =>
            expect(mockCreate).toHaveBeenCalledWith('sys', [{ op: 'set_autonomy_level', level: 'approval_required' }], undefined)
        );
        expect(await screen.findByTestId('preview-detail')).toBeTruthy();
        expect(screen.getByTestId('preview-diff').textContent).toContain('narrows 1');
    });

    it('replays the preview and shows which recorded tasks the change would block', async () => {
        mockList.mockResolvedValue({ previews: [preview()], total: 1 });
        mockGet.mockResolvedValueOnce(preview()).mockResolvedValue(preview({ replay: FINISHED }));
        mockReplay.mockResolvedValue({ preview_id: 'cpv-1', suite_id: 'suite-1', base_run_id: 'b', draft_run_id: 'd' });
        render(<ChangePreviewPanel aiSystemId="sys" pollMs={10} />);
        fireEvent.click(await screen.findByTestId('open-preview-cpv-1'));
        fireEvent.click(await screen.findByTestId('replay-preview'));
        await waitFor(() => expect(mockReplay).toHaveBeenCalledWith('sys', 'cpv-1'));
        const blocked = await screen.findByTestId('case-change-c-1');
        expect(blocked.textContent).toContain(CHANGE_LABELS.blocked.label);
        expect(blocked.textContent).toContain('critical');
        expect(blocked.textContent).toContain('Step 3 (refund): allowed now, denied with the change: refund denied');
        expect(screen.getByTestId('change-count-blocked').textContent).toContain('1');
        // An unchanged case is counted, not listed.
        expect(screen.queryByTestId('case-change-c-2')).toBeNull();
        // The wording never claims the task would have failed: the agent might take another route.
        expect(screen.getByTestId('preview-comparison').textContent).toContain('the agent might take another route');
    });

    it('applies only after a confirmation that says what the replay found', async () => {
        mockList.mockResolvedValue({ previews: [preview()], total: 1 });
        mockGet.mockResolvedValue(preview({ replay: FINISHED }));
        mockApply.mockResolvedValue(preview({ status: 'applied', applied_by: 'admin' }));
        render(<ChangePreviewPanel aiSystemId="sys" />);
        fireEvent.click(await screen.findByTestId('open-preview-cpv-1'));
        fireEvent.click(await screen.findByTestId('apply-preview'));
        expect(mockApply).not.toHaveBeenCalled();
        expect(screen.getByTestId('confirm-apply').textContent).toContain('1 recorded task it would block');
        fireEvent.click(screen.getByTestId('confirm-apply-button'));
        await waitFor(() => expect(mockApply).toHaveBeenCalledWith('sys', 'cpv-1'));
        expect(await screen.findByTestId('preview-applied')).toBeTruthy();
    });

    it('a stale preview can be neither replayed nor applied', async () => {
        mockList.mockResolvedValue({ previews: [preview({ status: 'stale' })], total: 1 });
        mockGet.mockResolvedValue(preview({ status: 'stale' }));
        render(<ChangePreviewPanel aiSystemId="sys" />);
        fireEvent.click(await screen.findByTestId('open-preview-cpv-1'));
        expect(await screen.findByTestId('preview-stale')).toBeTruthy();
        expect(screen.getByTestId('replay-preview')).toBeDisabled();
        expect(screen.getByTestId('apply-preview')).toBeDisabled();
    });

    it('says when an agent of the change acts for other AI Systems', async () => {
        mockList.mockResolvedValue({ previews: [preview()], total: 1 });
        mockGet.mockResolvedValue(preview({ agents_also_act_for: { 'agent-1': ['billing'] } }));
        render(<ChangePreviewPanel aiSystemId="sys" />);
        fireEvent.click(await screen.findByTestId('open-preview-cpv-1'));
        expect((await screen.findByTestId('shared-agents')).textContent).toContain('agent-1 also acts for billing');
    });

    it('describes every operation by name', () => {
        expect(describeOp({ op: 'unbind_llm_model', llm_model_id: 'm-live' }, OPTIONS)).toBe('Unbind model gpt-4o');
        expect(
            describeOp({ op: 'add_agent_grant', agent_id: 'agent-1', action_type: 'mcp_tool', target: 'refund', effect: 'deny' }, OPTIONS)
        ).toBe('refunds: deny mcp_tool refund');
        expect(describeOp({ op: 'set_agent_default_deny', agent_id: 'agent-1', default_deny: false }, OPTIONS)).toBe(
            'refunds: allow what no grant matches'
        );
    });
});
