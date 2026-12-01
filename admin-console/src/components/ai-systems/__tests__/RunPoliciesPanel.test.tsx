/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

const mocks = vi.hoisted(() => ({ list: vi.fn(), listExt: vi.fn(), del: vi.fn(), group: vi.fn(), life: vi.fn() }));
const auth = vi.hoisted(() => ({
    permissions: new Set<string>(['run_policy:read', 'run_policy:manage']),
    gatewayClient: {
        listRunPolicies: (...a: unknown[]): unknown => mocks.list(...a),
        listFactExtractors: (...a: unknown[]): unknown => mocks.listExt(...a),
        deleteRunPolicy: (...a: unknown[]): unknown => mocks.del(...a),
        fetchResourceGroup: (...a: unknown[]): unknown => mocks.group(...a),
        fetchAISystemLifecycle: (...a: unknown[]): unknown => mocks.life(...a),
    },
    hasPermission: (p: string): boolean => auth.permissions.has(p),
}));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => auth }));
vi.mock('../RunPolicyEditor', () => ({
    default: (p: { policy: { id: string } | null; initialRule?: { id: string }; onClose: () => void }) => (
        <div data-testid="editor-stub">{p.policy?.id ?? p.initialRule?.id ?? 'new'}<button type="button" data-testid="editor-close" onClick={p.onClose} /></div>
    ),
}));
vi.mock('../RunPolicyBacktestPanel', () => ({
    default: (p: { policyId: string | null; onOpenRun?: (id: string) => void }) => (
        <div data-testid="bt-stub">{p.policyId}<button type="button" data-testid="bt-stub-open" onClick={() => p.onOpenRun?.('run-1')} /></div>
    ),
}));

import RunPoliciesPanel from '../RunPoliciesPanel';
import { parseRunPolicyList } from '../../../lib/runPolicies';

const LIST = parseRunPolicyList({
    policies: [{ id: 'kyc', kind: 'requires', effect: 'deny', mode: 'enforce', enabled: true, version: 2, applies_to: { action: 'mcp:bank/*' }, hits_7d: { deny: 3, approval_required: 0, warn: 0, audit: 5 } }],
    named_actions: [{ pattern: 'mcp:bank/*' }], max_policies: 50,
});

describe('RunPoliciesPanel', () => {
    beforeEach(() => {
        auth.permissions = new Set(['run_policy:read', 'run_policy:manage']);
        mocks.list.mockResolvedValue(LIST);
        mocks.listExt.mockResolvedValue({ extractors: [], maxExtractors: 32 });
        mocks.group.mockResolvedValue({ server_configs: [] });
        mocks.life.mockReset().mockResolvedValue({ transitions: [] });
        mocks.del.mockReset().mockResolvedValue(undefined);
    });

    it('lists id, kind, effect, mode, version and the 7-day hits, and the durable chips', async () => {
        render(<RunPoliciesPanel aiSystemId="s1" />);
        const row = await screen.findByTestId('rp-row-kyc');
        expect(row).toHaveTextContent('requires');
        expect(row).toHaveTextContent('enforce');
        expect(row).toHaveTextContent('v2');
        expect(screen.getByTestId('rp-hits-kyc')).toHaveTextContent('3');
        expect(screen.getByTestId('rp-durable-mcp:bank/*')).toHaveTextContent(/Recorded durably/);
        expect(screen.getByTestId('rp-durable-note')).toHaveTextContent(/before/);
    });

    it('marks the policy a deep link selects, and says when it is not there', async () => {
        const { rerender } = render(<RunPoliciesPanel aiSystemId="s1" selectedPolicyId="kyc" />);
        expect(await screen.findByTestId('rp-row-kyc')).toHaveAttribute('aria-current', 'true');
        expect(screen.queryByTestId('rp-selected-missing')).toBeNull();
        rerender(<RunPoliciesPanel aiSystemId="s1" selectedPolicyId="gone" />);
        expect(await screen.findByTestId('rp-selected-missing')).toHaveTextContent('gone');
        expect(screen.getByTestId('rp-row-kyc')).not.toHaveAttribute('aria-current');
    });

    it('opens the editor for a new policy and for an existing one', async () => {
        render(<RunPoliciesPanel aiSystemId="s1" />);
        fireEvent.click(await screen.findByTestId('rp-new'));
        expect(screen.getByTestId('editor-stub')).toHaveTextContent('new');
        fireEvent.click(screen.getByTestId('rp-edit-kyc'));
        expect(screen.getByTestId('editor-stub')).toHaveTextContent('kyc');
    });

    it('deletes after a confirmation', async () => {
        render(<RunPoliciesPanel aiSystemId="s1" />);
        fireEvent.click(await screen.findByTestId('rp-delete-kyc'));
        expect(mocks.del).not.toHaveBeenCalled();
        fireEvent.click(screen.getByTestId('rp-delete-confirm'));
        await waitFor(() => expect(mocks.del).toHaveBeenCalledWith('s1', 'kyc'));
    });

    it('offers no write without run_policy:manage', async () => {
        auth.permissions = new Set(['run_policy:read']);
        render(<RunPoliciesPanel aiSystemId="s1" />);
        await screen.findByTestId('rp-row-kyc');
        expect(screen.queryByTestId('rp-new')).toBeNull();
        expect(screen.queryByTestId('rp-delete-kyc')).toBeNull();
        // Starting a backtest holds one of the tenant's job slots: a management action.
        expect(screen.queryByTestId('rp-backtest-kyc')).toBeNull();
    });

    it('says why the list is missing', async () => {
        mocks.list.mockRejectedValue(new Error('boom'));
        render(<RunPoliciesPanel aiSystemId="s1" />);
        expect(await screen.findByTestId('rp-load-error')).toHaveTextContent('boom');
    });

    it('opens a backtest under the row of a policy, for managers, and closes it again', async () => {
        auth.permissions = new Set(['run_policy:read', 'run_policy:manage']);
        const onOpenRun = vi.fn();
        render(<RunPoliciesPanel aiSystemId="s1" onOpenRun={onOpenRun} />);
        fireEvent.click(await screen.findByTestId('rp-backtest-kyc'));
        expect(screen.getByTestId('rp-backtest-row-kyc')).toHaveTextContent('kyc');
        fireEvent.click(screen.getByTestId('bt-stub-open'));
        expect(onOpenRun).toHaveBeenCalledWith('run-1');
        fireEvent.click(screen.getByTestId('rp-backtest-kyc'));
        expect(screen.queryByTestId('rp-backtest-row-kyc')).toBeNull();
    });

    it('opens the editor on a proposed rule and reports it handled when the editor closes', async () => {
        const handled = vi.fn();
        render(<RunPoliciesPanel aiSystemId="s1" proposedRule={{ id: 'proposed-tool-call-count-1', kind: 'at_most' }} onProposalHandled={handled} />);
        expect(await screen.findByTestId('editor-stub')).toHaveTextContent('proposed-tool-call-count-1');
        fireEvent.click(screen.getByTestId('editor-close'));
        expect(handled).toHaveBeenCalledTimes(1);
        fireEvent.click(screen.getByTestId('rp-new'));
        expect(screen.getByTestId('editor-stub')).toHaveTextContent('new');
    });

    describe('save-time checks', () => {
        const withChecks = (rules: object[]) =>
            mocks.list.mockResolvedValue(parseRunPolicyList({
                policies: rules.map((r) => ({ kind: 'requires', effect: 'deny', mode: 'audit', enabled: true, version: 1, ...r })),
                named_actions: [],
            }));
        const WARNING = { code: 'never_applies', severity: 'warning', message: 'Applies to nothing.', docs_url: 'u' };
        const BLOCKING = { code: 'unreachable_prerequisite', severity: 'blocking_in_enforce', message: 'Nobody can reach it.', docs_url: 'u' };

        it('shows the number of checks of a rule, and nothing for a clean one', async () => {
            withChecks([{ id: 'a', checks: [WARNING, WARNING] }, { id: 'b', checks: [] }]);
            render(<RunPoliciesPanel aiSystemId="s1" />);
            expect(await screen.findByTestId('rp-checks-count-a')).toHaveTextContent('2 checks');
            expect(screen.queryByTestId('rp-checks-count-b')).toBeNull();
            expect(screen.queryByTestId('rp-golive-a')).toBeNull();
        });

        it('marks the rules the lifecycle gate would refuse, with the gate\'s sentence', async () => {
            withChecks([{ id: 'a' }, { id: 'b' }]);
            mocks.life.mockResolvedValue({
                transitions: [{ to_stage: 'active', requirements: [{ key: 'run_policies_enforceable', satisfied: false, offending_policies: [{ policy_id: 'a', code: 'unreachable_prerequisite', reason: 'no_common_caller', message: 'Only keys reach it.' }] }] }],
            });
            render(<RunPoliciesPanel aiSystemId="s1" />);
            expect(await screen.findByTestId('rp-golive-a')).toHaveAttribute('title', 'Only keys reach it.');
            expect(screen.queryByTestId('rp-golive-b')).toBeNull();
        });

        it('marks an enabled enforce rule whose own checks block it, and no other mode', async () => {
            withChecks([
                { id: 'enf', mode: 'enforce', checks: [BLOCKING] },
                { id: 'aud', mode: 'audit', checks: [BLOCKING] },
                { id: 'off', mode: 'enforce', enabled: false, checks: [BLOCKING] },
                { id: 'adv', mode: 'enforce', checks: [WARNING] },
            ]);
            render(<RunPoliciesPanel aiSystemId="s1" />);
            expect(await screen.findByTestId('rp-golive-enf')).toBeInTheDocument();
            for (const id of ['aud', 'off', 'adv']) expect(screen.queryByTestId(`rp-golive-${id}`)).toBeNull();
        });

        it('lists the rules without a go-live badge when the lifecycle cannot be read', async () => {
            withChecks([{ id: 'a', checks: [WARNING] }]);
            mocks.life.mockRejectedValue(new Error('403'));
            render(<RunPoliciesPanel aiSystemId="s1" />);
            expect(await screen.findByTestId('rp-checks-count-a')).toBeInTheDocument();
            expect(screen.queryByTestId('rp-golive-a')).toBeNull();
        });
    });

    it('says the actions and the lifecycle gate could not be read, each with what the other side said', async () => {
        mocks.group.mockRejectedValue(new Error('group refused'));
        mocks.life.mockRejectedValue(new Error('gate refused'));
        render(<RunPoliciesPanel aiSystemId="s1" />);
        expect(await screen.findByText(/Failed to load the actions of the AI System.*group refused/)).toBeInTheDocument();
        expect(await screen.findByText(/Failed to load the lifecycle gate.*gate refused/)).toBeInTheDocument();
        expect(await screen.findByTestId('rp-row-kyc')).toBeInTheDocument();
    });
});
