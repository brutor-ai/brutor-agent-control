/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A page wired to "managed as code": the argument-policy list marks the
 * policy a configuration stack owns, warns before editing or deleting it,
 * and goes on only on "Edit anyway" / "Delete anyway". An ownership read the
 * caller may not make (403) marks nothing and blocks nothing.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';

import { GatewayAPIError } from '../../../lib/gatewayApi/base';

const gatewayClient = { fetchConfigOwnership: vi.fn() };
const gateway = {
    listArgumentPolicies: vi.fn(),
    deleteArgumentPolicy: vi.fn(),
    gatewayClient,
};
const toast = { success: vi.fn(), error: vi.fn(), warning: vi.fn() };

vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => gateway }));
vi.mock('../../common/Toast', () => ({ useToast: () => toast }));
vi.mock('../../common/GroupTreeDisplay', () => ({ default: () => null }));
vi.mock('../ArgumentPolicyForm', () => ({
    default: (p: { policy: { name: string } | null }) => (
        <div data-testid="form">{p.policy ? `editing ${p.policy.name}` : 'creating'}</div>
    ),
}));

import ArgumentPoliciesTab from '../ArgumentPoliciesTab';

const POLICY = (id: string, name: string) => ({
    id, name, target: 'db.query', argument_key: 'sql', analyzer: 'sql', surface: 'mcp_input', severity: 'deny', rules: [], enabled: true,
});
const rowOf = (name: string) => screen.getByText(name).closest('tr') as HTMLElement;

describe('ArgumentPoliciesTab, managed as code', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        gateway.listArgumentPolicies.mockResolvedValue({
            policies: [POLICY('a1', 'no-writes'), POLICY('a2', 'ssrf')],
            severities_by_surface: { mcp_input: ['deny'] },
            create_surfaces: ['mcp_input'],
        });
        gatewayClient.fetchConfigOwnership.mockResolvedValue({
            resources: [{ kind: 'ArgumentPolicy', name: 'no-writes', resourceId: 'a1', stack: 'lending', appliedAt: null, appliedBy: null, generatedBy: null }],
        });
    });
    afterEach(() => cleanup());

    it('badges the owned policy only, and asks before editing it', async () => {
        render(<ArgumentPoliciesTab />);
        await screen.findByText('no-writes');
        await waitFor(() => expect(within(rowOf('no-writes')).getByTestId('managed-as-code-badge')).toBeInTheDocument());
        expect(gatewayClient.fetchConfigOwnership).toHaveBeenCalledWith('ArgumentPolicy');
        expect(within(rowOf('ssrf')).queryByTestId('managed-as-code-badge')).toBeNull();

        // The unowned one opens at once.
        fireEvent.click(within(rowOf('ssrf')).getByTitle('Edit policy'));
        expect(screen.getByTestId('form')).toHaveTextContent('editing ssrf');
        cleanup();

        render(<ArgumentPoliciesTab />);
        await screen.findByText('no-writes');
        await waitFor(() => expect(within(rowOf('no-writes')).getByTestId('managed-as-code-badge')).toBeInTheDocument());
        fireEvent.click(within(rowOf('no-writes')).getByTitle('Edit policy'));
        expect(screen.getByText('Edit a resource managed as code?')).toBeInTheDocument();
        expect(screen.queryByTestId('form')).toBeNull();
        fireEvent.click(screen.getByText('Edit anyway'));
        expect(screen.getByTestId('form')).toHaveTextContent('editing no-writes');
    });

    it('asks before deleting the owned policy; Cancel deletes nothing', async () => {
        render(<ArgumentPoliciesTab />);
        await screen.findByText('no-writes');
        await waitFor(() => expect(within(rowOf('no-writes')).getByTestId('managed-as-code-badge')).toBeInTheDocument());
        fireEvent.click(within(rowOf('no-writes')).getByTitle('Delete policy'));
        expect(screen.getByText('Delete a resource managed as code?')).toBeInTheDocument();
        fireEvent.click(screen.getByText('Cancel'));
        expect(screen.queryByText('Delete a resource managed as code?')).toBeNull();
        expect(gateway.deleteArgumentPolicy).not.toHaveBeenCalled();
    });

    it('a 403 from the ownership read shows no badge and edits without a question', async () => {
        gatewayClient.fetchConfigOwnership.mockRejectedValue(new GatewayAPIError('Permission required', 403));
        render(<ArgumentPoliciesTab />);
        await screen.findByText('no-writes');
        await waitFor(() => expect(gatewayClient.fetchConfigOwnership).toHaveBeenCalled());
        expect(screen.queryByTestId('managed-as-code-badge')).toBeNull();
        fireEvent.click(within(rowOf('no-writes')).getByTitle('Edit policy'));
        expect(screen.queryByText('Edit a resource managed as code?')).toBeNull();
        expect(screen.getByTestId('form')).toHaveTextContent('editing no-writes');
    });
});
