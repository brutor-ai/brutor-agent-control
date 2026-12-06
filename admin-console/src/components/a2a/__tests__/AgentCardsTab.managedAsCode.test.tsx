/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The agent-card list wired to "managed as code": the card a configuration
 * stack owns (an `AgentCard` document) is badged, and editing, signing or
 * deleting it asks first; the others act at once.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';

const gatewayClient = {
    listA2AAgentCards: vi.fn(),
    getA2AAgentCard: vi.fn(),
    deleteA2AAgentCard: vi.fn(),
    signA2AAgentCard: vi.fn(),
    getA2ASettings: vi.fn(),
    fetchGroupHierarchyTree: vi.fn(),
    getAgentIdentity: vi.fn(),
    fetchConfigOwnership: vi.fn(),
};
const auth = { gatewayClient, hasPermission: () => true };
const toast = { success: vi.fn(), error: vi.fn(), info: vi.fn(), warning: vi.fn() };
const confirm = vi.fn(() => Promise.resolve(true));

vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => auth }));
vi.mock('../../common/Toast', () => ({ useToast: () => toast }));
vi.mock('../../common/ConfirmationDialog', async (importOriginal) => ({
    ...(await importOriginal<typeof import('../../common/ConfirmationDialog')>()),
    useConfirm: () => confirm,
}));
vi.mock('../AgentCardEditDialog', () => ({
    default: ({ initial }: { initial: { name: string } }) => <div data-testid="edit">editing {initial.name}</div>,
}));
vi.mock('../AgentCardCreateDialog', () => ({ default: () => null }));
vi.mock('../AgentCardImportModal', () => ({ CardIcon: () => <span />, default: () => null }));
vi.mock('../AgentCardEndpointModal', () => ({ default: () => null }));

import AgentCardsTab from '../AgentCardsTab';

const CARD = (id: string, name: string) => ({
    id, tenant_id: 't-1', name, version: '1.0', description: 'd', enabled: true, trust_tier: 'unsigned',
    capability_count: 1, groups: [], health_status: 'healthy', health_check_error: null,
    last_health_check_at: null, updated_at: '2026-11-27T00:00:00Z',
});

function rowOf(name: string): HTMLElement {
    const row = screen.getByText(name).closest('tr');
    if (!row) throw new Error(`no row for ${name}`);
    return row;
}

function pickFromMenu(name: string, item: string) {
    fireEvent.click(within(rowOf(name)).getByRole('button', { name: 'Card actions' }));
    const matches = screen.getAllByRole('button', { name: item });
    fireEvent.click(matches[matches.length - 1]);
}

describe('AgentCardsTab, managed as code', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        gatewayClient.listA2AAgentCards.mockResolvedValue({ cards: [CARD('card-1', 'Refund'), CARD('card-2', 'Other')] });
        gatewayClient.getA2AAgentCard.mockImplementation((id: string) =>
            Promise.resolve({ ...CARD(id, id === 'card-1' ? 'Refund' : 'Other'), card_json: {}, capabilities: [] }));
        gatewayClient.fetchGroupHierarchyTree.mockResolvedValue({ tree: [] });
        gatewayClient.deleteA2AAgentCard.mockResolvedValue({});
        gatewayClient.fetchConfigOwnership.mockResolvedValue({
            resources: [{ kind: 'AgentCard', name: 'refund', resourceId: 'card-1', stack: 'agents', appliedAt: null, appliedBy: null, generatedBy: null }],
        });
    });
    afterEach(() => cleanup());

    it('badges the owned card only and asks before deleting it', async () => {
        render(<AgentCardsTab />);
        await screen.findByText('Refund');
        await waitFor(() => expect(within(rowOf('Refund')).getByTestId('managed-as-code-badge')).toBeTruthy());
        expect(gatewayClient.fetchConfigOwnership).toHaveBeenCalledWith('AgentCard');
        expect(within(rowOf('Other')).queryByTestId('managed-as-code-badge')).toBeNull();

        pickFromMenu('Refund', 'Delete');
        expect(confirm).not.toHaveBeenCalled();
        fireEvent.click(screen.getByText('Delete anyway'));
        await waitFor(() => expect(gatewayClient.deleteA2AAgentCard).toHaveBeenCalledWith('card-1'));
    });

    it('edits the unowned card at once', async () => {
        render(<AgentCardsTab />);
        await screen.findByText('Other');
        await waitFor(() => expect(within(rowOf('Refund')).getByTestId('managed-as-code-badge')).toBeTruthy());
        pickFromMenu('Other', 'Edit');
        expect(await screen.findByTestId('edit')).toHaveTextContent('editing Other');
        expect(screen.queryByText('Edit a resource managed as code?')).toBeNull();
    });
});
