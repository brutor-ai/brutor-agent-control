/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The agent identity that serves a card's agent: picked from the tenant's
 * live identities, sent with the create and the update, and a refusal said
 * in words. Without one, a delegation to the card where a depth limit
 * applies is refused, and the dialog says so.
 */

import { describe, it, expect, vi, afterEach, beforeEach } from 'vitest';
import { render, screen, cleanup, fireEvent, waitFor, within } from '@testing-library/react';

const gatewayClient = {
    listGuardrailConfigs: vi.fn().mockResolvedValue({ guardrails: [] }),
    listAgentIdentities: vi.fn(),
    createA2AAgentCard: vi.fn(),
    updateA2AAgentCard: vi.fn(),
};
const gateway = { gatewayClient };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => gateway }));
// The fact-source trust toggle reads the session; this file is about something else.
vi.mock('../../common/FactSourceTrustToggle', () => ({ default: () => null }));

import { AgentCardEditDialog } from '../AgentCardEditDialog';
import type { AgentCardDetailResponse } from '../../../lib/a2aTypes';

const AGENTS = [
    { id: 'agent-1', name: 'billing-bot', status: 'active', revoked_at: null, deleted_at: null },
    { id: 'agent-2', name: 'paused-bot', status: 'suspended', revoked_at: null, deleted_at: null },
    { id: 'agent-3', name: 'gone-bot', status: 'deleted', revoked_at: null, deleted_at: '2026-11-01T00:00:00Z' },
    { id: 'agent-4', name: 'revoked-bot', status: 'active', revoked_at: '2026-11-02T00:00:00Z', deleted_at: null },
];

const CARD = {
    id: 'card-1', name: 'Billing agent', version: '1.0', description: '', trust_tier: 'tenant_signed', enabled: true,
    card_json: {}, capabilities: [], serving_agent_id: null,
} as unknown as AgentCardDetailResponse;

beforeEach(() => {
    vi.clearAllMocks();
    gatewayClient.listAgentIdentities.mockResolvedValue({ agents: AGENTS, total: AGENTS.length });
    gatewayClient.createA2AAgentCard.mockResolvedValue({ id: 'card-9' });
    gatewayClient.updateA2AAgentCard.mockResolvedValue({});
});
afterEach(cleanup);

const picker = () => screen.getByTestId<HTMLSelectElement>('serving-agent-picker');

describe('AgentCardEditDialog: the serving agent identity', () => {
    it('offers the tenant\'s live identities, suspended ones included, and none deleted or revoked', async () => {
        render(<AgentCardEditDialog initial={CARD} onClose={vi.fn()} onSaved={vi.fn()} />);
        await waitFor(() => expect(within(picker()).getAllByRole('option')).toHaveLength(3));
        expect(within(picker()).getAllByRole('option').map((o) => o.textContent)).toEqual([
            'None',
            'billing-bot',
            'paused-bot (suspended)',
        ]);
    });

    it('says why it matters while none is chosen', async () => {
        render(<AgentCardEditDialog initial={CARD} onClose={vi.fn()} onSaved={vi.fn()} />);
        const help = await screen.findByTestId('serving-agent-help');
        expect(help).toHaveTextContent('delegation depth');
        expect(screen.getByTestId('serving-agent-none')).toHaveTextContent('refused');
    });

    it('sends the identity with the update, and null to unbind it', async () => {
        const onSaved = vi.fn();
        render(<AgentCardEditDialog initial={{ ...CARD, serving_agent_id: 'agent-1' }} onClose={vi.fn()} onSaved={onSaved} />);
        await waitFor(() => expect(picker().value).toBe('agent-1'));
        fireEvent.change(picker(), { target: { value: '' } });
        fireEvent.click(screen.getByRole('button', { name: 'Save Changes' }));
        await waitFor(() => expect(onSaved).toHaveBeenCalled());
        expect(gatewayClient.updateA2AAgentCard).toHaveBeenCalledWith('card-1', expect.objectContaining({ name: 'Billing agent' }), {
            serving_agent_id: null,
        });
    });

    it('sends the identity with the create', async () => {
        const onSaved = vi.fn();
        render(<AgentCardEditDialog initial={null} onClose={vi.fn()} onSaved={onSaved} />);
        fireEvent.change(screen.getByPlaceholderText('billing-agent'), { target: { value: 'Billing agent' } });
        await waitFor(() => expect(within(picker()).getAllByRole('option')).toHaveLength(3));
        fireEvent.change(picker(), { target: { value: 'agent-1' } });
        fireEvent.click(screen.getByRole('button', { name: 'Create Card' }));
        await waitFor(() => expect(onSaved).toHaveBeenCalled());
        expect(gatewayClient.createA2AAgentCard).toHaveBeenCalledWith(expect.objectContaining({ serving_agent_id: 'agent-1' }));
    });

    it('keeps a stored identity that is no longer offered visible, by its id', async () => {
        render(<AgentCardEditDialog initial={{ ...CARD, serving_agent_id: 'agent-3' }} onClose={vi.fn()} onSaved={vi.fn()} />);
        await waitFor(() => expect(picker().value).toBe('agent-3'));
        // Before the identities load the option is the bare id; the suffix exists only once they settled.
        await waitFor(() => expect(within(picker()).getByRole('option', { name: /agent-3/ })).toHaveTextContent('not a live identity'));
    });

    it('says a refused identity in words', async () => {
        gatewayClient.updateA2AAgentCard.mockRejectedValue(
            Object.assign(new Error('422'), {
                details: {
                    detail: {
                        code: 'serving_agent_invalid',
                        message: "The agent identity 'agent-4' is revoked: a card's serving agent must be a live identity",
                        reason: 'revoked',
                        serving_agent_id: 'agent-4',
                    },
                },
            }),
        );
        render(<AgentCardEditDialog initial={CARD} onClose={vi.fn()} onSaved={vi.fn()} />);
        await waitFor(() => expect(within(picker()).getAllByRole('option')).toHaveLength(3));
        fireEvent.change(picker(), { target: { value: 'agent-1' } });
        fireEvent.click(screen.getByRole('button', { name: 'Save Changes' }));
        expect(await screen.findByText(/agent-4 is revoked/)).toBeInTheDocument();
    });

    it('says when the identities cannot be read, and keeps the stored one', async () => {
        gatewayClient.listAgentIdentities.mockRejectedValue(new Error('down'));
        render(<AgentCardEditDialog initial={{ ...CARD, serving_agent_id: 'agent-1' }} onClose={vi.fn()} onSaved={vi.fn()} />);
        expect(await screen.findByTestId('serving-agent-unreadable')).toBeInTheDocument();
        expect(picker().value).toBe('agent-1');
    });
});
