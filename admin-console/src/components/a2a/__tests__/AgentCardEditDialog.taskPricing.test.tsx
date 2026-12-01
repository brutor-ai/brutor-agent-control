/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Task pricing tab of an agent card: the declared price of one A2A
 * task created at the agent, by default and per card skill. A changed
 * table is saved before the rest of the card (so a refused one saves
 * nothing), an untouched one is not sent, a refusal is shown at its row, a
 * new card carries its prices in the create, and skill ids the card does
 * not publish are named.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

const gatewayClient = {
    listGuardrailConfigs: vi.fn().mockResolvedValue({ guardrails: [] }),
    createA2AAgentCard: vi.fn(),
    updateA2AAgentCard: vi.fn(),
    setA2AAgentCardTaskPricing: vi.fn(),
};
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient }) }));
// The fact-source trust toggle reads the session; this file is about something else.
vi.mock('../../common/FactSourceTrustToggle', () => ({ default: () => null }));

import { AgentCardEditDialog } from '../AgentCardEditDialog';
import type { AgentCardDetailResponse } from '../../../lib/a2aTypes';
import { GatewayAPIError } from '../../../lib/gatewayApi/base';

const CARD = {
    id: 'card-1', name: 'Fraud partner', version: '1.0', description: '', trust_tier: 'tenant_signed', enabled: true,
    card_json: { name: 'Fraud partner', version: '1.0', skills: [{ id: 'fraud_screen', name: 'Fraud screen' }, { id: 'ping', name: 'Ping' }] },
    capabilities: [],
    task_pricing: { currency: 'USD', default_per_task: 0.5 },
    task_pricing_unknown_skills: [],
} as unknown as AgentCardDetailResponse;

const row = (name: string) => screen.getByTestId(`price-row-${name}`);
const openPricing = (card: AgentCardDetailResponse | null, onSaved = vi.fn()) => {
    render(<AgentCardEditDialog initial={card} onClose={vi.fn()} onSaved={onSaved} />);
    fireEvent.click(screen.getByRole('button', { name: 'Task pricing' }));
    return onSaved;
};

beforeEach(() => {
    vi.clearAllMocks();
    gatewayClient.updateA2AAgentCard.mockResolvedValue({});
    gatewayClient.setA2AAgentCardTaskPricing.mockResolvedValue({});
    gatewayClient.createA2AAgentCard.mockResolvedValue({ id: 'card-9' });
});
afterEach(cleanup);

describe('AgentCardEditDialog: task pricing', () => {
    it('has a row per card skill and the stored default', () => {
        openPricing(CARD);
        expect(row('fraud_screen')).toBeInTheDocument();
        expect(row('ping')).toBeInTheDocument();
        expect(screen.getByLabelText<HTMLInputElement>('Default per task').value).toBe('0.5');
    });

    it('saves a changed table before the rest of the card', async () => {
        const onSaved = openPricing(CARD);
        fireEvent.change(within(row('fraud_screen')).getByLabelText('Price of fraud_screen'), { target: { value: 'price' } });
        fireEvent.change(within(row('fraud_screen')).getByLabelText('Amount for fraud_screen'), { target: { value: '1.2' } });
        fireEvent.change(within(row('ping')).getByLabelText('Price of ping'), { target: { value: 'unpriced' } });
        fireEvent.click(screen.getByRole('button', { name: 'Save Changes' }));
        await waitFor(() => expect(onSaved).toHaveBeenCalled());
        expect(gatewayClient.setA2AAgentCardTaskPricing).toHaveBeenCalledWith('card-1', {
            currency: 'USD', default_per_task: 0.5, skills: { fraud_screen: { per_task: 1.2 }, ping: {} },
        });
        expect(gatewayClient.setA2AAgentCardTaskPricing.mock.invocationCallOrder[0])
            .toBeLessThan(gatewayClient.updateA2AAgentCard.mock.invocationCallOrder[0]);
    });

    it('does not send prices that were not touched', async () => {
        const onSaved = vi.fn();
        render(<AgentCardEditDialog initial={CARD} onClose={vi.fn()} onSaved={onSaved} />);
        fireEvent.click(screen.getByRole('button', { name: 'Save Changes' }));
        await waitFor(() => expect(onSaved).toHaveBeenCalled());
        expect(gatewayClient.setA2AAgentCardTaskPricing).not.toHaveBeenCalled();
    });

    it('saves nothing when the table is refused, and shows the refusal at its row', async () => {
        gatewayClient.setA2AAgentCardTaskPricing.mockRejectedValue(new GatewayAPIError('x', 422, undefined, {
            detail: { code: 'task_pricing_invalid', message: 'skills.fraud_screen.per_task is out of range', field: 'skills.fraud_screen.per_task', problem: 'out_of_range' },
        }));
        const onSaved = openPricing(CARD);
        fireEvent.change(within(row('fraud_screen')).getByLabelText('Price of fraud_screen'), { target: { value: 'price' } });
        fireEvent.change(within(row('fraud_screen')).getByLabelText('Amount for fraud_screen'), { target: { value: '999' } });
        fireEvent.click(screen.getByRole('button', { name: 'General' }));
        fireEvent.click(screen.getByRole('button', { name: 'Save Changes' }));
        await waitFor(() => expect(within(row('fraud_screen')).getByRole('alert')).toHaveTextContent('out of range'));
        expect(gatewayClient.updateA2AAgentCard).not.toHaveBeenCalled();
        expect(onSaved).not.toHaveBeenCalled();
    });

    it('keeps Save off while a price is wrong', () => {
        openPricing(CARD);
        fireEvent.change(screen.getByLabelText('Default per task'), { target: { value: 'abc' } });
        expect(screen.getByRole('button', { name: 'Save Changes' })).toBeDisabled();
    });

    it('names skill ids the card does not publish', () => {
        openPricing({ ...CARD, task_pricing: { currency: 'USD', skills: { gone: { per_task: 1 } } }, task_pricing_unknown_skills: ['gone'] });
        expect(screen.getByTestId('task-pricing-unknown')).toHaveTextContent('gone');
        expect(within(row('gone')).getByText('not discovered')).toBeInTheDocument();
    });

    it('creates a card with its task prices in the create', async () => {
        const onSaved = vi.fn();
        render(<AgentCardEditDialog initial={null} onClose={vi.fn()} onSaved={onSaved} />);
        fireEvent.change(screen.getByPlaceholderText('billing-agent'), { target: { value: 'Billing agent' } });
        fireEvent.click(screen.getByRole('button', { name: 'Task pricing' }));
        fireEvent.change(screen.getByLabelText('Default per task'), { target: { value: '0.25' } });
        fireEvent.click(screen.getByRole('button', { name: 'Create Card' }));
        await waitFor(() => expect(onSaved).toHaveBeenCalled());
        expect(gatewayClient.createA2AAgentCard).toHaveBeenCalledWith(
            expect.objectContaining({ name: 'Billing agent', task_pricing: { currency: 'USD', default_per_task: 0.25 } }),
        );
        expect(gatewayClient.setA2AAgentCardTaskPricing).not.toHaveBeenCalled();
    });
});
