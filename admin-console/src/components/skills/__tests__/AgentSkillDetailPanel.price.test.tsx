/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Price tab of a skill: a published skill's price is saved on its own
 * (it is the operator's term, not the skill's content), the Control Plane's
 * refusal is shown at its field, and a skill being created carries its
 * price in the create.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

import AgentSkillDetailPanel from '../AgentSkillDetailPanel';
import { ConfirmationProvider } from '../../common/ConfirmationDialog';
import type { AgentSkillConfig } from '../../../lib/agentSkillTypes';
import { GatewayAPIError } from '../../../lib/gatewayApi/base';

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
const gateway = vi.hoisted(() => ({ gatewayClient: { setAgentSkillPricing: vi.fn() } }));
vi.mock('react-hot-toast', () => ({ default: toast }));
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => gateway }));

function skill(over: Partial<AgentSkillConfig> = {}): AgentSkillConfig {
    return {
        id: 'skill-1', tenant_id: 'default', name: 'sanctions-check', description: 'Screens a name', version: '1.0.0',
        status: 'published', enabled: true, skill_md_hash: 'h', execution_count: 0, is_global: false, group_ids: [], gateway_config: {}, ...over,
    };
}

function open(s: AgentSkillConfig, onRefresh = vi.fn()) {
    const noop = vi.fn();
    render(
        <ConfirmationProvider>
            <AgentSkillDetailPanel
                skill={s} initialTab="price" onClose={noop} onCopy={noop} onDelete={noop} onPublish={noop}
                onValidate={noop} onDeprecate={noop} onArchive={noop} onSave={vi.fn()} onRefresh={onRefresh}
            />
        </ConfirmationProvider>,
    );
}

afterEach(() => {
    cleanup();
    vi.clearAllMocks();
});

describe('the Price tab of a skill', () => {
    it('saves a published skill\'s price on its own', async () => {
        gateway.gatewayClient.setAgentSkillPricing.mockResolvedValue({ skill: { id: 'skill-1' } });
        const onRefresh = vi.fn();
        open(skill(), onRefresh);
        fireEvent.change(screen.getByLabelText('Price per invocation'), { target: { value: 'price' } });
        fireEvent.change(screen.getByLabelText('Amount per invocation'), { target: { value: '0.15' } });
        fireEvent.click(screen.getByRole('button', { name: 'Save Price' }));
        await waitFor(() => expect(gateway.gatewayClient.setAgentSkillPricing).toHaveBeenCalledWith('skill-1', { currency: 'USD', per_invocation: 0.15 }));
        await waitFor(() => expect(toast.success).toHaveBeenCalledWith('Price saved'));
        expect(onRefresh).toHaveBeenCalled();
    });

    it('removes the price with null', async () => {
        gateway.gatewayClient.setAgentSkillPricing.mockResolvedValue({ skill: { id: 'skill-1' } });
        open(skill({ pricing: { currency: 'USD', per_invocation: 0.2 } }));
        fireEvent.change(screen.getByLabelText('Price per invocation'), { target: { value: 'unpriced' } });
        fireEvent.click(screen.getByRole('button', { name: 'Save Price' }));
        await waitFor(() => expect(gateway.gatewayClient.setAgentSkillPricing).toHaveBeenCalledWith('skill-1', null));
    });

    it('has nothing to save until the price is changed, and nothing while it is wrong', () => {
        open(skill());
        expect(screen.getByRole('button', { name: 'Save Price' })).toBeDisabled();
        fireEvent.change(screen.getByLabelText('Price per invocation'), { target: { value: 'price' } });
        fireEvent.change(screen.getByLabelText('Amount per invocation'), { target: { value: 'x' } });
        expect(screen.getByRole('button', { name: 'Save Price' })).toBeDisabled();
    });

    it('shows the Control Plane\'s refusal at its field', async () => {
        gateway.gatewayClient.setAgentSkillPricing.mockRejectedValue(new GatewayAPIError('x', 422, undefined, {
            detail: { code: 'skill_pricing_invalid', message: 'per_invocation rounds to zero in US dollars', field: 'per_invocation', problem: 'rounds_to_zero' },
        }));
        open(skill());
        fireEvent.change(screen.getByLabelText('Price per invocation'), { target: { value: 'price' } });
        fireEvent.change(screen.getByLabelText('Amount per invocation'), { target: { value: '0.000001' } });
        fireEvent.click(screen.getByRole('button', { name: 'Save Price' }));
        await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('rounds to zero'));
    });
});
