/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The MCP server form and its declared prices: the Pricing tab, what a save
 * sends (the table as edited, null to remove it, nothing when the prices
 * were not touched), a table with a problem that keeps the save off, and the
 * Control Plane's refusal shown at its row.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

const shared = vi.hoisted(() => () => import('../../../../../test/mcp/serverForm'));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn(), warning: vi.fn(), info: vi.fn() }));
vi.mock('../../../../../hooks/useGateway.ts', async () => (await shared()).useGatewayModule());
vi.mock('../../../../common/Toast.tsx', () => ({ useToast: () => toast }));
vi.mock('../ServerIcon.tsx', async () => (await shared()).blankModule());
vi.mock('../oauth/OAuthDiscoveryDisplay.tsx', async () => (await shared()).blankModule());
vi.mock('../../../../groups/subtabs/MCPLimitsForm.tsx', async () => (await shared()).blankModule());
vi.mock('../../../../groups/subtabs/MCPGovernanceForm.tsx', async () => (await shared()).blankModule());
vi.mock('../../../../common/AuditInfoTab', async () => (await shared()).blankModule());

import ServerForm from '../ServerForm';
import type { MCPServerConfig } from '../../../../../lib/types.ts';
import { GatewayAPIError } from '../../../../../lib/gatewayApi/base';
import { resetServerForm } from '../../../../../test/mcp/serverForm';

const EUR_TABLE = {
    currency: 'USD',
    default_per_call: 0.43292,
    tools: { screen_entity: { per_call: 0.400451 } },
    declared: {
        currency: 'EUR',
        rate: { id: 'r', usd_per_unit: '1.0823', effective_at: '2026-11-23T10:15:00Z' },
        default_per_call: '0.4',
        tools: { screen_entity: '0.37' },
    },
};

const stored = (over: Partial<MCPServerConfig> = {}): MCPServerConfig => ({
    id: 'srv-1',
    name: 'Bureau',
    description: '',
    base_url: 'https://mcp.example.com',
    mcp_endpoint_path: '/mcp',
    auth_type: 'none',
    timeout: 30,
    enabled: true,
    capabilities: { tools: [{ name: 'screen_entity' }, { name: 'batch_screen' }] },
    ...over,
});

const onSave = vi.fn();
const openPricing = (server: MCPServerConfig) => {
    render(<ServerForm server={server} onSave={onSave} onCancel={vi.fn()} />);
    fireEvent.click(screen.getByText('Pricing'));
};
const update = () => screen.getByRole('button', { name: /Update Server/ });
const saved = async (): Promise<Record<string, unknown>> => {
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    return (onSave.mock.calls[0] as [Record<string, unknown>])[0];
};
const row = (name: string) => screen.getByTestId(`price-row-${name}`);

beforeEach(() => {
    resetServerForm();
    onSave.mockResolvedValue(undefined);
});
afterEach(cleanup);

describe('ServerForm: declared prices', () => {
    it('has a Pricing tab with a row per discovered tool', () => {
        openPricing(stored());
        expect(row('screen_entity')).toBeInTheDocument();
        expect(row('batch_screen')).toBeInTheDocument();
    });

    it('sends the table as edited', async () => {
        openPricing(stored());
        fireEvent.change(within(row('batch_screen')).getByLabelText('Price of batch_screen'), { target: { value: 'free' } });
        fireEvent.click(update());
        expect((await saved()).tool_pricing).toEqual({ currency: 'USD', tools: { batch_screen: { per_call: 0 } } });
    });

    it('sends null when the prices are cleared, which removes the stored table', async () => {
        openPricing(stored({ tool_pricing: { currency: 'USD', default_per_call: 0.1 } }));
        fireEvent.change(screen.getByLabelText('Default per call'), { target: { value: '' } });
        fireEvent.click(update());
        expect((await saved()).tool_pricing).toBeNull();
    });

    it('sends no prices when they were not touched: the stored table (and what it was declared as) stays', async () => {
        render(<ServerForm server={stored({ tool_pricing: EUR_TABLE })} onSave={onSave} onCancel={vi.fn()} />);
        fireEvent.click(update());
        expect('tool_pricing' in (await saved())).toBe(false);
    });

    it('re-sends a table declared in another currency in its declared amounts, without the stored mirror', async () => {
        openPricing(stored({ tool_pricing: EUR_TABLE }));
        fireEvent.change(within(row('batch_screen')).getByLabelText('Price of batch_screen'), { target: { value: 'free' } });
        fireEvent.click(update());
        expect((await saved()).tool_pricing).toEqual({
            currency: 'EUR', default_per_call: 0.4, tools: { screen_entity: { per_call: 0.37 }, batch_screen: { per_call: 0 } },
        });
    });

    it('keeps the save off while a price is wrong', () => {
        openPricing(stored());
        fireEvent.change(within(row('batch_screen')).getByLabelText('Price of batch_screen'), { target: { value: 'price' } });
        fireEvent.change(within(row('batch_screen')).getByLabelText('Amount for batch_screen'), { target: { value: 'abc' } });
        expect(update()).toBeDisabled();
        expect(update()).toHaveAttribute('title', 'A price on the Pricing tab is not valid');
    });

    it('shows the Control Plane\'s refusal at its row, on the Pricing tab', async () => {
        onSave.mockRejectedValue(new GatewayAPIError('tools.batch_screen.per_call is out of range', 422, undefined, {
            detail: { code: 'tool_pricing_invalid', message: 'tools.batch_screen.per_call is out of range', field: 'tools.batch_screen.per_call', problem: 'out_of_range' },
        }));
        openPricing(stored());
        fireEvent.change(within(row('batch_screen')).getByLabelText('Price of batch_screen'), { target: { value: 'price' } });
        fireEvent.change(within(row('batch_screen')).getByLabelText('Amount for batch_screen'), { target: { value: '999' } });
        fireEvent.click(screen.getByText('General'));
        fireEvent.click(update());
        await waitFor(() => expect(within(row('batch_screen')).getByRole('alert')).toHaveTextContent('out of range'));
    });

    it('shows the names the Control Plane says discovery has not found', () => {
        openPricing(stored({ tool_pricing: { currency: 'USD', tools: { retired: { per_call: 1 } } }, tool_pricing_unknown_tools: ['retired'] }));
        expect(screen.getByTestId('tool-pricing-unknown')).toHaveTextContent('retired');
    });
});
