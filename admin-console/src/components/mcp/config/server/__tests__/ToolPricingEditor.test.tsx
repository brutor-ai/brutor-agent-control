/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Pricing tab of an MCP server: the declared prices of its tools,
 * resource reads and prompt gets. A row per discovered item, prefilled; a
 * default per part; free, unpriced or a price; charged on dispatch or only
 * on success; the table it declares; what is wrong with it shown at its
 * row, the Control Plane's refusal too; names discovery has not found; and
 * the preview of what one call is charged.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

const gateway = vi.hoisted(() => ({
    gatewayClient: { resolveToolPrice: vi.fn(), listPriceCurrencies: vi.fn().mockRejectedValue(new Error('403')), listCurrencyRates: vi.fn().mockRejectedValue(new Error('403')) },
}));
vi.mock('../../../../../hooks/useGateway.ts', () => ({ useGateway: () => gateway }));

import ToolPricingEditor, { type ToolPricingChange } from '../ToolPricingEditor';
import type { ToolPricingTable } from '../../../../../lib/declaredPrices';
import { GatewayAPIError } from '../../../../../lib/gatewayApi/base';

const CAPABILITIES = {
    tools: [{ name: 'screen_entity' }, { name: 'batch_screen' }],
    resources: [{ uri: 'bureau://status', name: 'Status' }],
    resource_templates: [{ uriTemplate: 'bureau://reports/{report_id}' }],
    prompts: [{ name: 'adverse_media_summary' }],
};

const STORED: ToolPricingTable = {
    currency: 'USD',
    default_per_call: 0.1,
    tools: { screen_entity: { per_call: 0.4 }, retired: { per_call: 1 } },
    source: 'Order form',
};

const onChange = vi.fn<(change: ToolPricingChange) => void>();
const last = (): ToolPricingChange => onChange.mock.calls[onChange.mock.calls.length - 1][0];

function renderEditor(props: Partial<React.ComponentProps<typeof ToolPricingEditor>> = {}) {
    return render(
        <ToolPricingEditor
            serverId="srv-1"
            stored={null}
            capabilities={CAPABILITIES}
            unknown={{ tools: [], prompts: [], patterns: [] }}
            refusal={null}
            onChange={onChange}
            {...props}
        />,
    );
}

const row = (name: string) => screen.getByTestId(`price-row-${name}`);
const choose = (name: string, choice: string) =>
    fireEvent.change(within(row(name)).getByLabelText(`Price of ${name}`), { target: { value: choice } });
const typeAmount = (name: string, value: string) =>
    fireEvent.change(within(row(name)).getByLabelText(`Amount for ${name}`), { target: { value } });

beforeEach(() => {
    vi.clearAllMocks();
});
afterEach(cleanup);

describe('the rows', () => {
    it('has one per discovered tool, resource, template and prompt, on the default', () => {
        renderEditor();
        for (const name of ['screen_entity', 'batch_screen', 'bureau://status', 'bureau://reports/{report_id}', 'adverse_media_summary']) {
            expect(within(row(name)).getByLabelText<HTMLSelectElement>(`Price of ${name}`).value).toBe('default');
        }
        // Without a default, the default reads as unpriced.
        expect(within(row('screen_entity')).getByRole('option', { name: 'Unpriced' })).toBeInTheDocument();
    });

    it('shows the stored prices, and flags an entry discovery has not found', () => {
        renderEditor({ stored: STORED });
        expect(within(row('screen_entity')).getByLabelText<HTMLInputElement>('Amount for screen_entity').value).toBe('0.4');
        expect(within(row('retired')).getByText('not discovered')).toBeInTheDocument();
        expect(screen.getByLabelText<HTMLInputElement>('Default per call').value).toBe('0.1');
        expect(screen.getByLabelText<HTMLInputElement>('Source of these prices').value).toBe('Order form');
        // A default exists: the default reads as its amount.
        expect(within(row('batch_screen')).getByRole('option', { name: 'Default ($0.10)' })).toBeInTheDocument();
    });

    it('warns of the names the Control Plane says discovery has not found', () => {
        renderEditor({ stored: STORED, unknown: { tools: ['retired'], prompts: ['old_prompt'], patterns: ['bureau://gone/{x}'] } });
        const warning = screen.getByTestId('tool-pricing-unknown');
        expect(warning).toHaveTextContent('retired');
        expect(warning).toHaveTextContent('old_prompt');
        expect(warning).toHaveTextContent('bureau://gone/{x}');
    });
});

describe('the table the rows declare', () => {
    it('prices a tool, frees one, charges one only on success', () => {
        renderEditor();
        choose('screen_entity', 'price');
        typeAmount('screen_entity', '0.4');
        fireEvent.click(within(row('screen_entity')).getByLabelText('Charge only on success'));
        choose('batch_screen', 'free');
        expect(last()).toEqual({
            table: { currency: 'USD', tools: { screen_entity: { per_call: 0.4, charge_on: 'success' }, batch_screen: { per_call: 0 } } },
            valid: true,
        });
    });

    it('prices resource reads by a pattern the operator adds, and prompts by a default', () => {
        renderEditor();
        fireEvent.click(screen.getByRole('button', { name: 'Add a URI pattern' }));
        const patterns = screen.getAllByLabelText<HTMLInputElement>('URI pattern');
        const added = patterns[patterns.length - 1];
        fireEvent.change(added, { target: { value: 'bureau://reports/{id}/full' } });
        typeAmount('bureau://reports/{id}/full', '0.25');
        fireEvent.change(screen.getByLabelText('Default per get'), { target: { value: '0.01' } });
        expect(last().table).toEqual({
            currency: 'USD',
            resources: { uris: [{ pattern: 'bureau://reports/{id}/full', per_read: 0.25 }] },
            prompts: { default_per_get: 0.01 },
        });
    });

    it('is null when nothing is priced, so a save removes a stored table', () => {
        renderEditor({ stored: STORED });
        choose('screen_entity', 'default');
        fireEvent.change(screen.getByLabelText('Default per call'), { target: { value: '' } });
        fireEvent.click(within(row('retired')).getByRole('button', { name: 'Remove retired' }));
        expect(last()).toEqual({ table: null, valid: true });
    });

    it('says what is wrong at its row, and is not valid until it is fixed', () => {
        renderEditor();
        choose('screen_entity', 'price');
        typeAmount('screen_entity', '0.0000001');
        expect(within(row('screen_entity')).getByRole('alert')).toHaveTextContent('at most 6 decimals');
        expect(last().valid).toBe(false);
        typeAmount('screen_entity', '0.000001');
        expect(last().valid).toBe(true);
    });
});

describe('a refusal of the Control Plane', () => {
    it('is shown at the row its field is in', () => {
        const { rerender } = renderEditor();
        choose('screen_entity', 'price');
        typeAmount('screen_entity', '5');
        rerender(
            <ToolPricingEditor
                serverId="srv-1" stored={null} capabilities={CAPABILITIES} unknown={{ tools: [], prompts: [], patterns: [] }}
                refusal={{ field: 'tools.screen_entity.per_call', problem: 'out_of_range', message: 'tools.screen_entity.per_call is out of range' }}
                onChange={onChange}
            />,
        );
        expect(within(row('screen_entity')).getByRole('alert')).toHaveTextContent('out of range');
    });

    it('is shown above the table when its field is in no row', () => {
        renderEditor({ refusal: { field: 'tools', problem: 'tools_invalid', message: 'tools must be an object' } });
        expect(screen.getByTestId('tool-pricing-refusal')).toHaveTextContent('tools must be an object');
    });

    it('is shown at the currency when its field is the currency', () => {
        renderEditor({ refusal: { field: 'currency', problem: 'currency_invalid', message: 'currency XYZ is not a currency' } });
        expect(screen.getByRole('alert')).toHaveTextContent('currency XYZ is not a currency');
    });

    it('for want of an exchange rate links to the Exchange rates page', () => {
        renderEditor({
            refusal: { field: 'currency', problem: 'currency_rate_missing', message: 'no rate' },
            stored: { currency: 'USD' },
        });
        expect(screen.getByRole('alert')).toHaveTextContent(/no exchange rate for USD/i);
    });
});

describe('the currency', () => {
    it('is the table\'s field, and a table declared in another currency is edited in it', () => {
        renderEditor({
            stored: {
                currency: 'USD', default_per_call: 0.43292,
                declared: { currency: 'EUR', rate: { id: 'r', usd_per_unit: '1.0823', effective_at: '2026-11-23T10:15:00Z' }, default_per_call: '0.4' },
            },
        });
        expect(screen.getByLabelText<HTMLSelectElement>('Currency').value).toBe('EUR');
        expect(screen.getByLabelText<HTMLInputElement>('Default per call').value).toBe('0.4');
        expect(screen.getByTestId('tool-pricing-currency-note')).toHaveTextContent('1 EUR = $1.0823');
    });
});

describe('the preview', () => {
    it('prices one call under the table as edited, not yet saved', async () => {
        gateway.gatewayClient.resolveToolPrice.mockResolvedValue({
            priced: true, micros: 50000, amount: '0.05', chargeOn: 'dispatch', matchedPattern: 'bureau://reports/{report_id}',
        });
        renderEditor();
        choose('bureau://reports/{report_id}', 'price');
        typeAmount('bureau://reports/{report_id}', '0.05');
        fireEvent.change(screen.getByLabelText('What to price'), { target: { value: 'resource' } });
        fireEvent.change(screen.getByLabelText('Item to price'), { target: { value: 'bureau://reports/7' } });
        fireEvent.click(screen.getByRole('button', { name: 'Check price' }));
        await waitFor(() => expect(screen.getByTestId('tool-pricing-preview')).toHaveTextContent('$0.05 per read'));
        expect(screen.getByTestId('tool-pricing-preview')).toHaveTextContent('bureau://reports/{report_id}');
        expect(gateway.gatewayClient.resolveToolPrice).toHaveBeenCalledWith('srv-1', {
            kind: 'resource',
            item: 'bureau://reports/7',
            table: { currency: 'USD', resources: { uris: [{ pattern: 'bureau://reports/{report_id}', per_read: 0.05 }] } },
        });
    });

    it('says an unpriced call is counted, not charged', async () => {
        gateway.gatewayClient.resolveToolPrice.mockResolvedValue({ priced: false });
        renderEditor();
        fireEvent.change(screen.getByLabelText('Item to price'), { target: { value: 'anything' } });
        fireEvent.click(screen.getByRole('button', { name: 'Check price' }));
        await waitFor(() => expect(screen.getByTestId('tool-pricing-preview')).toHaveTextContent('Unpriced'));
        expect(gateway.gatewayClient.resolveToolPrice).toHaveBeenCalledWith('srv-1', { kind: 'tool', item: 'anything', table: null });
    });

    it('shows a refused table at its row', async () => {
        gateway.gatewayClient.resolveToolPrice.mockRejectedValue(new GatewayAPIError('x', 422, undefined, {
            detail: { code: 'tool_pricing_invalid', message: 'resources.uris[0].pattern is not a URI pattern', field: 'resources.uris[0].pattern', problem: 'pattern_invalid' },
        }));
        renderEditor();
        fireEvent.click(screen.getByRole('button', { name: 'Add a URI pattern' }));
        const patterns = screen.getAllByLabelText<HTMLInputElement>('URI pattern');
        const added = patterns[patterns.length - 1];
        fireEvent.change(added, { target: { value: 'bureau://{a' } });
        typeAmount('bureau://{a', '1');
        fireEvent.change(screen.getByLabelText('Item to price'), { target: { value: 'bureau://x' } });
        fireEvent.click(screen.getByRole('button', { name: 'Check price' }));
        await waitFor(() => expect(within(row('bureau://{a')).getByRole('alert')).toHaveTextContent('not a URI pattern'));
    });

    it('waits for a server that is saved', () => {
        renderEditor({ serverId: undefined });
        expect(screen.getByRole('button', { name: 'Check price' })).toBeDisabled();
        expect(screen.getByTestId('tool-pricing-preview-unsaved')).toBeInTheDocument();
    });
});
