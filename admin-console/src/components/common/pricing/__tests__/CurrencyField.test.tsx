/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The currency a price table is declared in: every currency the Control
 * Plane lists (one list, not the console's own), the amount's US dollar
 * figure beside it at the rate in effect, and the way to the rates page
 * when a save is refused for lack of a rate.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

const gateway = vi.hoisted(() => ({
    gatewayClient: { listPriceCurrencies: vi.fn(), listCurrencyRates: vi.fn() },
}));
vi.mock('../../../../hooks/useGateway.ts', () => ({ useGateway: () => gateway }));

import { CurrencyField, DefaultPriceField, PriceRowField, RateMissingNotice } from '../PriceFields';
import { TabNavigationProvider } from '../../../../context/TabNavigationContext';
import { clearPriceCurrencyCache } from '../../../../hooks/usePriceCurrencies';
import { newRowId } from '../../../../lib/priceTableModel';

const LISTED = [
    { code: 'EUR', minor_unit: 2, max_decimals: 6 },
    { code: 'JPY', minor_unit: 0, max_decimals: 4 },
    { code: 'USD', minor_unit: 2, max_decimals: 6 },
];
const RATES = {
    billing_currency: 'USD',
    in_use: {},
    rates: [{ id: 'r1', currency: 'EUR', usd_per_unit: '1.0823', effective_at: '2026-11-01T00:00:00Z', created_by: 'a' }],
};

beforeEach(() => {
    vi.clearAllMocks();
    clearPriceCurrencyCache();
    gateway.gatewayClient.listPriceCurrencies.mockResolvedValue({ currencies: LISTED });
    gateway.gatewayClient.listCurrencyRates.mockResolvedValue(RATES);
});
afterEach(cleanup);

const options = () => Array.from(screen.getByLabelText('Currency').querySelectorAll('option')).map((o) => o.textContent);

describe('the currency list', () => {
    it('is the list the Control Plane serves', async () => {
        render(<CurrencyField id="c" value="USD" onChange={vi.fn()} />);
        await waitFor(() => expect(options()).toEqual(['EUR', 'JPY', 'USD']));
        expect(gateway.gatewayClient.listPriceCurrencies).toHaveBeenCalledTimes(1);
    });
    it('keeps the stored currency even when the list lacks it', async () => {
        render(<CurrencyField id="c" value="XYZ" onChange={vi.fn()} />);
        await waitFor(() => expect(options()).toContain('EUR'));
        expect(options()).toContain('XYZ');
    });
    it('offers US dollars alone, and says why, when the list cannot be read', async () => {
        gateway.gatewayClient.listPriceCurrencies.mockRejectedValue(new Error('403'));
        render(<CurrencyField id="c" value="USD" onChange={vi.fn()} />);
        await waitFor(() => expect(screen.getByTestId('c-list-note').textContent).toMatch(/currency_rate:read/));
        expect(options()).toEqual(['USD']);
    });
    it('reports the choice', async () => {
        const onChange = vi.fn();
        render(<CurrencyField id="c" value="USD" onChange={onChange} />);
        await waitFor(() => expect(options()).toContain('EUR'));
        fireEvent.change(screen.getByLabelText('Currency'), { target: { value: 'EUR' } });
        expect(onChange).toHaveBeenCalledWith('EUR');
    });
    it('says which rate a currency without one needs', async () => {
        render(<CurrencyField id="c" value="JPY" onChange={vi.fn()} />);
        await waitFor(() => expect(screen.getByTestId('c-note').textContent).toMatch(/no exchange rate for JPY/i));
    });
});

describe('the US dollar amount beside a declared amount', () => {
    const row = { id: newRowId(), name: 'screen', choice: 'price' as const, amount: '0.37', onSuccess: false, discovered: true };
    it('shows the converted amount at the rate in effect', async () => {
        render(<PriceRowField row={row} nameLabel="Tool name" defaultLabel={null} currency="EUR" unit="call" onChange={vi.fn()} />);
        await waitFor(() => expect(screen.getByTestId('usd-screen').textContent).toContain('$0.400451'));
    });
    it('shows nothing for US dollars, or a currency without a rate', async () => {
        const { rerender } = render(<PriceRowField row={row} nameLabel="Tool name" defaultLabel={null} currency="USD" unit="call" onChange={vi.fn()} />);
        await waitFor(() => expect(gateway.gatewayClient.listCurrencyRates).toHaveBeenCalled());
        expect(screen.queryByTestId('usd-screen')).toBeNull();
        rerender(<PriceRowField row={row} nameLabel="Tool name" defaultLabel={null} currency="JPY" unit="call" onChange={vi.fn()} />);
        expect(screen.queryByTestId('usd-screen')).toBeNull();
    });
    it('follows the default price too', async () => {
        render(<DefaultPriceField id="d" label="Default" value="2" onChange={vi.fn()} currency="EUR" unit="call" />);
        await waitFor(() => expect(screen.getByTestId('d-usd').textContent).toContain('$2.1646'));
    });
});

describe('a save refused for lack of a rate', () => {
    it('links to the rates page', () => {
        const openTab = vi.fn();
        render(
            <TabNavigationProvider openTab={openTab}>
                <RateMissingNotice currency="JPY" />
            </TabNavigationProvider>,
        );
        expect(screen.getByRole('alert').textContent).toMatch(/no exchange rate for JPY/i);
        fireEvent.click(screen.getByRole('button', { name: /exchange rates/i }));
        expect(openTab).toHaveBeenCalledWith('exchange-rates');
    });
    it('names the page when there is nowhere to link', () => {
        render(<RateMissingNotice currency="JPY" />);
        expect(screen.queryByRole('button')).toBeNull();
        expect(screen.getByRole('alert').textContent).toMatch(/Exchange rates/);
    });
});
