/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Exchange rates page: the rate in effect per currency and its history,
 * setting a rate (what it converts again said before saving, the Control
 * Plane's refusal shown at the currency's row), and who may do what
 * (`currency_rate:read` to see, `currency_rate:manage` to set).
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

const gateway = vi.hoisted(() => ({
    gatewayClient: {
        listCurrencyRates: vi.fn(),
        listPriceCurrencies: vi.fn(),
        getCurrencyRateHistory: vi.fn(),
        setCurrencyRate: vi.fn(),
        previewCurrencyRate: vi.fn(),
    },
}));
vi.mock('../../../hooks/useGateway.ts', () => ({ useGateway: () => gateway }));
const permissions = vi.hoisted(() => ({ held: new Set<string>() }));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: (p: string) => permissions.held.has(p) }) }));

import ExchangeRatesTab from '../ExchangeRatesTab';
import { GatewayAPIError } from '../../../lib/gatewayApi/base';

const rate = (id: string, currency: string, usd: string, at: string, source: string | null = null) => ({
    id, currency, usd_per_unit: usd, effective_at: at, created_by: 'ops', source,
});
const RATES = {
    billing_currency: 'USD',
    rates: [rate('r2', 'EUR', '1.0823', '2026-11-20T09:00:00Z', 'ECB reference rate')],
    in_use: { USD: { mcp_server: 5, skill: 1, agent_card: 0 }, EUR: { mcp_server: 2, skill: 1, agent_card: 0 } },
};
const CURRENCIES = {
    currencies: ['EUR', 'JPY', 'USD'].map((code) => ({ code, minor_unit: code === 'JPY' ? 0 : 2, max_decimals: 6 })),
};

const table = (kind: string, id: string, name: string, before: Record<string, unknown>, after: Record<string, unknown> | null,
    refusal: { message: string; field?: string; problem?: string } | null = null) => ({
    kind, id, name, status: after === null ? 'refused' : 'converted', before, after, refusal,
});
const dryRun = (currency: string, usd: string, tables: unknown[], refusedCount = 0) => ({
    dry_run: true, currency, usd_per_unit: usd, previous: RATES.rates[0], tables, refused: refusedCount, would_apply: refusedCount === 0,
});

function refused(code: string, extra: Record<string, unknown> = {}) {
    return new GatewayAPIError('refused', 422, undefined, { detail: { code, message: 'sentence from the server', ...extra } });
}

beforeEach(() => {
    vi.clearAllMocks();
    permissions.held = new Set(['currency_rate:read', 'currency_rate:manage']);
    gateway.gatewayClient.listCurrencyRates.mockResolvedValue(RATES);
    gateway.gatewayClient.listPriceCurrencies.mockResolvedValue(CURRENCIES);
    gateway.gatewayClient.previewCurrencyRate.mockImplementation((currency: string, body: { usd_per_unit: string }) =>
        Promise.resolve(dryRun(currency, body.usd_per_unit, [])));
    gateway.gatewayClient.getCurrencyRateHistory.mockResolvedValue({
        currency: 'EUR',
        rates: [rate('r2', 'EUR', '1.0823', '2026-11-20T09:00:00Z'), rate('r1', 'EUR', '1.1', '2026-11-01T09:00:00Z')],
    });
});
afterEach(cleanup);

const open = async () => {
    render(<ExchangeRatesTab />);
    await screen.findByTestId('rate-row-EUR');
};

describe('who may see it', () => {
    it('is closed without currency_rate:read, and reads nothing', () => {
        permissions.held = new Set();
        render(<ExchangeRatesTab />);
        expect(screen.getByTestId('rates-permission-denied')).toBeTruthy();
        expect(gateway.gatewayClient.listCurrencyRates).not.toHaveBeenCalled();
    });
    it('is read only without currency_rate:manage', async () => {
        permissions.held = new Set(['currency_rate:read']);
        await open();
        expect(screen.queryByTestId('set-rate-form')).toBeNull();
        expect(screen.getByTestId('rates-read-only').textContent).toMatch(/currency_rate:manage/);
    });
});

describe('the rates in effect', () => {
    it('lists each currency with its rate, since when, who set it, and the tables declared in it', async () => {
        await open();
        const row = screen.getByTestId('rate-row-EUR');
        expect(row.textContent).toContain('1.0823');
        expect(row.textContent).toContain('ops');
        expect(row.textContent).toContain('ECB reference rate');
        expect(row.textContent).toContain('3 price tables');
    });
    it('names US dollars as the currency everything is charged in, with no rate to set', async () => {
        await open();
        expect(screen.getByTestId('billing-currency').textContent).toMatch(/USD/);
        expect(screen.getByTestId('billing-currency').textContent).toMatch(/6 price tables/);
        expect(within(screen.getByTestId('set-rate-form')).getByLabelText<HTMLSelectElement>('Currency').textContent).not.toMatch(/USD/);
    });
    it('shows the past rates of a currency, newest first', async () => {
        await open();
        fireEvent.click(screen.getByRole('button', { name: /history of EUR/i }));
        const history = await screen.findByTestId('rate-history-EUR');
        const lines = within(history).getAllByRole('row').slice(1).map((r) => r.textContent ?? '');
        expect(lines).toHaveLength(2);
        expect(lines[0]).toContain('1.0823');
        expect(lines[1]).toContain('1.1');
        expect(gateway.gatewayClient.getCurrencyRateHistory).toHaveBeenCalledWith('EUR');
    });
    it('says so when nothing has a rate yet', async () => {
        gateway.gatewayClient.listCurrencyRates.mockResolvedValue({ billing_currency: 'USD', rates: [], in_use: {} });
        render(<ExchangeRatesTab />);
        expect(await screen.findByTestId('no-rates')).toBeTruthy();
    });
    it('shows a failed read, not an empty page', async () => {
        gateway.gatewayClient.listCurrencyRates.mockRejectedValue(new Error('boom'));
        render(<ExchangeRatesTab />);
        expect(await screen.findByRole('alert')).toHaveTextContent(/boom/);
    });
});

describe('setting a rate', () => {
    const form = () => screen.getByTestId('set-rate-form');
    const pick = (code: string) => fireEvent.change(within(form()).getByLabelText('Currency'), { target: { value: code } });
    const type = (text: string) => fireEvent.change(within(form()).getByLabelText(/Rate/), { target: { value: text } });
    const save = () => fireEvent.click(within(form()).getByRole('button', { name: /set rate/i }));

    it('asks the Control Plane what the rate would do, and shows each table before and after, with the change on the rate in effect', async () => {
        gateway.gatewayClient.previewCurrencyRate.mockResolvedValue(dryRun('EUR', '1.1', [
            table('mcp_server', 's1', 'Bureau', { default_per_call: 0.43292, tools: { screen: { per_call: 0.400451 } } },
                { default_per_call: 0.44, tools: { screen: { per_call: 0.407 } } }),
            table('skill', 'k1', 'Screen', { per_invocation: 0.15 }, { per_invocation: 0.15 }),
        ]));
        await open();
        pick('EUR');
        type('1.1');
        const impact = await screen.findByTestId('rate-impact');
        await waitFor(() => expect(impact.textContent).toContain('2 price tables declared in EUR are converted again.'));
        expect(gateway.gatewayClient.previewCurrencyRate).toHaveBeenCalledWith('EUR', { usd_per_unit: '1.1' });
        expect(impact.textContent).toContain('+1.6% on 1.0823');
        const bureau = screen.getByTestId('rate-impact-table-s1');
        expect(bureau.textContent).toContain('MCP server');
        expect(bureau.textContent).toContain('Bureau');
        expect(bureau.textContent).toContain('default_per_call');
        expect(bureau.textContent).toContain('0.43292');
        expect(bureau.textContent).toContain('0.44');
        expect(bureau.textContent).toContain('tools.screen.per_call');
        expect(screen.getByTestId('rate-impact-table-k1').textContent).toContain('no price changes');
        expect(gateway.gatewayClient.setCurrencyRate).not.toHaveBeenCalled();
    });
    it('says nothing is converted for a currency no table is declared in', async () => {
        await open();
        pick('JPY');
        type('0.0067');
        await waitFor(() => expect(screen.getByTestId('rate-impact').textContent).toContain('nothing is converted again'));
        expect(screen.getByTestId('rate-impact').textContent).toContain('first rate for JPY');
    });
    it('does not preview a rate that is not a number, or before a currency is chosen', async () => {
        await open();
        type('1.1');
        pick('JPY');
        type('0');
        await new Promise((r) => setTimeout(r, 500));
        expect(gateway.gatewayClient.previewCurrencyRate).not.toHaveBeenCalledWith('JPY', { usd_per_unit: '0' });
        expect(gateway.gatewayClient.previewCurrencyRate).not.toHaveBeenCalledWith('', expect.anything());
    });
    it('previews once for a rate typed in several strokes, and shows the answer for the last', async () => {
        await open();
        pick('EUR');
        type('1');
        type('1.');
        type('1.1');
        await waitFor(() => expect(gateway.gatewayClient.previewCurrencyRate).toHaveBeenCalledTimes(1));
        expect(gateway.gatewayClient.previewCurrencyRate).toHaveBeenCalledWith('EUR', { usd_per_unit: '1.1' });
    });
    it('shows the answer of the rate now typed, never a slower answer to an earlier one', async () => {
        let first!: (v: unknown) => void;
        gateway.gatewayClient.previewCurrencyRate
            .mockImplementationOnce(() => new Promise((resolve) => { first = resolve; }))
            .mockResolvedValueOnce(dryRun('EUR', '1.2', [table('skill', 'k2', 'Second', { per_invocation: 1 }, { per_invocation: 2 })]));
        await open();
        pick('EUR');
        type('1.1');
        await waitFor(() => expect(gateway.gatewayClient.previewCurrencyRate).toHaveBeenCalledTimes(1));
        type('1.2');
        await waitFor(() => expect(screen.getByTestId('rate-impact-table-k2')).toBeTruthy());
        first(dryRun('EUR', '1.1', [table('skill', 'k1', 'First', { per_invocation: 1 }, { per_invocation: 3 })]));
        await new Promise((r) => setTimeout(r, 50));
        expect(screen.queryByTestId('rate-impact-table-k1')).toBeNull();
        expect(screen.getByTestId('rate-impact-table-k2')).toBeTruthy();
    });
    it('names every table the rate would refuse, with its field, and does not offer to set it', async () => {
        gateway.gatewayClient.previewCurrencyRate.mockResolvedValue(dryRun('EUR', '5000', [
            table('mcp_server', 's1', 'Bureau', { default_per_call: 250 }, null,
                { message: "At 5000 USD per EUR, the price table of mcp server 'Bureau' would be refused", field: 'default_per_call', problem: 'out_of_range' }),
            table('skill', 'k1', 'Screen', { per_invocation: 1 }, { per_invocation: 2 }),
        ], 1));
        await open();
        pick('EUR');
        type('5000');
        const refusedRow = await screen.findByTestId('rate-impact-table-s1');
        expect(refusedRow.textContent).toContain('would be refused');
        expect(refusedRow.textContent).toContain('default_per_call');
        expect(screen.getByTestId('rate-impact').textContent).toContain('1 would be refused');
        expect(within(form()).getByRole('button', { name: /set rate/i })).toHaveProperty('disabled', true);
        // Another rate takes the block away.
        gateway.gatewayClient.previewCurrencyRate.mockResolvedValue(dryRun('EUR', '1.2', []));
        type('1.2');
        await waitFor(() => expect(within(form()).getByRole('button', { name: /set rate/i })).toHaveProperty('disabled', false));
    });
    it('says when the preview could not be made, and still lets the rate be set', async () => {
        gateway.gatewayClient.previewCurrencyRate.mockRejectedValue(new Error('preview down'));
        await open();
        pick('EUR');
        type('1.1');
        expect((await screen.findByTestId('rate-impact-problem')).textContent).toContain('preview down');
        expect(within(form()).getByRole('button', { name: /set rate/i })).toHaveProperty('disabled', false);
    });
    it('shows the preview refused as the rate itself is refused', async () => {
        gateway.gatewayClient.previewCurrencyRate.mockRejectedValue(refused('currency_rate_invalid'));
        await open();
        pick('EUR');
        type('1.1');
        expect((await screen.findByTestId('rate-impact-problem')).textContent).toContain('sentence from the server');
    });
    it('takes effect when saved, and says so', async () => {
        await open();
        expect(form().textContent).toMatch(/takes effect when it is saved/i);
    });
    it('does not save a rate that is not a number, and says what is wrong', async () => {
        await open();
        pick('JPY');
        type('0');
        expect(within(form()).getByRole('button', { name: /set rate/i })).toHaveProperty('disabled', true);
        expect(form().textContent).toContain('A rate is above 0');
    });
    it('sends the rate as the text typed, with the source, and shows what was converted', async () => {
        gateway.gatewayClient.setCurrencyRate.mockResolvedValue({
            rate: rate('r3', 'EUR', '1.10', '2026-11-24T08:00:00Z'),
            previous: RATES.rates[0],
            renormalised: [{ kind: 'mcp_server', id: 's1', name: 'Bureau' }, { kind: 'skill', id: 'k1', name: 'Screen' }],
        });
        await open();
        pick('EUR');
        type('1.10');
        fireEvent.change(within(form()).getByLabelText(/Source/), { target: { value: 'ECB' } });
        save();
        await waitFor(() => expect(gateway.gatewayClient.setCurrencyRate).toHaveBeenCalledWith('EUR', { usd_per_unit: '1.10', source: 'ECB' }));
        const done = await screen.findByTestId('rate-set-result');
        expect(done.textContent).toContain('Bureau');
        expect(done.textContent).toContain('Screen');
        expect(gateway.gatewayClient.listCurrencyRates).toHaveBeenCalledTimes(2);
    });
    it('shows the refusal at the row of the currency, naming the table and its field, and changes nothing shown', async () => {
        gateway.gatewayClient.setCurrencyRate.mockRejectedValue(refused('currency_rate_refused', {
            currency: 'EUR', table_kind: 'mcp_server', table_id: 's1', table_name: 'Bureau',
            field: 'tools.screen.per_call', problem: 'above_maximum',
        }));
        await open();
        pick('EUR');
        type('5000');
        save();
        const alert = await screen.findByTestId('rate-refusal-EUR');
        expect(alert.textContent).toContain('sentence from the server');
        expect(alert.textContent).toContain('MCP server');
        expect(alert.textContent).toContain('Bureau');
        expect(alert.textContent).toContain('tools.screen.per_call');
        expect(screen.getByTestId('rate-row-EUR').contains(alert)).toBe(true);
        expect(screen.getByTestId('rate-row-EUR').textContent).toContain('1.0823');
    });
    it('shows a refusal of the rate itself at the form', async () => {
        gateway.gatewayClient.setCurrencyRate.mockRejectedValue(refused('currency_rate_invalid'));
        await open();
        pick('JPY');
        type('1');
        save();
        expect((await screen.findByTestId('set-rate-problem')).textContent).toContain('sentence from the server');
    });
    it('shows a refusal for a currency without a rate yet at the form', async () => {
        gateway.gatewayClient.setCurrencyRate.mockRejectedValue(refused('currency_rate_refused', {
            currency: 'JPY', table_kind: 'skill', table_id: 'k1', table_name: 'Screen', field: 'per_invocation', problem: 'rounds_to_zero',
        }));
        await open();
        pick('JPY');
        type('0.0000001');
        save();
        const alert = await screen.findByTestId('rate-refusal-JPY');
        expect(alert.textContent).toContain('Screen');
    });
});
