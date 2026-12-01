/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';

import {
    convertToUsd,
    dryRunText,
    parseRateText,
    rateChangeText,
    rateMissingCurrency,
    priceChanges,
    rateRefusalOf,
    tablesIn,
} from '../currencyRates';
import { pricingRefusalOf, TOOL_PRICING_INVALID } from '../declaredPrices';

const refusal = (code: string, extra: Record<string, unknown> = {}) => ({
    details: { detail: { code, message: 'sentence', ...extra } },
});

describe('parseRateText', () => {
    it.each(['1', '1.0823', '0.000000000000000001', '1000000', '.5'])('takes %s', (text) => {
        expect(parseRateText(text)).toEqual({ ok: true, value: text.startsWith('.') ? `0${text}` : text });
    });
    it.each([
        ['', 'Enter a rate'],
        ['abc', 'A rate is a number such as 1.0823'],
        ['-1', 'A rate is a number such as 1.0823'],
        ['1e3', 'A rate is a number such as 1.0823'],
        ['0', 'A rate is above 0'],
        ['0.0', 'A rate is above 0'],
        ['1000000.1', 'A rate is at most 1000000'],
        ['1.0000000000000000001', 'A rate has at most 18 decimals'],
    ])('refuses %j', (text, problem) => {
        expect(parseRateText(text)).toEqual({ ok: false, problem });
    });
    it('keeps the decimal text exactly, never a float', () => {
        expect(parseRateText(' 1.10 ')).toEqual({ ok: true, value: '1.10' });
    });
});

describe('the impact of a rate', () => {
    const inUse = { EUR: { mcp_server: 2, skill: 1, agent_card: 0 }, USD: { mcp_server: 9, skill: 9, agent_card: 9 } };
    it('counts the tables declared in the currency', () => {
        expect(tablesIn(inUse, 'EUR')).toBe(3);
        expect(tablesIn(inUse, 'JPY')).toBe(0);
    });
    it('says what a dry run converts again and refuses', () => {
        const run = (tables: unknown[], refused = 0) => ({ dry_run: true, currency: 'EUR', usd_per_unit: '1.1', tables, refused, would_apply: refused === 0 }) as never;
        expect(dryRunText(run([]))).toBe('No price table is declared in EUR; nothing is converted again.');
        expect(dryRunText(run([{}]))).toBe('1 price table declared in EUR is converted again.');
        expect(dryRunText(run([{}, {}, {}]))).toBe('3 price tables declared in EUR are converted again.');
        expect(dryRunText(run([{}, {}, {}], 1))).toBe(
            '3 price tables declared in EUR are converted again: 2 would be converted, 1 would be refused, so the rate would not be set.',
        );
    });
    it('gives the change against the rate in effect', () => {
        expect(rateChangeText('1.0823', '1.1')).toBe('+1.6% on 1.0823');
        expect(rateChangeText('1.1', '1.0823')).toBe('-1.6% on 1.1');
        expect(rateChangeText('1', '1')).toBe('unchanged');
        expect(rateChangeText(null, '1.1')).toBeNull();
    });
});

describe('the prices a rate moves', () => {
    const before = {
        currency: 'USD', default_per_call: 0.43292, tools: { screen_entity: { per_call: 0.400451 }, health_probe: {} },
        declared: { currency: 'EUR', rate: { id: 'r1', usd_per_unit: '1.0823' }, default_per_call: '0.4' }, source: 'Vendor',
    };
    it('lists the amounts that differ, by their place in the table, and never what was declared', () => {
        const after = {
            ...before, default_per_call: 0.44, tools: { screen_entity: { per_call: 0.407 }, health_probe: {} },
            declared: { ...before.declared, rate: { id: 'r2', usd_per_unit: '1.1' } },
        };
        expect(priceChanges(before, after)).toEqual([
            { path: 'default_per_call', before: 0.43292, after: 0.44 },
            { path: 'tools.screen_entity.per_call', before: 0.400451, after: 0.407 },
        ]);
    });
    it('has none for an unchanged table, a refused one, or a price that appears or goes', () => {
        expect(priceChanges(before, before)).toEqual([]);
        expect(priceChanges(before, null)).toEqual([]);
        expect(priceChanges({ per_invocation: 0.15 }, { per_invocation: 0.15, extra: { per_call: 1 } })).toEqual([
            { path: 'extra.per_call', before: null, after: 1 },
        ]);
    });
});

describe('refusals', () => {
    it('reads the table a rate would break', () => {
        const r = rateRefusalOf(refusal('currency_rate_refused', {
            currency: 'JPY', table_kind: 'mcp_server', table_id: 'srv-1', table_name: 'Bureau',
            field: 'tools.screen.per_call', problem: 'above_maximum',
        }));
        expect(r).toEqual({
            code: 'currency_rate_refused', message: 'sentence', currency: 'JPY',
            table: { kind: 'mcp_server', id: 'srv-1', name: 'Bureau' }, field: 'tools.screen.per_call', problem: 'above_maximum',
        });
    });
    it('reads an invalid rate without a table', () => {
        expect(rateRefusalOf(refusal('currency_rate_invalid'))?.table).toBeNull();
    });
    it('is null for any other refusal', () => {
        expect(rateRefusalOf(refusal('in_use'))).toBeNull();
        expect(rateRefusalOf(new Error('x'))).toBeNull();
    });
    it('finds the currency a save has no rate for', () => {
        const r = pricingRefusalOf(refusal(TOOL_PRICING_INVALID, { field: 'currency', problem: 'currency_rate_missing' }), TOOL_PRICING_INVALID);
        expect(rateMissingCurrency(r, 'CHF')).toBe('CHF');
        const other = pricingRefusalOf(refusal(TOOL_PRICING_INVALID, { field: 'currency', problem: 'unsupported' }), TOOL_PRICING_INVALID);
        expect(rateMissingCurrency(other, 'CHF')).toBeNull();
        expect(rateMissingCurrency(null, 'CHF')).toBeNull();
    });
});

describe('convertToUsd', () => {
    it('converts exactly, to the micro-dollar, half to even', () => {
        expect(convertToUsd('0.37', '1.0823')).toBe('0.400451');
        expect(convertToUsd('1', '0.0000005')).toBe('0.000000');   // half of a micro-dollar: to even (0)
        expect(convertToUsd('1', '0.0000015')).toBe('0.000002');   // to even (2)
        expect(convertToUsd('1', '0.0000025')).toBe('0.000002');
        expect(convertToUsd('1', '0.00000251')).toBe('0.000003');
        expect(convertToUsd('1000', '0.0067')).toBe('6.700000');
        expect(convertToUsd('0.1', '0.2')).toBe('0.020000');       // no float error
    });
    it('is null for anything that is not a decimal', () => {
        expect(convertToUsd('', '1.1')).toBeNull();
        expect(convertToUsd('abc', '1.1')).toBeNull();
        expect(convertToUsd('1', 'x')).toBeNull();
        expect(convertToUsd('1', null)).toBeNull();
    });
});
