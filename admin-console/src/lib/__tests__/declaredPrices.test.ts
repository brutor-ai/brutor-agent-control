/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Declared prices as the console shows and reads them: money in its
 * currency, a price per unit, counts per kind, a typed price, the gateway's
 * rule for tools and prompts, and a refusal of a price table.
 *
 * The rule for tools and prompts is also held to the declared-price cases
 * the gateway and the Control Plane run (`tool_pricing_cases.json`, the
 * gateway core's copy), where that file is beside the console.
 */

import { existsSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
    countsByKindText,
    declaredAt,
    declaredCurrencyOf,
    formatChargedUsd,
    formatDeclaredAmount,
    formatMoney,
    parsePriceText,
    priceBadgeText,
    priceKindLabel,
    pricingRefusalOf,
    resolvePromptPrice,
    resolveSkillPrice,
    resolveTemplatePrice,
    resolveToolPrice,
    storedTable,
    TOOL_PRICING_INVALID,
    type ResolvedPrice,
    type ToolPricingTable,
} from '../declaredPrices';
import { GatewayAPIError } from '../gatewayApi/base';
import { siblingForTest } from '../../../scripts/sibling-repositories.mjs';

const TABLE: ToolPricingTable = {
    currency: 'USD',
    default_per_call: 0.1,
    tools: {
        screen_entity: { per_call: 0.4 },
        batch_screen: { per_call: 2.5, charge_on: 'success' },
        status: { per_call: 0 },
        health_probe: {},
    },
    prompts: { default_per_get: 0.01, names: { summary: { per_get: 0.02 }, sealed: {} } },
};

describe('money', () => {
    it('names its currency and keeps the decimals a price has', () => {
        expect(formatMoney(0.4, 'USD')).toBe('$0.40');
        expect(formatMoney(0.000125, 'USD')).toBe('$0.000125');
        expect(formatMoney(12, 'EUR')).toBe('€12.00');
        expect(formatChargedUsd(3.2)).toBe('$3.20');
    });

    it('writes a code it cannot format as the number and the code', () => {
        expect(formatMoney(1.5, 'X1')).toBe('1.50 X1');
    });

    it('shows the US dollar figure beside a declared amount in another currency, and only then', () => {
        expect(formatDeclaredAmount(0.4, 'EUR', 0.43)).toBe('€0.40 (≈ $0.43)');
        expect(formatDeclaredAmount(0.4, 'USD', 0.4)).toBe('$0.40');
        expect(formatDeclaredAmount(0.4, 'EUR')).toBe('€0.40');
    });

    it('reads a badge per unit, free and unpriced', () => {
        expect(priceBadgeText({ priced: true, amount: 0.4, chargeOn: 'dispatch' }, 'call')).toBe('$0.40 / call');
        expect(priceBadgeText({ priced: true, amount: 0, chargeOn: 'dispatch' }, 'read')).toBe('free');
        expect(priceBadgeText({ priced: false }, 'get')).toBe('unpriced');
    });

    it('reads a price declared in another currency in it, with what the gateway charges beside it', () => {
        const list = { currency: 'GBP', amount: 1 };
        expect(priceBadgeText({ priced: true, amount: 1.27, chargeOn: 'dispatch', list }, 'task')).toBe('£1.00 (≈ $1.27) / task');
        expect(priceBadgeText({ priced: true, amount: 0, chargeOn: 'dispatch', list: { currency: 'EUR', amount: 0 } }, 'call')).toBe('free');
    });
});

describe('counts per kind', () => {
    it('reads the kinds in order, singular and plural, unknown kinds last, zeros left out', () => {
        expect(countsByKindText({ resource: 1, tool: 3, zeta: 2, prompt: 0 })).toBe('3 tool calls, 1 resource read, 2 zeta');
        expect(countsByKindText({})).toBe('');
        expect(countsByKindText(null)).toBe('');
        expect(priceKindLabel('a2a_task')).toBe('A2A tasks');
        expect(priceKindLabel('other')).toBe('other');
    });
});

describe('a price as typed', () => {
    it('takes a plain decimal from 0 to 1000 with at most six decimals', () => {
        expect(parsePriceText(' 0.4 ')).toEqual({ ok: true, value: 0.4 });
        expect(parsePriceText('.5')).toEqual({ ok: true, value: 0.5 });
        expect(parsePriceText('1000')).toEqual({ ok: true, value: 1000 });
        expect(parsePriceText('0.000001')).toEqual({ ok: true, value: 0.000001 });
    });

    it('says what is wrong with anything else', () => {
        expect(parsePriceText('')).toEqual({ ok: false, problem: 'Enter a price' });
        expect(parsePriceText('-1')).toMatchObject({ ok: false });
        expect(parsePriceText('1e3')).toMatchObject({ ok: false });
        expect(parsePriceText('NaN')).toMatchObject({ ok: false });
        expect(parsePriceText('0.0000001')).toEqual({ ok: false, problem: 'A price has at most 6 decimals' });
        expect(parsePriceText('1000.01')).toEqual({ ok: false, problem: 'A price is from 0 to 1000' });
    });
});

describe('the gateway\'s rule for tools and prompts', () => {
    it('prices a tool by its entry, then the default; an entry without a price is unpriced', () => {
        expect(resolveToolPrice(TABLE, 'screen_entity')).toEqual({ priced: true, amount: 0.4, chargeOn: 'dispatch' });
        expect(resolveToolPrice(TABLE, 'batch_screen')).toEqual({ priced: true, amount: 2.5, chargeOn: 'success' });
        expect(resolveToolPrice(TABLE, 'status')).toEqual({ priced: true, amount: 0, chargeOn: 'dispatch' });
        expect(resolveToolPrice(TABLE, 'health_probe')).toEqual({ priced: false });
        expect(resolveToolPrice(TABLE, 'other')).toEqual({ priced: true, amount: 0.1, chargeOn: 'dispatch' });
        expect(resolveToolPrice(TABLE, 'Screen_Entity')).toEqual({ priced: true, amount: 0.1, chargeOn: 'dispatch' });
        expect(resolveToolPrice(null, 'screen_entity')).toEqual({ priced: false });
        expect(resolveToolPrice({ currency: 'USD', tools: { a: { per_call: 1 } } }, 'b')).toEqual({ priced: false });
    });

    it('does not read an inherited member as an entry', () => {
        expect(resolveToolPrice({ currency: 'USD', tools: {} }, 'constructor')).toEqual({ priced: false });
    });

    it('prices a prompt the same way over its own part', () => {
        expect(resolvePromptPrice(TABLE, 'summary')).toEqual({ priced: true, amount: 0.02, chargeOn: 'dispatch' });
        expect(resolvePromptPrice(TABLE, 'sealed')).toEqual({ priced: false });
        expect(resolvePromptPrice(TABLE, 'other')).toEqual({ priced: true, amount: 0.01, chargeOn: 'dispatch' });
        expect(resolvePromptPrice({ currency: 'USD', default_per_call: 1 }, 'x')).toEqual({ priced: false });
    });

    it('prices a skill invocation by its price, unpriced without one', () => {
        expect(resolveSkillPrice({ currency: 'USD', per_invocation: 0.15, charge_on: 'success' })).toEqual({ priced: true, amount: 0.15, chargeOn: 'success' });
        expect(resolveSkillPrice({ currency: 'USD', per_invocation: 0 })).toEqual({ priced: true, amount: 0, chargeOn: 'dispatch' });
        expect(resolveSkillPrice({ currency: 'USD' })).toEqual({ priced: false });
        expect(resolveSkillPrice(null)).toEqual({ priced: false });
        expect(resolveSkillPrice({
            currency: 'USD', per_invocation: 0.162345,
            declared: { currency: 'EUR', rate: { id: 'r', usd_per_unit: '1.0823', effective_at: 't' }, per_invocation: '0.15' },
        })).toEqual({ priced: true, amount: 0.162345, chargeOn: 'dispatch', list: { currency: 'EUR', amount: 0.15 } });
    });

    it('prices a resource template only where every read it produces has the same price', () => {
        const onlyDefault: ToolPricingTable = { currency: 'USD', resources: { default_per_read: 0.001 } };
        expect(resolveTemplatePrice(onlyDefault, 'b://r/{id}')).toEqual({ priced: true, amount: 0.001, chargeOn: 'dispatch' });
        const only: ToolPricingTable = { currency: 'USD', resources: { uris: [{ pattern: 'b://r/{id}', per_read: 0.05, charge_on: 'success' }] } };
        expect(resolveTemplatePrice(only, 'b://r/{id}')).toEqual({ priced: true, amount: 0.05, chargeOn: 'success' });
        const two: ToolPricingTable = {
            currency: 'USD',
            resources: { uris: [{ pattern: 'b://r/{id}', per_read: 0.05 }, { pattern: 'b://r/{id}/full', per_read: 0.25 }] },
        };
        expect(resolveTemplatePrice(two, 'b://r/{id}')).toBeNull();
        expect(resolveTemplatePrice({ currency: 'USD', default_per_call: 1 }, 'b://r/{id}')).toEqual({ priced: false });
        expect(resolveTemplatePrice(null, 'b://r/{id}')).toEqual({ priced: false });
    });
});

describe('a table declared in another currency', () => {
    // Stored in US dollars, with what it was declared as beside it.
    const EUR: ToolPricingTable = {
        currency: 'USD',
        default_per_call: 0.43292,
        tools: { screen_entity: { per_call: 0.400451 }, batch_screen: { per_call: 2.70575, charge_on: 'success' }, health_probe: {} },
        resources: { uris: [{ pattern: 'bureau://reports/{report_id}', per_read: 0.054115 }] },
        prompts: { names: { summary: { per_get: 0.021646 } } },
        declared: {
            currency: 'EUR',
            rate: { id: 'r1', usd_per_unit: '1.0823', effective_at: '2026-11-23T10:15:00.123456Z' },
            default_per_call: '0.4',
            tools: { batch_screen: '2.5', screen_entity: '0.37' },
            resources: { uris: { 'bureau://reports/{report_id}': '0.05' } },
            prompts: { names: { summary: '0.02' } },
        },
    };

    it('resolves to the charged US dollars and the declared amount', () => {
        expect(resolveToolPrice(EUR, 'screen_entity')).toEqual({ priced: true, amount: 0.400451, chargeOn: 'dispatch', list: { currency: 'EUR', amount: 0.37 } });
        expect(resolveToolPrice(EUR, 'other')).toEqual({ priced: true, amount: 0.43292, chargeOn: 'dispatch', list: { currency: 'EUR', amount: 0.4 } });
        expect(resolveToolPrice(EUR, 'health_probe')).toEqual({ priced: false });
        expect(resolvePromptPrice(EUR, 'summary')).toMatchObject({ list: { currency: 'EUR', amount: 0.02 } });
        expect(resolveTemplatePrice(EUR, 'bureau://reports/{report_id}')).toMatchObject({ amount: 0.054115, list: { currency: 'EUR', amount: 0.05 } });
        expect(priceBadgeText(resolveToolPrice(EUR, 'screen_entity'), 'call')).toBe('€0.37 (≈ $0.400451) / call');
    });

    it('names the declared currency, and reads nothing from a mirror that is not one', () => {
        expect(declaredCurrencyOf(EUR)).toBe('EUR');
        expect(declaredCurrencyOf(TABLE)).toBe('USD');
        expect(declaredCurrencyOf(null)).toBe('USD');
        expect(declaredAt(EUR, ['tools', 'screen_entity'])).toEqual({ currency: 'EUR', amount: 0.37 });
        expect(declaredAt(EUR, ['tools', 'health_probe'])).toBeNull();
        expect(declaredAt(TABLE, ['default_per_call'])).toBeNull();
        const bad = { ...EUR, declared: { ...EUR.declared!, default_per_call: 0.4 as unknown as string } };
        expect(declaredAt(bad, ['default_per_call'])).toBeNull();
        expect(resolveToolPrice(bad, 'other')).toEqual({ priced: true, amount: 0.43292, chargeOn: 'dispatch' });
    });
});

describe('the cases the gateway and the Control Plane run', () => {
    const core = siblingForTest('core-gateway', 'declared prices: the tool and prompt cases of tool_pricing_cases.json');
    const file = core === null ? null : resolve(core, 'tests/fixtures/tool_pricing_cases.json');
    const cases: unknown = file !== null && existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : null;

    const expected = (expect_: unknown): ResolvedPrice => {
        if (expect_ === 'unpriced') return { priced: false };
        const e = expect_ as { priced: number; charge_on: 'dispatch' | 'success' };
        return { priced: true, amount: e.priced / 1_000_000, chargeOn: e.charge_on };
    };
    // The cases' expectations name the charged price; a declared amount is held by the cases above.
    const micros = (price: ResolvedPrice): ResolvedPrice =>
        price.priced ? { priced: true, amount: Math.round(price.amount * 1_000_000) / 1_000_000, chargeOn: price.chargeOn } : price;

    it.runIf(cases !== null)('resolves every tool case as the gateway does', () => {
        const rows = (cases as { resolve_cases: Array<{ name: string; table: ToolPricingTable | null; tool: string; expect: unknown }> }).resolve_cases;
        expect(rows.length).toBeGreaterThan(10);
        const differ = rows.filter((c) => JSON.stringify(micros(resolveToolPrice(c.table, c.tool))) !== JSON.stringify(expected(c.expect)));
        expect(differ.map((c) => c.name)).toEqual([]);
    });

    it.runIf(cases !== null)('resolves every prompt case as the gateway does', () => {
        const rows = (cases as { prompt_resolve_cases: Array<{ name: string; table: ToolPricingTable | null; prompt: string; expect: unknown }> }).prompt_resolve_cases;
        expect(rows.length).toBeGreaterThan(5);
        const differ = rows.filter((c) => JSON.stringify(micros(resolvePromptPrice(c.table, c.prompt))) !== JSON.stringify(expected(c.expect)));
        expect(differ.map((c) => c.name)).toEqual([]);
    });

    it.runIf(cases !== null)('never prices a template the gateway leaves unpriced in a listing', () => {
        type Listing = { name: string; kind: string; table: ToolPricingTable | null; items: Array<{ uriTemplate?: string }>; expect: Array<{ _meta?: Record<string, unknown> }> };
        const rows = (cases as { listing_cases: Listing[] }).listing_cases.filter((c) => c.kind === 'resource_template');
        expect(rows.length).toBeGreaterThan(0);
        // Where the gateway lists no price the console states none either,
        // and where both state one it is the same.
        const wrong = rows.flatMap((c) =>
            c.items.flatMap((item, i) => {
                const ours = resolveTemplatePrice(c.table, item.uriTemplate ?? '');
                const listed = c.expect[i]?._meta?.['brutor/price'] as { amount_micros: number } | undefined;
                const oursMicros = ours !== null && ours.priced ? Math.round(ours.amount * 1_000_000) : null;
                const fine = listed === undefined ? oursMicros === null : oursMicros === null || oursMicros === listed.amount_micros;
                return fine ? [] : [`${c.name}: ${item.uriTemplate}`];
            }),
        );
        expect(wrong).toEqual([]);
    });
});

describe('a refused price table', () => {
    it('is read from the error with its field and problem', () => {
        const error = new GatewayAPIError('refused', 422, undefined, {
            detail: { code: TOOL_PRICING_INVALID, message: 'tools.x.per_call is out of range', field: 'tools.x.per_call', problem: 'out_of_range' },
        });
        expect(pricingRefusalOf(error, TOOL_PRICING_INVALID)).toEqual({
            field: 'tools.x.per_call', problem: 'out_of_range', message: 'tools.x.per_call is out of range',
        });
    });

    it('is not another refusal, nor a plain error', () => {
        const other = new GatewayAPIError('x', 422, undefined, { detail: { code: 'skill_pricing_invalid', message: 'm', field: '', problem: 'p' } });
        expect(pricingRefusalOf(other, TOOL_PRICING_INVALID)).toBeNull();
        expect(pricingRefusalOf(new Error('boom'), TOOL_PRICING_INVALID)).toBeNull();
        expect(pricingRefusalOf({ detail: 'a sentence' }, TOOL_PRICING_INVALID)).toBeNull();
    });

    it('still has a sentence when the refusal carries none', () => {
        const bare = new GatewayAPIError('x', 422, undefined, { detail: { code: TOOL_PRICING_INVALID, field: 'currency', problem: 'currency_not_usd' } });
        expect(pricingRefusalOf(bare, TOOL_PRICING_INVALID)?.message).toContain('currency_not_usd');
    });
});

describe('a stored table read from an answer', () => {
    it('is a record with a currency, or nothing', () => {
        expect(storedTable({ currency: 'USD', default_per_call: 1 })).toEqual({ currency: 'USD', default_per_call: 1 });
        expect(storedTable(null)).toBeNull();
        expect(storedTable({ default_per_call: 1 })).toBeNull();
        expect(storedTable('USD')).toBeNull();
    });
});
