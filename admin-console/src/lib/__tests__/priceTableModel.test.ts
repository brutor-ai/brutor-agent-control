/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A price table as the console edits it: rows prefilled from what a server
 * has discovered, the table they declare, the problems found before a save,
 * and the row a refusal's field is about.
 */

import { describe, expect, it } from 'vitest';

import type { ToolPricingTable } from '../declaredPrices';
import {
    buildSkillPricing,
    buildTaskTable,
    buildToolTable,
    discoveredItemsOf,
    hasProblems,
    newRow,
    rowOfField,
    sameTable,
    skillPriceModel,
    taskTableModel,
    toolTableModel,
    type ToolTableModel,
} from '../priceTableModel';

const DISCOVERED = {
    tools: ['screen_entity', 'batch_screen', 'health_probe'],
    prompts: ['adverse_media_summary'],
    resources: ['bureau://status', 'bureau://reports/{report_id}'],
};

const STORED: ToolPricingTable = {
    currency: 'USD',
    default_per_call: 0.1,
    tools: {
        batch_screen: { per_call: 2.5, charge_on: 'success' },
        health_probe: {},
        retired_tool: { per_call: 1 },
        screen_entity: { per_call: 0.4 },
    },
    resources: { default_per_read: 0, uris: [{ pattern: 'bureau://reports/{report_id}', per_read: 0.05 }] },
    prompts: { names: { adverse_media_summary: { per_get: 0.02 } } },
    source: 'Vendor order form',
};

describe('what a server has discovered', () => {
    it('is read by the names a price table uses, and ignores what is not one', () => {
        expect(discoveredItemsOf({
            tools: [{ name: 'a' }, { title: 'no name' }, 'junk'],
            prompts: [{ name: 'p' }],
            resources: [{ uri: 'x://1', name: 'One' }],
            resource_templates: [{ uriTemplate: 'x://{id}' }],
        })).toEqual({ tools: ['a'], prompts: ['p'], resources: ['x://1', 'x://{id}'] });
        expect(discoveredItemsOf(null)).toEqual({ tools: [], prompts: [], resources: [] });
    });
});

describe('a stored table as rows', () => {
    const model = toolTableModel(STORED, DISCOVERED);

    it('has one row per discovered item, then one per entry that names nothing discovered', () => {
        expect(model.tools.rows.map((r) => [r.name, r.choice, r.amount, r.onSuccess, r.discovered])).toEqual([
            ['screen_entity', 'price', '0.4', false, true],
            ['batch_screen', 'price', '2.5', true, true],
            ['health_probe', 'unpriced', '', false, true],
            ['retired_tool', 'price', '1', false, false],
        ]);
        expect(model.tools.defaultAmount).toBe('0.1');
        expect(model.resources.rows.map((r) => [r.name, r.choice])).toEqual([
            ['bureau://status', 'default'],
            ['bureau://reports/{report_id}', 'price'],
        ]);
        expect(model.resources.defaultAmount).toBe('0');
        expect(model.prompts.rows.map((r) => [r.name, r.choice, r.amount])).toEqual([['adverse_media_summary', 'price', '0.02']]);
        expect(model.source).toBe('Vendor order form');
        expect(model.currency).toBe('USD');
    });

    it('builds back to the same table', () => {
        const built = buildToolTable(model);
        expect(hasProblems(built)).toBe(false);
        expect(sameTable(built.table, {
            currency: 'USD',
            default_per_call: 0.1,
            tools: {
                screen_entity: { per_call: 0.4 },
                batch_screen: { per_call: 2.5, charge_on: 'success' },
                health_probe: {},
                retired_tool: { per_call: 1 },
            },
            resources: { default_per_read: 0, uris: [{ pattern: 'bureau://reports/{report_id}', per_read: 0.05 }] },
            prompts: { names: { adverse_media_summary: { per_get: 0.02 } } },
            source: 'Vendor order form',
        })).toBe(true);
    });

    it('has the discovered rows only, all on the default, when nothing is stored', () => {
        const empty = toolTableModel(null, DISCOVERED);
        expect(empty.tools.rows.every((r) => r.choice === 'default' && r.discovered)).toBe(true);
        expect(empty.tools.defaultAmount).toBe('');
        expect(buildToolTable(empty).table).toBeNull();
    });
});

describe('a table declared in another currency', () => {
    const EUR: ToolPricingTable = {
        currency: 'USD',
        default_per_call: 0.43292,
        tools: { batch_screen: { per_call: 2.70575, charge_on: 'success' }, health_probe: {}, screen_entity: { per_call: 0.400451 } },
        resources: { default_per_read: 0, uris: [{ pattern: 'bureau://reports/{report_id}', per_read: 0.054115 }] },
        prompts: { names: { adverse_media_summary: { per_get: 0.021646 } } },
        declared: {
            currency: 'EUR',
            rate: { id: 'r1', usd_per_unit: '1.0823', effective_at: '2026-11-23T10:15:00.123456Z' },
            default_per_call: '0.4',
            tools: { batch_screen: '2.5', screen_entity: '0.37' },
            resources: { default_per_read: '0', uris: { 'bureau://reports/{report_id}': '0.05' } },
            prompts: { names: { adverse_media_summary: '0.02' } },
        },
    };

    it('is edited in the declared currency and amounts', () => {
        const model = toolTableModel(EUR, DISCOVERED);
        expect(model.currency).toBe('EUR');
        expect(model.tools.defaultAmount).toBe('0.4');
        expect(model.tools.rows.map((r) => [r.name, r.amount])).toEqual([['screen_entity', '0.37'], ['batch_screen', '2.5'], ['health_probe', '']]);
        expect(model.resources.rows[1].amount).toBe('0.05');
        expect(model.prompts.rows[0].amount).toBe('0.02');
    });

    it('is sent in the declared currency and amounts, never with the stored mirror', () => {
        const table = buildToolTable(toolTableModel(EUR, DISCOVERED)).table;
        expect(table).toMatchObject({ currency: 'EUR', default_per_call: 0.4, tools: { screen_entity: { per_call: 0.37 } } });
        expect(table && 'declared' in table).toBe(false);
    });
});

describe('the table the rows declare', () => {
    const fresh = (): ToolTableModel => toolTableModel(null, DISCOVERED);

    it('prices a free item at 0 and keeps charge_on only beside a price', () => {
        const model = fresh();
        model.tools.rows[0] = { ...model.tools.rows[0], choice: 'free', onSuccess: true };
        model.tools.rows[1] = { ...model.tools.rows[1], choice: 'default', onSuccess: true };
        expect(buildToolTable(model).table).toEqual({ currency: 'USD', tools: { screen_entity: { per_call: 0, charge_on: 'success' } } });
    });

    it('drops an unpriced row where its part has no default, and keeps it under a default', () => {
        const model = fresh();
        model.tools.rows[0] = { ...model.tools.rows[0], choice: 'unpriced' };
        model.prompts.rows[0] = { ...model.prompts.rows[0], choice: 'price', amount: '0.02' };
        expect(buildToolTable(model).table).toEqual({ currency: 'USD', prompts: { names: { adverse_media_summary: { per_get: 0.02 } } } });
        model.tools.defaultAmount = '0.1';
        expect(buildToolTable(model).table?.tools).toEqual({ screen_entity: {} });
    });

    it('names each problem at its row or its field, and builds no table with a problem it can see', () => {
        const model = fresh();
        model.tools.rows[0] = { ...model.tools.rows[0], choice: 'price', amount: 'abc' };
        const blank = { ...newRow(), name: '  ', amount: '1' };
        const twice = { ...newRow(), name: 'batch_screen', amount: '1' };
        model.tools.rows.push(blank, twice);
        model.resources.defaultAmount = '-1';
        model.source = 'x'.repeat(501);
        const built = buildToolTable(model);
        expect(built.rowProblems[model.tools.rows[0].id]).toBe('A price is a number such as 0.4');
        expect(built.rowProblems[blank.id]).toBe('Enter the tool name');
        expect(built.rowProblems[twice.id]).toBe('This tool name is priced twice');
        expect(built.fieldProblems['resources.default_per_read']).toBeDefined();
        expect(built.fieldProblems.source).toBeDefined();
        expect(hasProblems(built)).toBe(true);
    });

    it('refuses a name with a control character', () => {
        const model = fresh();
        const bad = { ...newRow(), name: 'a\u0007b', amount: '1' };
        model.prompts.rows.push(bad);
        expect(buildToolTable(model).rowProblems[bad.id]).toBe('A prompt name has no control characters');
    });

    it('says where each sent row is, so a refusal is shown at its row', () => {
        const model = fresh();
        const a = { ...newRow(), name: 'bureau://a/{x}', amount: '1' };
        const b = { ...newRow(), name: 'bureau://a/{x}/full', amount: '2' };
        model.resources.rows.push(a, b);
        model.tools.rows[0] = { ...model.tools.rows[0], choice: 'price', amount: '0.4' };
        const dotted = { ...newRow(), name: 'screen_entity.v2', amount: '1' };
        model.tools.rows.push(dotted);
        const built = buildToolTable(model);
        expect(built.rowPaths[a.id]).toBe('resources.uris[0]');
        expect(built.rowPaths[b.id]).toBe('resources.uris[1]');
        expect(rowOfField('resources.uris[1].pattern', built.rowPaths)).toBe(b.id);
        expect(rowOfField('tools.screen_entity.per_call', built.rowPaths)).toBe(model.tools.rows[0].id);
        expect(rowOfField('tools.screen_entity.v2.per_call', built.rowPaths)).toBe(dotted.id);
        expect(rowOfField('default_per_call', built.rowPaths)).toBeNull();
    });

    it('trims an operator\'s name and source, and keeps the currency it is declared in', () => {
        const model = { ...fresh(), currency: 'EUR', source: '  list price  ' };
        model.tools.rows.push({ ...newRow(), name: '  extra  ', amount: '3' });
        expect(buildToolTable(model).table).toEqual({ currency: 'EUR', tools: { extra: { per_call: 3 } }, source: 'list price' });
    });
});

describe('an agent card\'s task prices', () => {
    it('has a row per card skill and builds the stored shape', () => {
        const model = taskTableModel({ currency: 'USD', default_per_task: 0.5, skills: { fraud_screen: { per_task: 1.2, charge_on: 'success' }, ping: {} } }, ['fraud_screen', 'ping', 'other']);
        expect(model.skills.rows.map((r) => [r.name, r.choice])).toEqual([['fraud_screen', 'price'], ['ping', 'unpriced'], ['other', 'default']]);
        expect(buildTaskTable(model).table).toEqual({
            currency: 'USD', default_per_task: 0.5, skills: { fraud_screen: { per_task: 1.2, charge_on: 'success' }, ping: {} },
        });
        expect(buildTaskTable(taskTableModel(null, ['a'])).table).toBeNull();
        expect(buildTaskTable(taskTableModel(null, ['a'])).rowPaths).toEqual({});
    });
});

describe('a skill\'s price', () => {
    it('is unpriced, free or a price, with its source', () => {
        expect(skillPriceModel(null)).toEqual({ currency: 'USD', choice: 'unpriced', amount: '', onSuccess: false, source: '' });
        expect(skillPriceModel({ currency: 'USD', per_invocation: 0 }).choice).toBe('free');
        const priced = skillPriceModel({ currency: 'USD', per_invocation: 0.15, charge_on: 'success', source: 'metered' });
        expect(priced).toEqual({ currency: 'USD', choice: 'price', amount: '0.15', onSuccess: true, source: 'metered' });
        expect(buildSkillPricing(priced).table).toEqual({ currency: 'USD', per_invocation: 0.15, charge_on: 'success', source: 'metered' });
        expect(buildSkillPricing({ ...priced, choice: 'unpriced' }).table).toBeNull();
        expect(buildSkillPricing({ ...priced, amount: '' }).fieldProblems.per_invocation).toBe('Enter a price');
    });

    it('is read in the currency and amount it was declared in', () => {
        const stored = {
            currency: 'USD', per_invocation: 0.162345,
            declared: { currency: 'EUR', rate: { id: 'r', usd_per_unit: '1.0823', effective_at: 't' }, per_invocation: '0.15' },
        };
        expect(skillPriceModel(stored)).toMatchObject({ currency: 'EUR', choice: 'price', amount: '0.15' });
    });
});
