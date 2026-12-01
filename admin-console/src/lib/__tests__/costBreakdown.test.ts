/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Cost tab reads the cost breakdown through one narrowing reader: every
 * figure it shows is a number the answer proved to be one, and a part the
 * answer lacks reads as zero, never as "undefined" or NaN.
 */

import { describe, expect, it } from 'vitest';

import {
    COST_SERIES_DIMENSIONS,
    costSeriesDimensionLabel,
    costSeriesKeyLabel,
    readCostBreakdown,
} from '../costBreakdown';

const wellFormed = {
    period_hours: 720,
    window: { start: '2026-11-01T00:00:00+00:00', end: null },
    plane: 'all',
    totals: { cost: 15.61, tokens: 120000, requests: 340 },
    by_source: {
        governed: { cost: 15.61, tokens: 120000, requests: 340 },
        observed: { cost: 0, tokens: 0, requests: 0 },
    },
    by_resource_type: {
        model: { cost: 12.41, requests: 300, failed: 2 },
        tool: {
            cost: 3.2,
            requests: 40,
            failed: 3,
            unpriced: 5,
            by_kind: {
                tool: { cost: 3.0, requests: 30, unpriced: 4 },
                resource: { cost: 0.2, requests: 8, unpriced: 1 },
                prompt: { cost: 0, requests: 0, unpriced: 0 },
                skill: { cost: 0, requests: 2, unpriced: 0 },
                a2a_task: { cost: 0, requests: 0, unpriced: 0 },
            },
        },
    },
    by_provider: [{ key: 'openai', cost: 12.41, tokens: 120000, requests: 300, prev_cost: 10, prev_requests: 250 }],
    by_model: [{ key: 'gpt-4o', cost: 12.41, tokens: 120000, requests: 300 }],
    by_team: [{ key: 'grp_1', name: 'Fraud', cost: 15.61, tokens: 120000, requests: 340 }],
    by_user: [{ key: 7, name: 'ana', cost: 1, tokens: 10, requests: 1 }],
    previous: {
        start: '2026-10-02T00:00:00+00:00',
        end: '2026-11-01T00:00:00+00:00',
        totals: { cost: 10, tokens: 90000, requests: 250 },
        by_resource_type: {
            model: { cost: 9, requests: 240, failed: 0 },
            tool: { cost: 1, requests: 10, failed: 0, unpriced: 0, by_kind: { tool: { cost: 1, requests: 10, unpriced: 0 } } },
        },
    },
    currency: 'USD',
};

describe('readCostBreakdown', () => {
    it('reads a well-formed answer, the model / tool split and its kinds included', () => {
        const b = readCostBreakdown(wellFormed);
        expect(b.totals).toEqual({ cost: 15.61, tokens: 120000, requests: 340 });
        expect(b.by_source.governed.cost).toBe(15.61);
        expect(b.by_resource_type.model).toEqual({ cost: 12.41, requests: 300, failed: 2 });
        expect(b.by_resource_type.tool.cost).toBe(3.2);
        expect(b.by_resource_type.tool.failed).toBe(3);
        expect(b.by_resource_type.tool.unpriced).toBe(5);
        expect(b.by_resource_type.tool.by_kind.resource).toEqual({ cost: 0.2, requests: 8, unpriced: 1 });
        expect(b.by_provider[0]).toEqual({ key: 'openai', cost: 12.41, tokens: 120000, requests: 300, prev_cost: 10, prev_requests: 250 });
        expect(b.by_team[0].name).toBe('Fraud');
        // A numeric key (a user id) is read as its text.
        expect(b.by_user[0].key).toBe('7');
        expect(b.previous?.totals.cost).toBe(10);
        expect(b.previous?.by_resource_type.tool.by_kind.tool.cost).toBe(1);
        expect(b.currency).toBe('USD');
    });

    it('has every price kind on the tool side, a kind the answer leaves out at zero', () => {
        const b = readCostBreakdown(wellFormed);
        expect(Object.keys(b.previous!.by_resource_type.tool.by_kind).sort()).toEqual(
            ['a2a_task', 'prompt', 'resource', 'skill', 'tool'],
        );
        expect(b.previous!.by_resource_type.tool.by_kind.skill).toEqual({ cost: 0, requests: 0, unpriced: 0 });
    });

    it('keeps a price kind the console does not know yet', () => {
        const b = readCostBreakdown({
            by_resource_type: { tool: { cost: 1, requests: 1, failed: 0, unpriced: 0, by_kind: { batch: { cost: 1, requests: 1, unpriced: 0 } } } },
        });
        expect(b.by_resource_type.tool.by_kind.batch).toEqual({ cost: 1, requests: 1, unpriced: 0 });
    });

    it('reads an answer without the split, or without anything, as zeros and empty lists', () => {
        for (const value of [{}, null, undefined, 'nope', 42, []]) {
            const b = readCostBreakdown(value);
            expect(b.totals).toEqual({ cost: 0, tokens: 0, requests: 0 });
            expect(b.by_source.observed).toEqual({ cost: 0, tokens: 0, requests: 0 });
            expect(b.by_resource_type.model).toEqual({ cost: 0, requests: 0, failed: 0 });
            expect(b.by_resource_type.tool.unpriced).toBe(0);
            expect(b.by_provider).toEqual([]);
            expect(b.previous).toBeNull();
            expect(b.currency).toBe('USD');
        }
    });

    it('reads garbage figures as zero and drops rows without a key', () => {
        const b = readCostBreakdown({
            totals: { cost: 'lots', tokens: Number.NaN, requests: null },
            by_resource_type: { model: { cost: Infinity, requests: '3', failed: true }, tool: 'x' },
            by_provider: [{ cost: 1 }, 'row', { key: 'anthropic', cost: '2' }, { key: null, cost: 1 }],
            previous: 'yesterday',
        });
        expect(b.totals).toEqual({ cost: 0, tokens: 0, requests: 0 });
        expect(b.by_resource_type.model).toEqual({ cost: 0, requests: 0, failed: 0 });
        expect(b.by_resource_type.tool.cost).toBe(0);
        expect(b.by_provider).toEqual([{ key: 'anthropic', cost: 0, tokens: 0, requests: 0 }]);
        expect(b.previous).toBeNull();
    });
});

describe('the cost series dimensions', () => {
    it('offers provider, model, team, resource type and price kind', () => {
        expect(COST_SERIES_DIMENSIONS.map((d) => d.value)).toEqual(['provider', 'model', 'team', 'resource_type', 'price_kind']);
        expect(costSeriesDimensionLabel('resource_type')).toBe('resource type');
        expect(costSeriesDimensionLabel('price_kind')).toBe('price kind');
        expect(costSeriesDimensionLabel('provider')).toBe('provider');
    });

    it('names the bands of the model / tool and price kind series in words', () => {
        expect(costSeriesKeyLabel('resource_type', 'model', 'model')).toBe('Model');
        expect(costSeriesKeyLabel('resource_type', 'tool', 'tool')).toBe('Tool (declared prices)');
        expect(costSeriesKeyLabel('price_kind', 'model', 'model')).toBe('Model');
        expect(costSeriesKeyLabel('price_kind', 'resource', 'resource')).toBe('Resource reads');
        expect(costSeriesKeyLabel('price_kind', 'a2a_task', 'a2a_task')).toBe('A2A tasks');
        expect(costSeriesKeyLabel('price_kind', 'other', 'Other')).toBe('Other');
        // Other dimensions keep the name the server gave.
        expect(costSeriesKeyLabel('team', 'grp_1', 'Fraud')).toBe('Fraud');
    });
});
