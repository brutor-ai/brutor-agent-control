/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What a run, an action and the Assurance Report say about declared tool
 * spend, read the way every screen reads it.
 *
 * Worth defending: an answer from before declared prices (no tool fields)
 * reads as "split unknown", never as "no tool spend"; a waived call is not
 * an unpriced one; the report section is narrowed, so a malformed one is
 * dropped instead of rendering `undefined`; unknown price kinds survive.
 */

import { describe, expect, it } from 'vitest';

import {
    CEILING_CLAIM_LABELS,
    actionPrice,
    readToolSpendSection,
    runCostSplit,
    runCostTitle,
    toolAttribution,
} from '../toolSpend';
import type { RunAction } from '../aiSystemTypes';

describe('runCostSplit', () => {
    it('splits the total into model and declared tool spend', () => {
        const split = runCostSplit({
            total_cost_usd: 1.5,
            tool_cost_usd: 0.4,
            model_cost_usd: 1.1,
            unpriced_tool_call_count: 2,
            unpriced_by_kind: { tool: 1, resource: 1 },
        });
        expect(split).toEqual({
            known: true,
            total: 1.5,
            model: 1.1,
            tool: 0.4,
            unpriced: 2,
            unpricedByKind: { tool: 1, resource: 1 },
        });
    });

    it('derives the model figure when the answer does not carry it', () => {
        const split = runCostSplit({ total_cost_usd: 1, tool_cost_usd: 0.25 });
        expect(split.known).toBe(true);
        expect(split.model).toBeCloseTo(0.75);
        expect(split.unpriced).toBe(0);
    });

    it('an answer from before declared prices reads as split unknown, not as zero tool spend', () => {
        const split = runCostSplit({ total_cost_usd: 0.3 });
        expect(split.known).toBe(false);
        expect(split.total).toBe(0.3);
        expect(runCostTitle(split)).toBe('');
    });

    it('never shows a negative model figure', () => {
        expect(runCostSplit({ total_cost_usd: 0.1, tool_cost_usd: 0.2 }).model).toBe(0);
    });

    it('names both parts and the unpriced calls in the title', () => {
        const title = runCostTitle(
            runCostSplit({ total_cost_usd: 1.5, tool_cost_usd: 0.4, unpriced_tool_call_count: 2, unpriced_by_kind: { tool: 1, resource: 1 } }),
        );
        expect(title).toContain('Model $1.10');
        expect(title).toContain('declared tool prices $0.40');
        expect(title).toContain('2 calls without a declared price (1 tool call, 1 resource read)');
    });
});

describe('actionPrice', () => {
    const base: RunAction = { proxy_type: 'mcp' };

    it('a model call, or a call that is not priceable, has no price line', () => {
        expect(actionPrice({ ...base, proxy_type: 'llm', cost_usd: 0.01 })).toBeNull();
        expect(actionPrice(base)).toBeNull();
    });

    it('a priced call shows what it was charged; zero is declared free', () => {
        expect(actionPrice({ ...base, priced_kind: 'tool', tool_cost_usd: 0.4 })).toEqual({ state: 'priced', text: '$0.40', kind: 'tool' });
        expect(actionPrice({ ...base, priced_kind: 'tool', tool_cost_usd: 0 })).toEqual({ state: 'priced', text: 'free', kind: 'tool' });
    });

    it('an unpriced call says so', () => {
        expect(actionPrice({ ...base, priced_kind: 'resource', tool_unpriced: true })).toEqual({ state: 'unpriced', text: 'unpriced', kind: 'resource' });
    });

    it('a waived call is not charged, and says why', () => {
        expect(actionPrice({ ...base, priced_kind: 'tool', tool_cost_usd: 0.4, tool_charge_waived: true })).toEqual({
            state: 'waived',
            text: 'not charged (charged on success only; the call failed)',
            kind: 'tool',
        });
    });
});

describe('toolAttribution', () => {
    const actions: RunAction[] = [
        { proxy_type: 'llm', cost_usd: 0.1 },
        { proxy_type: 'mcp', capability: 'screen_entity', target_id: 'srv-1', target_name: 'Bureau', priced_kind: 'tool', tool_cost_usd: 0.4 },
        { proxy_type: 'mcp', capability: 'screen_entity', target_id: 'srv-1', target_name: 'Bureau', priced_kind: 'tool', tool_cost_usd: 0.4 },
        { proxy_type: 'mcp', capability: 'screen_entity', target_id: 'srv-1', target_name: 'Bureau', priced_kind: 'tool', tool_cost_usd: 0.4, tool_charge_waived: true },
        { proxy_type: 'mcp', capability: 'bureau://reports/7', target_id: 'srv-1', target_name: 'Bureau', priced_kind: 'resource', tool_unpriced: true },
        { proxy_type: 'skill', capability: 'sanctions', target_id: 'sk-1', priced_kind: 'skill', tool_cost_usd: 0.15 },
        { proxy_type: 'x', capability: 'mystery', priced_kind: 'future_kind', tool_cost_usd: 1 },
    ];

    it('one row per kind, target and item, with calls, the charged cost, unpriced and waived calls', () => {
        const rows = toolAttribution(actions);
        expect(rows).toEqual([
            { kind: 'tool', item: 'screen_entity', target: 'Bureau', calls: 3, cost: 0.8, unpriced: 0, waived: 1 },
            { kind: 'resource', item: 'bureau://reports/7', target: 'Bureau', calls: 1, cost: 0, unpriced: 1, waived: 0 },
            { kind: 'skill', item: 'sanctions', target: 'sk-1', calls: 1, cost: 0.15, unpriced: 0, waived: 0 },
            { kind: 'future_kind', item: 'mystery', target: '—', calls: 1, cost: 1, unpriced: 0, waived: 0 },
        ]);
    });

    it('a run with no priceable call has no rows', () => {
        expect(toolAttribution([{ proxy_type: 'llm', cost_usd: 1 }])).toEqual([]);
        expect(toolAttribution([])).toEqual([]);
    });
});

describe('readToolSpendSection', () => {
    const SECTION = {
        period_hours: 720,
        model_cost_usd: 12.41,
        tool_cost_usd: 3.2,
        priced_tool_calls: 8,
        priced_by_kind: { tool: 8 },
        unpriced_tool_calls: 2,
        unpriced_by_kind: { resource: 2 },
        unpriced_by_item: [{ kind: 'resource', target_id: 'srv-1', target_name: 'Bureau', item: 'bureau://x', calls: 2 }],
        require_tool_prices: true,
        require_resource_prices: false,
        ceiling_claim: {
            max_cost_per_run_usd: 0.5,
            runs: 40,
            runs_within: 40,
            rests_on_unpriced_calls: 2,
            status: 'within_partial',
            statement: '2 of the calls in these runs had no declared price: the $0.50 ceiling is met by the measured spend only',
        },
    };

    it('reads the section', () => {
        const read = readToolSpendSection({ tool_spend: SECTION });
        expect(read?.tool_cost_usd).toBe(3.2);
        expect(read?.unpriced_by_item).toHaveLength(1);
        expect(read?.ceiling_claim?.status).toBe('within_partial');
        expect(read?.require_tool_prices).toBe(true);
    });

    it('a report without the section, or with a malformed one, has none', () => {
        expect(readToolSpendSection({})).toBeNull();
        expect(readToolSpendSection(null)).toBeNull();
        expect(readToolSpendSection({ tool_spend: 'nope' })).toBeNull();
        expect(readToolSpendSection({ tool_spend: { period_hours: 'x' } })).toBeNull();
    });

    it('drops malformed items and an unknown claim status, keeps the rest', () => {
        const read = readToolSpendSection({
            tool_spend: {
                ...SECTION,
                unpriced_by_item: [{ kind: 'tool' }, SECTION.unpriced_by_item[0]],
                ceiling_claim: { ...SECTION.ceiling_claim, status: 'something_new' },
            },
        });
        expect(read?.unpriced_by_item).toHaveLength(1);
        expect(read?.ceiling_claim?.status).toBe('something_new');
        expect(CEILING_CLAIM_LABELS.within_partial).toBe('Within, partial');
    });

    it('a section without a ceiling claim reads without one', () => {
        const { ceiling_claim: _drop, ...withoutClaim } = SECTION;
        void _drop;
        expect(readToolSpendSection({ tool_spend: withoutClaim })?.ceiling_claim).toBeNull();
    });
});
