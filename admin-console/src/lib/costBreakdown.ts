/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The cost breakdown Mission Control's Cost tab shows
 * (`GET /v1/admin/metrics/cost/breakdown`), read through one narrowing
 * reader, and the dimensions of its composition series
 * (`GET /v1/admin/metrics/cost/series`).
 *
 * The breakdown splits spend two ways: by plane (governed traffic the
 * gateway proxied, observed traffic imported) and by resource type (model
 * cost, and the declared prices of tools, resource reads, prompt gets,
 * skill invocations and A2A tasks, per price kind, with their failed and
 * unpriced calls). Governed cost is read from the audit log, a closed UTC
 * day from its daily roll-up, so it counts every dispatched priced call,
 * failed ones included, as the run ledger does.
 *
 * Every figure is US dollars: the gateway charges and sums in dollars
 * whatever currency a price is declared in.
 *
 * The answer is a free dictionary in the Control Plane's contract, so it is
 * narrowed here field by field: a figure the answer does not prove to be a
 * finite number reads as zero, and a part it lacks reads as empty.
 */

import { PRICE_KINDS, priceKindLabel } from './declaredPrices';
import { getArray, getNumber, getRecord, getString, isRecord } from './narrow';

/** Spend of one plane, or of the whole window. */
export interface CostTotals {
    cost: number;
    tokens: number;
    requests: number;
}

/** One row of a cost attribution table (provider, model, team, user). */
export interface CostRow {
    key: string;
    name?: string;
    cost: number;
    tokens: number;
    requests: number;
    /** The same key's spend in the preceding equal window, when compared. */
    prev_cost?: number;
    prev_requests?: number;
}

/** Model spend: the provider-priced model calls. */
export interface ModelCost {
    cost: number;
    requests: number;
    failed: number;
}

/** Declared spend of one price kind. */
export interface KindCost {
    cost: number;
    requests: number;
    unpriced: number;
}

/** Declared tool spend: every price kind, with failed and unpriced calls. */
export interface ToolCost {
    cost: number;
    requests: number;
    failed: number;
    unpriced: number;
    /** Every price kind the console knows (zero where idle), and any other the answer names. */
    by_kind: Record<string, KindCost>;
}

export interface CostByResourceType {
    model: ModelCost;
    tool: ToolCost;
}

/** The preceding equal-length window, when the breakdown was asked to compare. */
export interface CostPrevious {
    start: string | null;
    end: string | null;
    totals: CostTotals;
    by_resource_type: CostByResourceType;
}

export interface CostBreakdown {
    period_hours: number | null;
    window: { start: string | null; end: string | null };
    plane: string;
    totals: CostTotals;
    by_source: { governed: CostTotals; observed: CostTotals };
    by_resource_type: CostByResourceType;
    by_provider: CostRow[];
    by_model: CostRow[];
    by_team: CostRow[];
    by_user: CostRow[];
    previous: CostPrevious | null;
    currency: string;
}

const num = (value: unknown, key: string): number => getNumber(value, key) ?? 0;

function readTotals(value: unknown): CostTotals {
    return { cost: num(value, 'cost'), tokens: num(value, 'tokens'), requests: num(value, 'requests') };
}

function readKind(value: unknown): KindCost {
    return { cost: num(value, 'cost'), requests: num(value, 'requests'), unpriced: num(value, 'unpriced') };
}

function readResourceType(value: unknown): CostByResourceType {
    const model = getRecord(value, 'model');
    const tool = getRecord(value, 'tool');
    const kinds = getRecord(tool, 'by_kind') ?? {};
    const by_kind: Record<string, KindCost> = {};
    for (const kind of PRICE_KINDS) by_kind[kind] = readKind(kinds[kind]);
    for (const [kind, figures] of Object.entries(kinds)) {
        if (!(kind in by_kind) && isRecord(figures)) by_kind[kind] = readKind(figures);
    }
    return {
        model: { cost: num(model, 'cost'), requests: num(model, 'requests'), failed: num(model, 'failed') },
        tool: {
            cost: num(tool, 'cost'),
            requests: num(tool, 'requests'),
            failed: num(tool, 'failed'),
            unpriced: num(tool, 'unpriced'),
            by_kind,
        },
    };
}

function readRow(value: unknown): CostRow | null {
    if (!isRecord(value)) return null;
    const rawKey = value.key;
    const key = typeof rawKey === 'string' ? rawKey : typeof rawKey === 'number' && Number.isFinite(rawKey) ? String(rawKey) : null;
    if (key === null) return null;
    const row: CostRow = { key, cost: num(value, 'cost'), tokens: num(value, 'tokens'), requests: num(value, 'requests') };
    const name = getString(value, 'name');
    if (name !== undefined) row.name = name;
    const prevCost = getNumber(value, 'prev_cost');
    if (prevCost !== undefined) row.prev_cost = prevCost;
    const prevRequests = getNumber(value, 'prev_requests');
    if (prevRequests !== undefined) row.prev_requests = prevRequests;
    return row;
}

function readRows(value: unknown, key: string): CostRow[] {
    return (getArray(value, key) ?? []).flatMap((item) => {
        const row = readRow(item);
        return row ? [row] : [];
    });
}

/** The cost breakdown as the Cost tab reads it, from the Control Plane's answer. */
export function readCostBreakdown(value: unknown): CostBreakdown {
    const window = getRecord(value, 'window');
    const source = getRecord(value, 'by_source');
    const previous = getRecord(value, 'previous');
    return {
        period_hours: getNumber(value, 'period_hours') ?? null,
        window: { start: getString(window, 'start') ?? null, end: getString(window, 'end') ?? null },
        plane: getString(value, 'plane') ?? 'all',
        totals: readTotals(getRecord(value, 'totals')),
        by_source: {
            governed: readTotals(getRecord(source, 'governed')),
            observed: readTotals(getRecord(source, 'observed')),
        },
        by_resource_type: readResourceType(getRecord(value, 'by_resource_type')),
        by_provider: readRows(value, 'by_provider'),
        by_model: readRows(value, 'by_model'),
        by_team: readRows(value, 'by_team'),
        by_user: readRows(value, 'by_user'),
        previous: previous
            ? {
                  start: getString(previous, 'start') ?? null,
                  end: getString(previous, 'end') ?? null,
                  totals: readTotals(getRecord(previous, 'totals')),
                  by_resource_type: readResourceType(getRecord(previous, 'by_resource_type')),
              }
            : null,
        currency: getString(value, 'currency') ?? 'USD',
    };
}

// ---------------------------------------------------------------------------
// The composition series
// ---------------------------------------------------------------------------

/** What the composition series can be split by. */
export type CostSeriesDimension = 'provider' | 'model' | 'team' | 'resource_type' | 'price_kind';

/** The dimensions, in the order the selector offers them. */
export const COST_SERIES_DIMENSIONS: ReadonlyArray<{ value: CostSeriesDimension; label: string }> = [
    { value: 'provider', label: 'Provider' },
    { value: 'model', label: 'Model' },
    { value: 'team', label: 'Team (resource group)' },
    { value: 'resource_type', label: 'Model / tool' },
    { value: 'price_kind', label: 'Price kind' },
];

/** Whether `value` is a dimension of the series. */
export function isCostSeriesDimension(value: string): value is CostSeriesDimension {
    return COST_SERIES_DIMENSIONS.some((d) => d.value === value);
}

/** The dimension in a sentence: "by resource type". */
export function costSeriesDimensionLabel(dimension: string): string {
    return dimension.replace(/_/g, ' ');
}

/**
 * The name of one band. The model / tool and price kind series name their
 * keys by their codes (`model`, `tool`, `resource`, …), which the console
 * puts in words; every other dimension keeps the name the server gave.
 */
export function costSeriesKeyLabel(dimension: string, key: string, name: string): string {
    if (key === 'other') return name;
    if (dimension === 'resource_type') {
        if (key === 'model') return 'Model';
        if (key === 'tool') return 'Tool (declared prices)';
    }
    if (dimension === 'price_kind') {
        if (key === 'model') return 'Model';
        return priceKindLabel(key);
    }
    return name;
}
