/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Declared tool spend as a run, an action and the Assurance Report state it.
 *
 * A run's cost is model spend plus declared tool spend: the declared prices
 * of its dispatched priced tool calls, resource reads, prompt gets, skill
 * invocations and A2A tasks. A priceable call with no declared price is
 * counted (unpriced), never charged; a price charged only on success is not
 * charged for a call that failed (waived). Every figure is in US dollars,
 * the currency the gateway charges in.
 *
 * An answer from before declared prices carries no tool fields: its split
 * is unknown, and every reader here says so rather than reading it as zero.
 */

import { countsByKindText, formatChargedUsd } from './declaredPrices';
import { getArray, getBoolean, getNumber, getRecord, getString, isRecord } from './narrow';
import type { CeilingClaim, CeilingClaimStatus, RunAction, ToolSpendSection, UnpricedItem } from './aiSystemTypes';

// ---------------------------------------------------------------------------
// A run's cost
// ---------------------------------------------------------------------------

/** The cost figures of a run, a segment or a served call. */
export interface CostFigures {
    total_cost_usd?: number | null;
    tool_cost_usd?: number | null;
    model_cost_usd?: number | null;
    unpriced_tool_call_count?: number | null;
    unpriced_by_kind?: Record<string, number> | null;
}

export interface RunCostSplit {
    /** False for an answer from before declared prices: the split is unknown. */
    known: boolean;
    total: number;
    model: number;
    tool: number;
    unpriced: number;
    unpricedByKind: Record<string, number>;
}

/** A run's cost split into model spend and declared tool spend. */
export function runCostSplit(figures: CostFigures): RunCostSplit {
    const total = figures.total_cost_usd ?? 0;
    const known = typeof figures.tool_cost_usd === 'number';
    const tool = typeof figures.tool_cost_usd === 'number' ? figures.tool_cost_usd : 0;
    const model =
        typeof figures.model_cost_usd === 'number' ? figures.model_cost_usd : Math.max(total - tool, 0);
    return {
        known,
        total,
        model: Math.max(model, 0),
        tool,
        unpriced: figures.unpriced_tool_call_count ?? 0,
        unpricedByKind: figures.unpriced_by_kind ?? {},
    };
}

/** The calls without a declared price, in a sentence ("" when there are none). */
export function unpricedText(split: Pick<RunCostSplit, 'unpriced' | 'unpricedByKind'>): string {
    if (split.unpriced <= 0) return '';
    const kinds = countsByKindText(split.unpricedByKind);
    const calls = `${split.unpriced} call${split.unpriced === 1 ? '' : 's'} without a declared price`;
    return kinds ? `${calls} (${kinds})` : calls;
}

/**
 * The split in words: "Model $1.10 + declared tool prices $0.40; 2 calls
 * without a declared price (…)". Empty when the split is unknown.
 */
export function runCostTitle(split: RunCostSplit): string {
    if (!split.known) return '';
    const parts = `Model ${formatChargedUsd(split.model)} + declared tool prices ${formatChargedUsd(split.tool)}`;
    const unpriced = unpricedText(split);
    return unpriced ? `${parts}; ${unpriced}` : parts;
}

// ---------------------------------------------------------------------------
// One action
// ---------------------------------------------------------------------------

export interface ActionPrice {
    state: 'priced' | 'unpriced' | 'waived';
    text: string;
    kind: string;
}

/** The sentence for a priced call that was not charged. */
export const WAIVED_TEXT = 'not charged (charged on success only; the call failed)';

/**
 * What one action was charged as a declared price, or null when it is not a
 * priceable call (a model call, a protocol utility, a refused call).
 */
export function actionPrice(action: RunAction): ActionPrice | null {
    const kind = action.priced_kind;
    if (!kind) return null;
    if (action.tool_charge_waived) return { state: 'waived', text: WAIVED_TEXT, kind };
    if (action.tool_unpriced) return { state: 'unpriced', text: 'unpriced', kind };
    if (typeof action.tool_cost_usd === 'number') {
        return { state: 'priced', text: action.tool_cost_usd === 0 ? 'free' : formatChargedUsd(action.tool_cost_usd), kind };
    }
    return null;
}

/** One row of a run's tool attribution. */
export interface ToolAttributionRow {
    kind: string;
    item: string;
    target: string;
    calls: number;
    /** What was charged (waived calls are not). */
    cost: number;
    unpriced: number;
    waived: number;
}

/**
 * The run's priceable calls per kind, target and item, in the order they
 * first appear: calls, what was charged, unpriced and waived calls.
 */
export function toolAttribution(actions: readonly RunAction[]): ToolAttributionRow[] {
    const rows = new Map<string, ToolAttributionRow>();
    for (const action of actions) {
        const price = actionPrice(action);
        if (!price) continue;
        const item = action.capability ?? action.proxy_subtype ?? '—';
        const target = action.target_name ?? action.target_id ?? '—';
        const key = JSON.stringify([price.kind, action.target_id ?? target, item]);
        let row = rows.get(key);
        if (!row) {
            row = { kind: price.kind, item, target, calls: 0, cost: 0, unpriced: 0, waived: 0 };
            rows.set(key, row);
        }
        row.calls += 1;
        if (price.state === 'priced') row.cost += action.tool_cost_usd ?? 0;
        if (price.state === 'unpriced') row.unpriced += 1;
        if (price.state === 'waived') row.waived += 1;
    }
    return [...rows.values()].map((row) => ({ ...row, cost: Math.round(row.cost * 1e6) / 1e6 }));
}

/** The priced calls of a run that were not charged. */
export function waivedCount(actions: readonly RunAction[] | undefined): number {
    return (actions ?? []).filter((a) => Boolean(a.priced_kind) && a.tool_charge_waived === true).length;
}

// ---------------------------------------------------------------------------
// The Assurance Report's tool spend
// ---------------------------------------------------------------------------

/** The claim statuses in words. */
export const CEILING_CLAIM_LABELS: Readonly<Record<CeilingClaimStatus, string>> = {
    within: 'Within',
    within_partial: 'Within, partial',
    withheld: 'Withheld',
    breached: 'Breached',
};

export const CEILING_CLAIM_CLASSES: Readonly<Record<CeilingClaimStatus, string>> = {
    within: 'bg-green-100 text-green-800',
    within_partial: 'bg-amber-100 text-amber-800',
    withheld: 'bg-slate-100 text-slate-700',
    breached: 'bg-red-100 text-red-800',
};

export function ceilingClaimLabel(status: string): string {
    return (CEILING_CLAIM_LABELS as Record<string, string>)[status] ?? status;
}

export function ceilingClaimClass(status: string): string {
    return (CEILING_CLAIM_CLASSES as Record<string, string>)[status] ?? 'bg-slate-100 text-slate-700';
}

/** A map of counts: its number members, the rest dropped. */
function counts(value: unknown): Record<string, number> {
    if (!isRecord(value)) return {};
    const out: Record<string, number> = {};
    for (const [key, n] of Object.entries(value)) {
        if (typeof n === 'number' && Number.isFinite(n)) out[key] = n;
    }
    return out;
}

function strings(value: unknown): string[] | undefined {
    return Array.isArray(value) ? value.filter((v): v is string => typeof v === 'string') : undefined;
}

function readItem(value: unknown): UnpricedItem | null {
    const kind = getString(value, 'kind');
    const item = getString(value, 'item');
    const calls = getNumber(value, 'calls');
    if (kind === undefined || item === undefined || calls === undefined) return null;
    return {
        kind,
        item,
        calls,
        target_id: getString(value, 'target_id') ?? null,
        target_name: getString(value, 'target_name') ?? null,
    };
}

function readClaim(value: unknown): CeilingClaim | null {
    const ceiling = getNumber(value, 'max_cost_per_run_usd');
    const status = getString(value, 'status');
    if (ceiling === undefined || status === undefined) return null;
    const claim: CeilingClaim = {
        max_cost_per_run_usd: ceiling,
        runs: getNumber(value, 'runs') ?? 0,
        runs_within: getNumber(value, 'runs_within') ?? 0,
        rests_on_unpriced_calls: getNumber(value, 'rests_on_unpriced_calls') ?? 0,
        status,
        statement: getString(value, 'statement') ?? '',
    };
    const requirements = strings(isRecord(value) ? value.requirements : undefined);
    const rowIds = strings(isRecord(value) ? value.unpriced_row_ids : undefined);
    if (requirements) claim.requirements = requirements;
    if (rowIds) claim.unpriced_row_ids = rowIds;
    return claim;
}

/** The report's `tool_spend` section, narrowed; null when the report has none or it is not one. */
export function readToolSpendSection(report: unknown): ToolSpendSection | null {
    const section = getRecord(report, 'tool_spend');
    if (!section) return null;
    const period = getNumber(section, 'period_hours');
    const model = getNumber(section, 'model_cost_usd');
    const tool = getNumber(section, 'tool_cost_usd');
    if (period === undefined || model === undefined || tool === undefined) return null;
    return {
        period_hours: period,
        model_cost_usd: model,
        tool_cost_usd: tool,
        priced_tool_calls: getNumber(section, 'priced_tool_calls') ?? 0,
        priced_by_kind: counts(section.priced_by_kind),
        unpriced_tool_calls: getNumber(section, 'unpriced_tool_calls') ?? 0,
        unpriced_by_kind: counts(section.unpriced_by_kind),
        unpriced_by_item: (getArray(section, 'unpriced_by_item') ?? [])
            .map(readItem)
            .filter((i): i is UnpricedItem => i !== null),
        require_tool_prices: getBoolean(section, 'require_tool_prices') ?? false,
        require_resource_prices: getBoolean(section, 'require_resource_prices') ?? false,
        ceiling_claim: section.ceiling_claim === undefined || section.ceiling_claim === null ? null : readClaim(section.ceiling_claim),
    };
}
