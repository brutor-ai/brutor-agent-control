/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Exchange rates for declared prices, as the Control Plane serves them: the
 * rate in effect per currency, the history, the ISO 4217 list a price may be
 * declared in, and what setting a rate converts again.
 *
 * A rate is US dollars per one unit of the currency, kept as an exact
 * decimal string and never read as a float. Pure functions only; the page is
 * `components/currency/ExchangeRatesTab.tsx`.
 */

import { getString } from './narrow';
import type { PricingRefusal } from './declaredPrices';
import { serverRefusal } from './serverRefusal';

/** One rate a tenant set. */
export interface CurrencyRateItem {
    id: string;
    currency: string;
    usd_per_unit: string;
    effective_at: string;
    created_by: string;
    source?: string | null;
}

/** The price tables declared in one currency, by kind. */
export interface CurrencyRateInUse {
    mcp_server: number;
    skill: number;
    agent_card: number;
}

export interface CurrencyRatesResponse {
    billing_currency: string;
    rates: CurrencyRateItem[];
    in_use: Record<string, CurrencyRateInUse>;
}

export interface CurrencyRateHistoryResponse {
    currency: string;
    rates: CurrencyRateItem[];
}

/** One currency a price may be declared in. */
export interface CurrencyItem {
    code: string;
    minor_unit: number;
    max_decimals: number;
}

export interface CurrenciesResponse {
    currencies: CurrencyItem[];
}

export interface RenormalisedTable {
    kind: string;
    id: string;
    name?: string | null;
}

export interface CurrencyRateSetResponse {
    rate: CurrencyRateItem;
    previous?: CurrencyRateItem | null;
    renormalised: RenormalisedTable[];
}

export interface CurrencyRateSetRequest {
    /** A decimal string: kept exactly. */
    usd_per_unit: string;
    source?: string;
}

/** The permissions of the page. */
export const PERM_CURRENCY_RATE_READ = 'currency_rate:read';
export const PERM_CURRENCY_RATE_MANAGE = 'currency_rate:manage';

/** The most a rate may be, and its decimals. */
export const MAX_RATE = '1000000';
export const MAX_RATE_DECIMALS = 18;

export type ParsedRate = { ok: true; value: string } | { ok: false; problem: string };

/**
 * A rate typed into a field: a plain decimal above 0, at most 1000000, with
 * at most 18 decimals. The text is kept exactly (a leading "." gets its 0).
 * The Control Plane checks the same and is the authority.
 */
export function parseRateText(text: string): ParsedRate {
    const trimmed = text.trim();
    if (trimmed === '') return { ok: false, problem: 'Enter a rate' };
    if (!/^\d+(\.\d+)?$|^\.\d+$/.test(trimmed)) return { ok: false, problem: 'A rate is a number such as 1.0823' };
    const value = trimmed.startsWith('.') ? `0${trimmed}` : trimmed;
    const [whole, fraction = ''] = value.split('.');
    if (/^0*$/.test(whole) && /^0*$/.test(fraction)) return { ok: false, problem: 'A rate is above 0' };
    const wholeDigits = whole.replace(/^0+(?=\d)/, '');
    const overMax = wholeDigits.length > MAX_RATE.length
        || (wholeDigits === MAX_RATE && !/^0*$/.test(fraction));
    if (overMax) return { ok: false, problem: `A rate is at most ${MAX_RATE}` };
    if (fraction.length > MAX_RATE_DECIMALS) return { ok: false, problem: `A rate has at most ${MAX_RATE_DECIMALS} decimals` };
    return { ok: true, value };
}

/** How many price tables are declared in `currency`. */
export function tablesIn(inUse: Readonly<Record<string, CurrencyRateInUse>> | undefined, currency: string): number {
    const counts = inUse?.[currency];
    return counts ? counts.mcp_server + counts.skill + counts.agent_card : 0;
}

/** What a dry run said of one price table: converted (before and after), or refused. */
export interface RateDryRunTable {
    kind: string;
    id: string;
    name?: string | null;
    status: 'converted' | 'refused';
    /** The stored (US-dollar) price table now. */
    before: Record<string, unknown>;
    /** The stored price table at the new rate; null for a refused table. */
    after: Record<string, unknown> | null;
    refusal: { message: string; field?: string | null; problem?: string | null } | null;
}

/** What setting a rate would do, as the Control Plane worked it out and rolled it back. */
export interface RateDryRunResponse {
    dry_run: true;
    currency: string;
    usd_per_unit: string;
    previous?: CurrencyRateItem | null;
    tables: RateDryRunTable[];
    refused: number;
    would_apply: boolean;
}

/** One price that a rate moves: where it sits in the table, and its two amounts in US dollars. */
export interface PriceChange {
    path: string;
    before: number | null;
    after: number | null;
}

/** The part of a stored table that says how it was declared, not what it charges. */
const DECLARED = 'declared';

function amounts(value: unknown, path: string, into: Map<string, number>): void {
    if (typeof value === 'number') {
        into.set(path, value);
    } else if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
        for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
            if (key === DECLARED) continue;
            amounts(child, path === '' ? key : `${path}.${key}`, into);
        }
    }
}

/**
 * The prices of a stored table that differ between `before` and `after`, in
 * table order (the amounts are US dollars, as stored). A table with no
 * `after` (a refused one) has none.
 */
export function priceChanges(before: Record<string, unknown>, after: Record<string, unknown> | null): PriceChange[] {
    if (after === null) return [];
    const was = new Map<string, number>();
    const now = new Map<string, number>();
    amounts(before, '', was);
    amounts(after, '', now);
    const changes: PriceChange[] = [];
    for (const path of new Set([...was.keys(), ...now.keys()])) {
        const b = was.get(path) ?? null;
        const a = now.get(path) ?? null;
        if (b !== a) changes.push({ path, before: b, after: a });
    }
    return changes;
}

const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

/** The sentence over a dry run: how many tables a rate would convert again, and how many it would refuse. */
export function dryRunText(run: RateDryRunResponse): string {
    const total = run.tables.length;
    if (total === 0) return `No price table is declared in ${run.currency}; nothing is converted again.`;
    const converted = total - run.refused;
    const base = `${plural(total, 'price table', 'price tables')} declared in ${run.currency} ${total === 1 ? 'is' : 'are'} converted again`;
    return run.refused === 0
        ? `${base}.`
        : `${base}: ${converted} would be converted, ${run.refused} would be refused, so the rate would not be set.`;
}

/** The change of a new rate against the one in effect ("+1.6% on 1.0823"), or null without one. */
export function rateChangeText(previous: string | null | undefined, next: string): string | null {
    if (!previous) return null;
    const before = Number(previous);
    const after = Number(next);
    if (!Number.isFinite(before) || !Number.isFinite(after) || before <= 0) return null;
    if (previous.replace(/0+$/, '') === next.replace(/0+$/, '') || before === after) return 'unchanged';
    const percent = ((after - before) / before) * 100;
    const shown = Math.abs(percent) < 0.05 ? percent.toPrecision(1) : percent.toFixed(1);
    return `${percent > 0 ? '+' : ''}${shown}% on ${previous}`;
}

/** The refusal codes of a rate. */
export const CURRENCY_RATE_INVALID = 'currency_rate_invalid';
export const CURRENCY_RATE_REFUSED = 'currency_rate_refused';
/** The problem a price table save names when the tenant has no rate for its currency. */
export const CURRENCY_RATE_MISSING = 'currency_rate_missing';

/** A table whose prices a rate would break. */
export interface RefusedTable {
    kind: string;
    id: string;
    name: string | null;
}

/** A refused rate: the sentence, and where it would break (`currency_rate_refused`). */
export interface RateRefusal {
    code: string;
    message: string;
    currency: string | null;
    table: RefusedTable | null;
    field: string | null;
    problem: string | null;
}

/** The refusal of a rate a failed `PUT` carries, or null. */
export function rateRefusalOf(error: unknown): RateRefusal | null {
    const refusal = serverRefusal(error);
    if (!refusal || (refusal.code !== CURRENCY_RATE_INVALID && refusal.code !== CURRENCY_RATE_REFUSED)) return null;
    const c = refusal.context;
    const id = getString(c, 'table_id');
    const kind = getString(c, 'table_kind');
    return {
        code: refusal.code,
        message: refusal.message ?? 'The rate was refused.',
        currency: getString(c, 'currency') ?? null,
        table: id && kind ? { kind, id, name: getString(c, 'table_name') ?? null } : null,
        field: getString(c, 'field') ?? null,
        problem: getString(c, 'problem') ?? null,
    };
}

/**
 * The currency a price table save was refused for lack of a rate, or null:
 * the save names the field `currency` and the problem `currency_rate_missing`.
 */
export function rateMissingCurrency(refusal: PricingRefusal | null, currency: string): string | null {
    return refusal && refusal.field === 'currency' && refusal.problem === CURRENCY_RATE_MISSING ? currency : null;
}

/** What a kind of table is called. */
export const TABLE_KIND_LABEL: Readonly<Record<string, string>> = {
    mcp_server: 'MCP server',
    skill: 'Skill',
    agent_card: 'Agent card',
};

/**
 * `amount` of a currency in US dollars at `usdPerUnit`, as the Control Plane
 * converts it: exact decimal arithmetic, rounded half to even to the
 * micro-dollar, written with six decimals. Null when either is not a plain
 * decimal. This is the figure shown beside a declared amount; the Control
 * Plane's conversion at save is the authority.
 */
export function convertToUsd(amount: string, usdPerUnit: string | null | undefined): string | null {
    const a = /^(\d*)\.?(\d*)$/.exec(amount.trim());
    const r = usdPerUnit ? /^(\d*)\.?(\d*)$/.exec(usdPerUnit.trim()) : null;
    if (!a || !r || (a[1] === '' && a[2] === '') || (r[1] === '' && r[2] === '')) return null;
    const product = BigInt(`${a[1]}${a[2]}` || '0') * BigInt(`${r[1]}${r[2]}` || '0');
    const scale = a[2].length + r[2].length;
    const micro = 6;
    let value: bigint;
    if (scale <= micro) {
        value = product * 10n ** BigInt(micro - scale);
    } else {
        const divisor = 10n ** BigInt(scale - micro);
        value = product / divisor;
        const rest = product % divisor;
        const twice = rest * 2n;
        if (twice > divisor || (twice === divisor && value % 2n === 1n)) value += 1n;
    }
    const digits = value.toString().padStart(micro + 1, '0');
    return `${digits.slice(0, -micro)}.${digits.slice(-micro)}`;
}
