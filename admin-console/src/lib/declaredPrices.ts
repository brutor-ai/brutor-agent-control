/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Declared prices: what an operator states one call of a tool, one resource
 * read, one prompt get, one skill invocation or one A2A task costs, as the
 * Control Plane stores them and the gateway charges them.
 *
 * A price is the operator's statement, not an invoice: the gateway charges
 * it to the run when a priced call is dispatched (or, with `charge_on:
 * "success"`, only when the answer is not an error), adds it to the run's
 * cost, and holds it to the run's cost ceiling. A call whose item resolves
 * no price is *unpriced*: it is counted, never charged.
 *
 * The currency is a field of every table, never assumed. A table is sent in
 * the currency it is declared in; the Control Plane stores every number of
 * it in US dollars (what the gateway charges) and, for a table declared in
 * another currency, keeps the declared currency, the exchange rate used and
 * the declared amounts in the table's `declared` member. The console edits
 * and shows the declared amounts, with the US dollar figure the gateway
 * charges beside each one (`formatDeclaredAmount`). Which currencies a table
 * may be declared in is what the Control Plane lists (ISO 4217,
 * `usePriceCurrencies`), the one place that list is read from.
 *
 * Every function here is pure; the screens that edit and show prices
 * (`ToolPricingEditor`, the capability viewer, the skill and agent card
 * forms, the run detail, Mission Control) read through them.
 */

import { getString, isRecord } from './narrow';
import { serverRefusal } from './serverRefusal';

// ---------------------------------------------------------------------------
// Vocabulary
// ---------------------------------------------------------------------------

/** What a priceable call is. */
export type PriceKind = 'tool' | 'resource' | 'prompt' | 'skill' | 'a2a_task';

/** Every price kind, in the order the console lists them. */
export const PRICE_KINDS: readonly PriceKind[] = ['tool', 'resource', 'prompt', 'skill', 'a2a_task'];

/** When a declared price is charged: on dispatch (whatever the upstream answers) or only on success. */
export type ChargeOn = 'dispatch' | 'success';

/** The unit one price is per. */
export type PriceUnit = 'call' | 'read' | 'get' | 'invocation' | 'task';

/** The unit of each kind's price. */
export const PRICE_UNIT: Readonly<Record<PriceKind, PriceUnit>> = {
    tool: 'call',
    resource: 'read',
    prompt: 'get',
    skill: 'invocation',
    a2a_task: 'task',
};

/** What a kind is called where its calls are counted. */
export const PRICE_KIND_LABEL: Readonly<Record<PriceKind, string>> = {
    tool: 'Tool calls',
    resource: 'Resource reads',
    prompt: 'Prompt gets',
    skill: 'Skill invocations',
    a2a_task: 'A2A tasks',
};

/** One call of a kind, and many, in a sentence. */
const KIND_NOUN: Readonly<Record<PriceKind, readonly [string, string]>> = {
    tool: ['tool call', 'tool calls'],
    resource: ['resource read', 'resource reads'],
    prompt: ['prompt get', 'prompt gets'],
    skill: ['skill invocation', 'skill invocations'],
    a2a_task: ['A2A task', 'A2A tasks'],
};

/** Whether `value` is a price kind. */
export function isPriceKind(value: unknown): value is PriceKind {
    return typeof value === 'string' && (PRICE_KINDS as readonly string[]).includes(value);
}

/** The label of a kind, or the kind itself when the console does not know it. */
export function priceKindLabel(kind: string): string {
    return isPriceKind(kind) ? PRICE_KIND_LABEL[kind] : kind;
}

/**
 * Counts per kind in words, kinds in the console's order and unknown kinds
 * last: `{tool: 3, resource: 1}` reads "3 tool calls, 1 resource read".
 * Zero counts are left out; an empty map reads "".
 */
export function countsByKindText(counts: Readonly<Record<string, number>> | null | undefined): string {
    if (!counts) return '';
    const known = PRICE_KINDS.filter((kind) => (counts[kind] ?? 0) > 0);
    const unknown = Object.keys(counts)
        .filter((kind) => !isPriceKind(kind) && counts[kind] > 0)
        .sort();
    return [
        ...known.map((kind) => `${counts[kind]} ${KIND_NOUN[kind][counts[kind] === 1 ? 0 : 1]}`),
        ...unknown.map((kind) => `${counts[kind]} ${kind}`),
    ].join(', ');
}

// ---------------------------------------------------------------------------
// Currency
// ---------------------------------------------------------------------------

/** The currency every figure the gateway charges and sums is in. */
export const CHARGE_CURRENCY = 'USD';

/** The currency a new table starts in. */
export const DEFAULT_PRICE_CURRENCY = CHARGE_CURRENCY;

/**
 * An amount of money in its currency: "$0.40", "€1.25", "$0.000125".
 * At least two decimals, and as many more (up to the six a price may have)
 * as the amount needs, so a micro-priced call never reads "$0.00".
 */
export function formatMoney(amount: number, currency: string): string {
    const code = currency.trim().toUpperCase() || CHARGE_CURRENCY;
    // Intl formats any well-formed ISO 4217 code (three letters); anything
    // else is written as the number and the code as given.
    if (!/^[A-Z]{3}$/.test(code)) return `${amount.toFixed(Math.max(2, decimalsOf(amount)))} ${code}`;
    return new Intl.NumberFormat('en-US', {
        style: 'currency',
        currency: code,
        minimumFractionDigits: 2,
        maximumFractionDigits: 6,
    }).format(amount);
}

/** A figure the gateway charged or summed: always US dollars. */
export function formatChargedUsd(amount: number): string {
    return formatMoney(amount, CHARGE_CURRENCY);
}

/** The decimals `amount` is written with, at most six. */
function decimalsOf(amount: number): number {
    const text = String(amount);
    const point = text.indexOf('.');
    return point === -1 ? 0 : Math.min(6, text.length - point - 1);
}

/**
 * A declared amount: the amount in the currency it is declared in, and the
 * US dollar amount the gateway charges when the two differ ("€0.40 (≈
 * $0.43)"). Without a US dollar figure for a non-dollar amount, the
 * declared amount alone.
 */
export function formatDeclaredAmount(amount: number, currency: string, usd?: number | null): string {
    const declared = formatMoney(amount, currency);
    const isUsd = currency.trim().toUpperCase() === CHARGE_CURRENCY;
    if (isUsd || usd === undefined || usd === null) return declared;
    return `${declared} (≈ ${formatChargedUsd(usd)})`;
}

// ---------------------------------------------------------------------------
// Tables, as the Control Plane stores them
// ---------------------------------------------------------------------------

/** One tool's entry: its price per call, or none (unpriced against the default). */
export interface ToolPriceEntry {
    per_call?: number;
    charge_on?: ChargeOn;
}

/** One resource URI pattern (an absolute URI or a level 1–2 URI template) and its price per read. */
export interface UriPriceEntry {
    pattern: string;
    per_read?: number;
    charge_on?: ChargeOn;
}

/** One prompt's entry: its price per get, or none. */
export interface PromptPriceEntry {
    per_get?: number;
    charge_on?: ChargeOn;
}

/** The exchange rate a table declared in another currency was converted to US dollars with. */
export interface DeclaredRate {
    id: string;
    /** US dollars per one unit of the declared currency, a decimal string. */
    usd_per_unit: string;
    effective_at: string;
}

/**
 * What a table stored in US dollars was declared as: present only when the
 * declared currency is not US dollars. Each priced member of the table has
 * its declared amount at the same place, as a decimal string.
 */
export interface DeclaredMirror {
    currency: string;
    rate: DeclaredRate;
    default_per_call?: string;
    tools?: Record<string, string>;
    resources?: { default_per_read?: string; uris?: Record<string, string> };
    prompts?: { default_per_get?: string; names?: Record<string, string> };
    per_invocation?: string;
    default_per_task?: string;
    skills?: Record<string, string>;
}

/** The declared prices of one MCP server (`tool_pricing`). */
export type ToolPricingTable = {
    currency: string;
    default_per_call?: number;
    tools?: Record<string, ToolPriceEntry>;
    resources?: {
        default_per_read?: number;
        uris?: UriPriceEntry[];
    };
    prompts?: {
        default_per_get?: number;
        names?: Record<string, PromptPriceEntry>;
    };
    source?: string;
    /** In a stored table declared in another currency: what it was declared as. Never sent. */
    declared?: DeclaredMirror;
};

/** The declared price of one skill invocation (`pricing`). */
export type SkillPricingTable = {
    currency: string;
    per_invocation?: number;
    charge_on?: ChargeOn;
    source?: string;
    declared?: DeclaredMirror;
};

/** One card skill's entry: its price per task, or none. */
export interface TaskPriceEntry {
    per_task?: number;
    charge_on?: ChargeOn;
}

/** The declared prices of the A2A tasks created at one agent card (`task_pricing`). */
export type TaskPricingTable = {
    currency: string;
    default_per_task?: number;
    skills?: Record<string, TaskPriceEntry>;
    source?: string;
    declared?: DeclaredMirror;
};

/** A declared amount read from a table's mirror: the currency and the amount, or null where none is declared. */
export interface ListPrice {
    currency: string;
    amount: number;
}

/**
 * The declared amount at `path` of a stored table's `declared` mirror
 * (`['tools', 'screen']`, `['default_per_call']`), or null: a table declared
 * in US dollars has no mirror, and an amount that is not a decimal string is
 * not read.
 */
export function declaredAt(table: { declared?: DeclaredMirror } | null | undefined, path: readonly string[]): ListPrice | null {
    const mirror: unknown = table?.declared;
    const currency = getString(mirror, 'currency');
    if (!currency) return null;
    let at: unknown = mirror;
    for (const key of path) {
        if (!isRecord(at) || !Object.prototype.hasOwnProperty.call(at, key)) return null;
        at = at[key];
    }
    if (typeof at !== 'string' || !/^\d+(\.\d+)?$/.test(at)) return null;
    return { currency, amount: Number(at) };
}

/** The currency a stored table was declared in: its mirror's, else the table's own. */
export function declaredCurrencyOf(table: { currency: string; declared?: DeclaredMirror } | null | undefined): string {
    return getString(table?.declared, 'currency') ?? table?.currency ?? DEFAULT_PRICE_CURRENCY;
}

// ---------------------------------------------------------------------------
// Resolution (tools and prompts: the gateway's rule)
// ---------------------------------------------------------------------------

/** What one call of an item is charged: a price (0 is declared free), or nothing (unpriced). */
export type ResolvedPrice =
    | {
          priced: true;
          /** What the gateway charges, in US dollars. */
          amount: number;
          chargeOn: ChargeOn;
          /** The amount as declared, where the table was declared in another currency. */
          list?: ListPrice;
      }
    | { priced: false };

const UNPRICED: ResolvedPrice = { priced: false };

/** A price member as stored: a finite number, or absent. */
function priceOf(entry: unknown, member: string): number | undefined {
    if (!isRecord(entry)) return undefined;
    const value = entry[member];
    return typeof value === 'number' && Number.isFinite(value) ? value : undefined;
}

/** The four steps of the gateway's rule over one part: the item's entry, else the part's default. */
function priced(amount: number, chargeOn: ChargeOn, list: ListPrice | null): ResolvedPrice {
    return list ? { priced: true, amount, chargeOn, list } : { priced: true, amount, chargeOn };
}

function resolveIn(
    table: { declared?: DeclaredMirror },
    entries: Readonly<Record<string, unknown>> | undefined,
    member: string,
    defaultPrice: number | undefined,
    name: string,
    entryPath: readonly string[],
    defaultPath: readonly string[],
): ResolvedPrice {
    if (entries && Object.prototype.hasOwnProperty.call(entries, name)) {
        const entry = entries[name];
        const amount = priceOf(entry, member);
        if (amount === undefined) return UNPRICED;
        const chargeOn = getString(entry, 'charge_on') === 'success' ? 'success' : 'dispatch';
        return priced(amount, chargeOn, declaredAt(table, [...entryPath, name]));
    }
    if (defaultPrice !== undefined) return priced(defaultPrice, 'dispatch', declaredAt(table, defaultPath));
    return UNPRICED;
}

/**
 * What one `tools/call` of `name` is charged under `table`, by the gateway's
 * rule: the tool's entry (exact, case-sensitive; an entry without `per_call`
 * is unpriced and does not fall back), else `default_per_call`, else
 * unpriced. A default charges on dispatch.
 */
export function resolveToolPrice(table: ToolPricingTable | null | undefined, name: string): ResolvedPrice {
    if (!table) return UNPRICED;
    return resolveIn(table, table.tools, 'per_call', priceOf(table, 'default_per_call'), name, ['tools'], ['default_per_call']);
}

/** What one `prompts/get` of `name` is charged under `table`: the same rule over `prompts`. */
export function resolvePromptPrice(table: ToolPricingTable | null | undefined, name: string): ResolvedPrice {
    const prompts = table?.prompts;
    if (!table || !prompts) return UNPRICED;
    return resolveIn(
        table, prompts.names, 'per_get', priceOf(prompts, 'default_per_get'), name,
        ['prompts', 'names'], ['prompts', 'default_per_get'],
    );
}

/** What one invocation of a skill is charged under its price, by the gateway's rule. */
export function resolveSkillPrice(table: SkillPricingTable | null | undefined): ResolvedPrice {
    const amount = priceOf(table, 'per_invocation');
    if (!table || amount === undefined) return UNPRICED;
    return priced(amount, table.charge_on === 'success' ? 'success' : 'dispatch', declaredAt(table, ['per_invocation']));
}

/**
 * What one read through a discovered resource template is charged, when
 * that is the same for every URI the template can expand to, else null
 * ("priced per URI": each read is priced by the URI it names).
 *
 * The answer is given only where it cannot be wrong: the table prices
 * resources with no patterns but a default (every read takes the default),
 * or its only pattern is the template itself. Where other patterns exist a
 * read the template produces may be won by another one, and the console
 * does not guess.
 */
export function resolveTemplatePrice(table: ToolPricingTable | null | undefined, uriTemplate: string): ResolvedPrice | null {
    const resources = table?.resources;
    if (!table || !resources) return UNPRICED;
    const uris = resources.uris ?? [];
    const defaultPrice = priceOf(resources, 'default_per_read');
    if (uris.length === 0) {
        return defaultPrice === undefined
            ? UNPRICED
            : priced(defaultPrice, 'dispatch', declaredAt(table, ['resources', 'default_per_read']));
    }
    if (uris.length === 1 && uris[0].pattern === uriTemplate) {
        const amount = priceOf(uris[0], 'per_read');
        if (amount === undefined) return UNPRICED;
        return priced(amount, uris[0].charge_on === 'success' ? 'success' : 'dispatch', declaredAt(table, ['resources', 'uris', uriTemplate]));
    }
    return null;
}

/**
 * A resolved price for a badge: "$0.40 / call", "free" (declared free), or
 * "unpriced". A price declared in another currency reads in that currency
 * with the US dollar figure the gateway charges beside it ("€0.37 (≈
 * $0.40) / call").
 */
export function priceBadgeText(price: ResolvedPrice, unit: PriceUnit): string {
    if (!price.priced) return 'unpriced';
    if (price.amount === 0 && (price.list === undefined || price.list.amount === 0)) return 'free';
    const text = price.list
        ? formatDeclaredAmount(price.list.amount, price.list.currency, price.amount)
        : formatChargedUsd(price.amount);
    return `${text} / ${unit}`;
}

// ---------------------------------------------------------------------------
// Typing a price
// ---------------------------------------------------------------------------

/** The highest price one call may be declared at. */
export const MAX_PRICE = 1000;
/** The decimals a price may have: an exact integer of micro-units. */
export const MAX_PRICE_DECIMALS = 6;

/** A price as typed: its value, or what is wrong with the text. */
export type ParsedPrice = { ok: true; value: number } | { ok: false; problem: string };

/**
 * A price typed into a field: a plain decimal from 0 to 1000 with at most
 * six decimals. The Control Plane checks the same and is the authority; this
 * says what is wrong before a save is sent.
 */
export function parsePriceText(text: string): ParsedPrice {
    const trimmed = text.trim();
    if (trimmed === '') return { ok: false, problem: 'Enter a price' };
    if (!/^\d+(\.\d+)?$|^\.\d+$/.test(trimmed)) return { ok: false, problem: 'A price is a number such as 0.4' };
    const point = trimmed.indexOf('.');
    if (point !== -1 && trimmed.length - point - 1 > MAX_PRICE_DECIMALS) {
        return { ok: false, problem: `A price has at most ${MAX_PRICE_DECIMALS} decimals` };
    }
    const value = Number(trimmed);
    if (!Number.isFinite(value) || value > MAX_PRICE) return { ok: false, problem: `A price is from 0 to ${MAX_PRICE}` };
    return { ok: true, value };
}

/** A stored price as the text of its field ("" for none). */
export function priceText(value: number | undefined | null): string {
    return value === undefined || value === null ? '' : String(value);
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

/** The refusal codes of the three tables. */
export const TOOL_PRICING_INVALID = 'tool_pricing_invalid';
export const SKILL_PRICING_INVALID = 'skill_pricing_invalid';
export const TASK_PRICING_INVALID = 'task_pricing_invalid';

/** A price table the Control Plane refused: where (`field`, a JSON path in the table), what (`problem`), and its sentence. */
export interface PricingRefusal {
    field: string;
    problem: string;
    message: string;
}

/**
 * The price table refusal a failed save carries, for the code `code`, or
 * null. `field` is the path inside the table (`tools.batch_screen.per_call`,
 * `resources.uris[2].pattern`; empty for the table itself).
 */
export function pricingRefusalOf(error: unknown, code: string): PricingRefusal | null {
    const refusal = serverRefusal(error);
    if (!refusal || refusal.code !== code) return null;
    const field = typeof refusal.context.field === 'string' ? refusal.context.field : '';
    const problem = typeof refusal.context.problem === 'string' ? refusal.context.problem : '';
    return { field, problem, message: refusal.message ?? `The price table was refused (${problem || code}).` };
}

// ---------------------------------------------------------------------------
// Reading a table from an answer
// ---------------------------------------------------------------------------

/** A stored table read from an answer: the record when it is one with a currency, else null. */
export function storedTable<T extends { currency: string }>(value: unknown): T | null {
    if (!isRecord(value) || typeof value.currency !== 'string') return null;
    // The Control Plane stores the table in its normalised form; the
    // currency member is what makes it one.
    return value as unknown as T;
}
