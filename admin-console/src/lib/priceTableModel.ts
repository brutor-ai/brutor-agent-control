/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A price table as the console edits it: rows an operator chooses a price
 * for, and the table the Control Plane stores, each made from the other.
 *
 * A table has parts (an MCP server's tools, resources and prompts; an
 * agent card's skills), and each part a default price and entries. A row is
 * one entry: a discovered item (prefilled from the server's capabilities or
 * the card's skills) or one the operator names. Its choice is
 *
 *   - `default`: no entry; the item takes the part's default, and is
 *     unpriced when the part has none;
 *   - `unpriced`: an entry without a price, which keeps the item unpriced
 *     under a default (meaningful only where the part has one);
 *   - `free`: declared free, price 0;
 *   - `price`: a price, typed.
 *
 * `free` and `price` may be charged only on success (`charge_on`). The
 * table is built in the shape the Control Plane validates, with every
 * problem found before a save keyed by the row or the field it is about,
 * and with each row's place in the sent table, so a refusal (`field`, a
 * JSON path into the sent table) is shown at its row.
 */

import {
    declaredCurrencyOf,
    formatMoney,
    parsePriceText,
    priceText,
    type ChargeOn,
    type SkillPricingTable,
    type TaskPricingTable,
    type ToolPricingTable,
} from './declaredPrices';
import { getArray, getString, isRecord } from './narrow';

export type PriceChoice = 'default' | 'unpriced' | 'free' | 'price';

export interface PriceRow {
    /** Stable across edits (a React key). */
    id: string;
    /** The tool, prompt or card skill name, or the resource URI pattern. */
    name: string;
    choice: PriceChoice;
    /** The price as typed (used when `choice` is `price`). */
    amount: string;
    /** Charged only on success (with `free` or `price`). */
    onSuccess: boolean;
    /** Whether the item was discovered (a discovered row's name is fixed). */
    discovered: boolean;
}

export interface PricePart {
    /** The part's default price as typed; empty for none. */
    defaultAmount: string;
    rows: PriceRow[];
}

/** One MCP server's price table, as edited. */
export interface ToolTableModel {
    currency: string;
    tools: PricePart;
    resources: PricePart;
    prompts: PricePart;
    source: string;
}

/** One agent card's task price table, as edited. */
export interface TaskTableModel {
    currency: string;
    skills: PricePart;
    source: string;
}

/** One skill's price, as edited (`default` is not a choice: unpriced, free or a price). */
export interface SkillPriceModel {
    currency: string;
    choice: Exclude<PriceChoice, 'default'>;
    amount: string;
    onSuccess: boolean;
    source: string;
}

/** What a server has discovered, by the names its price table uses. */
export interface DiscoveredItems {
    tools: string[];
    prompts: string[];
    /** Resource URIs and resource template URI templates: what a `uris` pattern prefills to. */
    resources: string[];
}

/** A built table: the table (null when it prices nothing), and what is wrong before it can be sent. */
export interface BuiltTable<T> {
    table: T | null;
    /** A problem per row id. */
    rowProblems: Record<string, string>;
    /** A problem per field outside a row (`default_per_call`, `source`, `currency`). */
    fieldProblems: Record<string, string>;
    /** The JSON path of each sent row in the table, by row id (`tools.screen`, `resources.uris[1]`). */
    rowPaths: Record<string, string>;
}

/** Whether a built table has a problem that keeps it from being sent. */
export function hasProblems(built: BuiltTable<unknown>): boolean {
    return Object.keys(built.rowProblems).length > 0 || Object.keys(built.fieldProblems).length > 0;
}

/**
 * The row a refusal's `field` is about, by the paths of the sent rows, or
 * null. A name may hold a dot (`tools.a.b.per_call` is about `a.b`, not
 * `a`), so the longest path that the field is or starts with wins.
 */
export function rowOfField(field: string, rowPaths: Readonly<Record<string, string>>): string | null {
    let best: { id: string; length: number } | null = null;
    for (const [id, path] of Object.entries(rowPaths)) {
        if ((field === path || field.startsWith(`${path}.`)) && (best === null || path.length > best.length)) {
            best = { id, length: path.length };
        }
    }
    return best?.id ?? null;
}

/** The longest source note a table may carry. */
export const MAX_SOURCE_LENGTH = 500;
/** The longest tool, prompt or card skill name. */
export const MAX_NAME_LENGTH = 128;
/** The longest resource URI pattern. */
export const MAX_PATTERN_LENGTH = 1024;

let nextId = 0;
/** A fresh row id. */
export function newRowId(): string {
    nextId += 1;
    return `price-row-${nextId}`;
}

/**
 * A part's rows following the items it is about now (a card's skills as
 * edited): an item without a row gets one, on the default; a row whose item
 * is gone stays, as not discovered.
 */
export function withItems(part: PricePart, items: readonly string[]): PricePart {
    const present = new Set(items);
    const known = new Set(part.rows.map((r) => r.name));
    const rows = part.rows.map((r) => (r.discovered === present.has(r.name) ? r : { ...r, discovered: present.has(r.name) }));
    const added = [...present]
        .filter((name) => !known.has(name))
        .map((name): PriceRow => ({ id: `item-${name}`, name, choice: 'default', amount: '', onSuccess: false, discovered: true }));
    return added.length === 0 && rows.every((r, i) => r === part.rows[i]) ? part : { ...part, rows: [...rows, ...added] };
}

/** What a part's default reads as in a row's choice ("Default ($0.10)"), or null when the part has none. */
export function defaultChoiceLabel(defaultText: string, currency: string): string | null {
    const parsed = parsePriceText(defaultText);
    if (defaultText.trim() === '' || !parsed.ok) return null;
    return parsed.value === 0 ? 'Default (free)' : `Default (${formatMoney(parsed.value, currency)})`;
}

/** An empty row the operator names. */
export function newRow(): PriceRow {
    return { id: newRowId(), name: '', choice: 'price', amount: '', onSuccess: false, discovered: false };
}

// ---------------------------------------------------------------------------
// From a stored table to rows
// ---------------------------------------------------------------------------

/**
 * A stored price as it was declared: the declared amount where the table
 * was declared in another currency (`declared`, a decimal string), else the
 * stored amount, which is then the declared one.
 */
function declaredText(stored: number, declared: string | null): string {
    return declared ?? priceText(stored);
}

function rowOf(name: string, entry: unknown, priceMember: string, discovered: boolean, declared: string | null): PriceRow {
    const price = isRecord(entry) ? entry[priceMember] : undefined;
    const onSuccess = getString(entry, 'charge_on') === 'success';
    if (typeof price !== 'number') {
        return { id: newRowId(), name, choice: 'unpriced', amount: '', onSuccess: false, discovered };
    }
    const text = declaredText(price, declared);
    const free = Number(text) === 0;
    return { id: newRowId(), name, choice: free ? 'free' : 'price', amount: free ? '' : text, onSuccess, discovered };
}

/** Where a part's declared amounts are in a table's `declared` mirror. */
interface DeclaredPlaces {
    table: { declared?: unknown } | null | undefined;
    entries: readonly string[];
    fallback: readonly string[];
}

/**
 * The declared amount at `path` of a table's `declared` mirror, exactly as
 * stored (a decimal string), or null: a table declared in US dollars has no
 * mirror.
 */
function getStringAt(table: unknown, path: readonly string[]): string | null {
    let at: unknown = isRecord(table) ? table.declared : undefined;
    if (!getString(at, 'currency')) return null;
    for (const key of path) {
        if (!isRecord(at) || !Object.prototype.hasOwnProperty.call(at, key)) return null;
        at = at[key];
    }
    return typeof at === 'string' && /^\d+(\.\d+)?$/.test(at) ? at : null;
}

/**
 * A part's rows: one per discovered item (its entry, or `default`), then one
 * per entry of the table that names nothing discovered.
 */
function partOf(
    entries: ReadonlyArray<readonly [string, unknown]>,
    defaultPrice: unknown,
    discovered: readonly string[],
    priceMember: string,
    places: DeclaredPlaces,
): PricePart {
    const byName = new Map(entries);
    const found = new Set(discovered);
    const rows: PriceRow[] = [];
    const declared = (name: string) => getStringAt(places.table, [...places.entries, name]);
    for (const name of [...new Set(discovered)]) {
        rows.push(
            byName.has(name)
                ? rowOf(name, byName.get(name), priceMember, true, declared(name))
                : { id: newRowId(), name, choice: 'default', amount: '', onSuccess: false, discovered: true },
        );
    }
    for (const [name, entry] of entries) {
        if (!found.has(name)) rows.push(rowOf(name, entry, priceMember, false, declared(name)));
    }
    return {
        defaultAmount: typeof defaultPrice === 'number' ? declaredText(defaultPrice, getStringAt(places.table, places.fallback)) : '',
        rows,
    };
}

function namedEntries(value: unknown): Array<[string, unknown]> {
    return isRecord(value) ? Object.entries(value) : [];
}

/** The names a server's discovered capabilities give its price table. */
export function discoveredItemsOf(capabilities: unknown): DiscoveredItems {
    const names = (key: string, member: string): string[] =>
        (getArray(capabilities, key) ?? []).flatMap((item) => {
            const name = getString(item, member);
            return name ? [name] : [];
        });
    return {
        tools: names('tools', 'name'),
        prompts: names('prompts', 'name'),
        resources: [...names('resources', 'uri'), ...names('resource_templates', 'uriTemplate')],
    };
}

/** An MCP server's stored table (or none) as rows, with its discovered items prefilled. */
export function toolTableModel(table: ToolPricingTable | null | undefined, discovered: DiscoveredItems): ToolTableModel {
    const uris = (table?.resources?.uris ?? []).map((entry): [string, unknown] => [entry.pattern, entry]);
    return {
        currency: declaredCurrencyOf(table),
        tools: partOf(namedEntries(table?.tools), table?.default_per_call, discovered.tools, 'per_call', {
            table, entries: ['tools'], fallback: ['default_per_call'],
        }),
        resources: partOf(uris, table?.resources?.default_per_read, discovered.resources, 'per_read', {
            table, entries: ['resources', 'uris'], fallback: ['resources', 'default_per_read'],
        }),
        prompts: partOf(namedEntries(table?.prompts?.names), table?.prompts?.default_per_get, discovered.prompts, 'per_get', {
            table, entries: ['prompts', 'names'], fallback: ['prompts', 'default_per_get'],
        }),
        source: table?.source ?? '',
    };
}

/** An agent card's stored task price table (or none) as rows, one per card skill. */
export function taskTableModel(table: TaskPricingTable | null | undefined, cardSkills: readonly string[]): TaskTableModel {
    return {
        currency: declaredCurrencyOf(table),
        skills: partOf(namedEntries(table?.skills), table?.default_per_task, cardSkills, 'per_task', {
            table, entries: ['skills'], fallback: ['default_per_task'],
        }),
        source: table?.source ?? '',
    };
}

/** A skill's stored price (or none) as edited. */
export function skillPriceModel(table: SkillPricingTable | null | undefined): SkillPriceModel {
    const price = table?.per_invocation;
    const text = price === undefined ? '' : declaredText(price, getStringAt(table, ['per_invocation']));
    const free = price !== undefined && Number(text) === 0;
    return {
        currency: declaredCurrencyOf(table),
        choice: price === undefined ? 'unpriced' : free ? 'free' : 'price',
        amount: price === undefined || free ? '' : text,
        onSuccess: table?.charge_on === 'success',
        source: table?.source ?? '',
    };
}

// ---------------------------------------------------------------------------
// From rows to the table the Control Plane stores
// ---------------------------------------------------------------------------

/** What is wrong with the price a choice declares, or its value. */
function declaredPrice(choice: PriceChoice, amount: string): { value?: number; problem?: string } {
    if (choice === 'free') return { value: 0 };
    if (choice !== 'price') return {};
    const parsed = parsePriceText(amount);
    return parsed.ok ? { value: parsed.value } : { problem: parsed.problem };
}

/** The default price of a part as typed: none, a value, or what is wrong. */
function defaultOf(text: string): { value?: number; problem?: string } {
    if (text.trim() === '') return {};
    const parsed = parsePriceText(text);
    return parsed.ok ? { value: parsed.value } : { problem: parsed.problem };
}

function nameProblem(name: string, what: string, maxLength: number): string | null {
    if (name.length === 0) return `Enter the ${what}`;
    if (name.length > maxLength) return `A ${what} is at most ${maxLength} characters`;
    // eslint-disable-next-line no-control-regex -- the rule the Control Plane holds names to
    if (/[\u0000-\u001f\u007f]/.test(name)) return `A ${what} has no control characters`;
    return null;
}

interface PartSpec {
    /** What a row names, in a sentence ("tool name"). */
    what: string;
    maxLength: number;
    priceMember: string;
    /** The path of a row in the sent table, by its name and its place among the sent rows. */
    pathOf: (name: string, index: number) => string;
}

interface BuiltPart {
    defaultPrice?: number;
    /** The sent entries in row order: name and entry. */
    entries: Array<[string, Record<string, unknown>]>;
}

function buildPart(part: PricePart, spec: PartSpec, defaultField: string, out: BuiltTable<unknown>): BuiltPart {
    const built: BuiltPart = { entries: [] };
    const fallback = defaultOf(part.defaultAmount);
    if (fallback.problem) out.fieldProblems[defaultField] = fallback.problem;
    built.defaultPrice = fallback.value;
    const hasDefault = part.defaultAmount.trim() !== '';
    const seen = new Map<string, string>();
    for (const row of part.rows) {
        const name = row.discovered ? row.name : row.name.trim();
        const problem = row.discovered ? null : nameProblem(name, spec.what, spec.maxLength);
        if (problem) {
            out.rowProblems[row.id] = problem;
            continue;
        }
        if (seen.has(name)) {
            out.rowProblems[row.id] = `This ${spec.what} is priced twice`;
            continue;
        }
        seen.set(name, row.id);
        if (row.choice === 'default' || (row.choice === 'unpriced' && !hasDefault)) continue;
        const price = declaredPrice(row.choice, row.amount);
        if (price.problem) {
            out.rowProblems[row.id] = price.problem;
            continue;
        }
        const entry: Record<string, unknown> = {};
        if (price.value !== undefined) {
            entry[spec.priceMember] = price.value;
            if (row.onSuccess) entry.charge_on = 'success' satisfies ChargeOn;
        }
        out.rowPaths[row.id] = spec.pathOf(name, built.entries.length);
        built.entries.push([name, entry]);
    }
    return built;
}

function sourceOf(text: string, out: BuiltTable<unknown>): string | undefined {
    const source = text.trim();
    if (source.length > MAX_SOURCE_LENGTH) out.fieldProblems.source = `A source note is at most ${MAX_SOURCE_LENGTH} characters`;
    return source === '' ? undefined : source;
}

function emptyBuild<T>(): BuiltTable<T> {
    return { table: null, rowProblems: {}, fieldProblems: {}, rowPaths: {} };
}

/** Whether a part prices anything (a default, or an entry). */
function prices(part: BuiltPart): boolean {
    return part.defaultPrice !== undefined || part.entries.length > 0;
}

/**
 * The table an MCP server's rows declare, in the shape the Control Plane
 * validates; null when it prices nothing (a save then removes a stored
 * table).
 */
export function buildToolTable(model: ToolTableModel): BuiltTable<ToolPricingTable> {
    const out = emptyBuild<ToolPricingTable>();
    const tools = buildPart(model.tools, {
        what: 'tool name', maxLength: MAX_NAME_LENGTH, priceMember: 'per_call', pathOf: (name) => `tools.${name}`,
    }, 'default_per_call', out);
    const resources = buildPart(model.resources, {
        what: 'URI pattern', maxLength: MAX_PATTERN_LENGTH, priceMember: 'per_read', pathOf: (_name, index) => `resources.uris[${index}]`,
    }, 'resources.default_per_read', out);
    const prompts = buildPart(model.prompts, {
        what: 'prompt name', maxLength: MAX_NAME_LENGTH, priceMember: 'per_get', pathOf: (name) => `prompts.names.${name}`,
    }, 'prompts.default_per_get', out);
    const source = sourceOf(model.source, out);
    if (!prices(tools) && !prices(resources) && !prices(prompts)) return out;

    const table: ToolPricingTable = { currency: model.currency };
    if (tools.defaultPrice !== undefined) table.default_per_call = tools.defaultPrice;
    if (tools.entries.length > 0) table.tools = Object.fromEntries(tools.entries);
    if (prices(resources)) {
        table.resources = {};
        if (resources.defaultPrice !== undefined) table.resources.default_per_read = resources.defaultPrice;
        if (resources.entries.length > 0) {
            table.resources.uris = resources.entries.map(([pattern, entry]) => ({ pattern, ...entry }));
        }
    }
    if (prices(prompts)) {
        table.prompts = {};
        if (prompts.defaultPrice !== undefined) table.prompts.default_per_get = prompts.defaultPrice;
        if (prompts.entries.length > 0) table.prompts.names = Object.fromEntries(prompts.entries);
    }
    if (source !== undefined) table.source = source;
    out.table = table;
    return out;
}

/** The task price table an agent card's rows declare; null when it prices nothing. */
export function buildTaskTable(model: TaskTableModel): BuiltTable<TaskPricingTable> {
    const out = emptyBuild<TaskPricingTable>();
    const skills = buildPart(model.skills, {
        what: 'skill id', maxLength: MAX_NAME_LENGTH, priceMember: 'per_task', pathOf: (name) => `skills.${name}`,
    }, 'default_per_task', out);
    const source = sourceOf(model.source, out);
    if (!prices(skills)) return out;
    const table: TaskPricingTable = { currency: model.currency };
    if (skills.defaultPrice !== undefined) table.default_per_task = skills.defaultPrice;
    if (skills.entries.length > 0) table.skills = Object.fromEntries(skills.entries);
    if (source !== undefined) table.source = source;
    out.table = table;
    return out;
}

/** The price a skill's form declares; null when it is unpriced. */
export function buildSkillPricing(model: SkillPriceModel): BuiltTable<SkillPricingTable> {
    const out = emptyBuild<SkillPricingTable>();
    const source = sourceOf(model.source, out);
    if (model.choice === 'unpriced') return out;
    const price = declaredPrice(model.choice, model.amount);
    if (price.problem || price.value === undefined) {
        out.fieldProblems.per_invocation = price.problem ?? 'Enter a price';
        return out;
    }
    const table: SkillPricingTable = { currency: model.currency, per_invocation: price.value };
    if (model.onSuccess) table.charge_on = 'success';
    if (source !== undefined) table.source = source;
    out.table = table;
    return out;
}

/** Whether two tables are the same table (both none, or equal as JSON). */
export function sameTable(a: unknown, b: unknown): boolean {
    return JSON.stringify(a ?? null) === JSON.stringify(b ?? null);
}
