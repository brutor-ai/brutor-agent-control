/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The map terms of an operating envelope: a ceiling of calls per action, or
 * per surface, on the steps of one run. The term list comes from the server
 * (`unit: "map"`, `map_keys`, `max_entries`); this module reads a declared
 * map into rows and makes the map back from the rows, refusing what the
 * server would refuse so the person is told which row.
 */

import { getString, isRecord } from './narrow';

export const ENVELOPE_SURFACES = ['mcp', 'system', 'skill', 'a2a'] as const;
export const ENVELOPE_MAP_VALUE_MIN = 1;
export const ENVELOPE_MAP_VALUE_MAX = 100_000;
/** The longest key of a per-action map, in bytes. */
export const ENVELOPE_ACTION_MAX_BYTES = 200;

export interface MapRow {
    key: string;
    /** As typed. */
    value: string;
}

/** Whether a term of the server's list is a map term. */
export function isMapTerm(spec: unknown): boolean {
    return getString(spec, 'unit') === 'map';
}

/** The rows of a declared map, in key order. */
export function mapRowsOf(map: Record<string, unknown>): MapRow[] {
    return Object.entries(map)
        .filter(([, v]) => typeof v === 'number')
        .map(([key, v]) => ({ key, value: String(v) }))
        .sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
}

/** The map the rows make, or the problem of the first row that cannot be one. Blank rows are dropped. */
export function mapOfRows(
    rows: readonly MapRow[],
    keys: 'action' | 'surface',
    maxEntries = 50,
): { map: Record<string, number> } | { problem: string } {
    const map: Record<string, number> = {};
    for (const row of rows) {
        const key = row.key.trim();
        if (key === '' && row.value.trim() === '') continue;
        if (key === '') return { problem: 'name the action or surface of every entry' };
        if (keys === 'surface' && !(ENVELOPE_SURFACES as readonly string[]).includes(key)) {
            return { problem: `${key} is not a surface (${ENVELOPE_SURFACES.join(', ')})` };
        }
        if (keys === 'action') {
            if (key.startsWith('llm:') || key.startsWith('model:')) return { problem: `${key}: a model call is not an action of this ceiling` };
            if (new TextEncoder().encode(key).length > ENVELOPE_ACTION_MAX_BYTES) return { problem: `${key}: an action is at most ${ENVELOPE_ACTION_MAX_BYTES} bytes` };
        }
        if (key in map) return { problem: `${key} is named twice` };
        const n = Number(row.value);
        if (row.value.trim() === '' || !Number.isInteger(n) || n < ENVELOPE_MAP_VALUE_MIN || n > ENVELOPE_MAP_VALUE_MAX) {
            return { problem: `${key}: enter a whole number from ${ENVELOPE_MAP_VALUE_MIN} to ${ENVELOPE_MAP_VALUE_MAX.toLocaleString()}` };
        }
        map[key] = n;
    }
    if (Object.keys(map).length > maxEntries) return { problem: `at most ${maxEntries} entries` };
    return { map };
}

/** A declared envelope value in words, for a report or a diff. */
export function mapText(value: unknown): string {
    if (!isRecord(value)) return String(value);
    return mapRowsOf(value).map((r) => `${r.key} ${r.value}`).join(', ');
}
