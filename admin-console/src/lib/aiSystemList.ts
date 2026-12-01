/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Every AI System of the tenant, for a dropdown, a picker or a name lookup.
 *
 * `GET /v1/admin/ai-systems` is paged (`limit` 100 by default, at most 500,
 * with `total`). A dropdown that asks one page offers only the systems on it
 * and says nothing of the rest; this asks page after page at the route's
 * maximum until it holds `total` (or a page comes back empty), keeping
 * systems by id so one shifted by a concurrent create is not offered twice.
 * The fleet board itself pages on screen (`AISystemsFleetTab`).
 */

import type { AISystemFleetFilters, AISystemFleetResponse, AISystemSummary } from './aiSystemTypes';

/** The route's maximum page. */
export const AI_SYSTEMS_PAGE_MAX = 500;

export type AISystemFleetFetcher = (filters?: AISystemFleetFilters) => Promise<AISystemFleetResponse>;

/**
 * The first page's answer with `systems` holding every system (its
 * `stats` already cover the whole fleet).
 */
export async function fetchEveryAISystem(
    fetchAISystems: AISystemFleetFetcher,
    filters: Omit<AISystemFleetFilters, 'limit' | 'offset'> = {},
): Promise<AISystemFleetResponse> {
    const byId = new Map<string, AISystemSummary>();
    let first: AISystemFleetResponse | null = null;
    for (let offset = 0; ; offset += AI_SYSTEMS_PAGE_MAX) {
        const page = await fetchAISystems({ ...filters, limit: AI_SYSTEMS_PAGE_MAX, offset });
        first ??= page;
        const rows = page.systems ?? [];
        for (const system of rows) byId.set(system.id, system);
        if (rows.length === 0 || offset + rows.length >= (page.total ?? 0)) break;
    }
    const systems = [...byId.values()];
    return { ...first, systems, total: Math.max(first.total ?? 0, systems.length), limit: systems.length, offset: 0 };
}
