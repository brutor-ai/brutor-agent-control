/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A fleet larger than one page of `GET /v1/admin/ai-systems`, answered as the
 * route answers (`limit` 100 by default, at most 500, `offset`, `total`), for
 * the tests that hold a screen to offering every AI System.
 */

import type { AISystemFleetFilters, AISystemFleetResponse, AISystemSummary } from '../lib/aiSystemTypes';

export function fleetSystem(i: number): AISystemSummary {
    return {
        id: `sys-${i}`,
        name: `system-${i}`,
        display_name: `System ${i}`,
        governance_gaps: [],
    } as unknown as AISystemSummary;
}

/** `fetchAISystems` over `count` systems; ids `sys-0` … `sys-<count-1>`. */
export function pagedFleet(count: number) {
    const all = Array.from({ length: count }, (_, i) => fleetSystem(i));
    return (filters: AISystemFleetFilters = {}): Promise<AISystemFleetResponse> => {
        const limit = Math.min(filters.limit ?? 100, 500);
        const offset = filters.offset ?? 0;
        return Promise.resolve({
            systems: all.slice(offset, offset + limit),
            stats: { total: count } as AISystemFleetResponse['stats'],
            total: count,
            limit,
            offset,
        });
    };
}
