/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * fetchEveryAISystem: every AI System, page after page at the route's
 * maximum, never the first page alone.
 */

import { describe, it, expect, vi } from 'vitest';

import { fetchEveryAISystem } from '../aiSystemList';
import { fleetSystem, pagedFleet } from '../../test/aiSystemFleet';

describe('fetchEveryAISystem', () => {
    it('holds every system of a fleet larger than one page', async () => {
        const fetch = vi.fn(pagedFleet(1234));
        const res = await fetchEveryAISystem(fetch, { include_inactive: true });
        expect(res.systems).toHaveLength(1234);
        expect(res.systems[1233].id).toBe('sys-1233');
        expect(res.total).toBe(1234);
        expect(fetch.mock.calls.map(([f]) => f)).toEqual([
            { include_inactive: true, limit: 500, offset: 0 },
            { include_inactive: true, limit: 500, offset: 500 },
            { include_inactive: true, limit: 500, offset: 1000 },
        ]);
    });

    it('asks once when one page holds them all', async () => {
        const fetch = vi.fn(pagedFleet(3));
        expect((await fetchEveryAISystem(fetch)).systems).toHaveLength(3);
        expect(fetch).toHaveBeenCalledTimes(1);
    });

    it('stops at an empty page and keeps a shifted system once', async () => {
        const fetch = vi.fn()
            .mockResolvedValueOnce({ systems: Array.from({ length: 500 }, (_, i) => fleetSystem(i)), total: 502, limit: 500, offset: 0 })
            .mockResolvedValueOnce({ systems: [fleetSystem(499)], total: 502, limit: 500, offset: 500 })
            .mockResolvedValueOnce({ systems: [], total: 502, limit: 500, offset: 1000 });
        const res = await fetchEveryAISystem(fetch);
        expect(res.systems).toHaveLength(500);
        expect(fetch).toHaveBeenCalledTimes(3);
    });
});
