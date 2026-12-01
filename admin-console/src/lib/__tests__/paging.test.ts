/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it, vi } from 'vitest';
import { everyPage } from '../paging';

const server = (n: number) => {
    const all = Array.from({ length: n }, (_, i) => i);
    return vi.fn((q: { limit: number; offset: number }) =>
        Promise.resolve({ items: all.slice(q.offset, q.offset + q.limit), total: n }),
    );
};

describe('everyPage', () => {
    it('reads every page up to the total, past the first', async () => {
        const fetchPage = server(1201);
        const { rows, last } = await everyPage(fetchPage, (p) => p.items, 500);
        expect(rows).toEqual(Array.from({ length: 1201 }, (_, i) => i));
        expect(last.total).toBe(1201);
        expect(fetchPage.mock.calls.map(([q]) => q)).toEqual([
            { limit: 500, offset: 0 },
            { limit: 500, offset: 500 },
            { limit: 500, offset: 1000 },
        ]);
    });

    it('reads one page when everything fits, and none more for an empty list', async () => {
        const one = server(3);
        expect((await everyPage(one, (p) => p.items, 500)).rows).toEqual([0, 1, 2]);
        expect(one).toHaveBeenCalledTimes(1);
        const none = server(0);
        expect((await everyPage(none, (p) => p.items, 500)).rows).toEqual([]);
        expect(none).toHaveBeenCalledTimes(1);
    });

    it('stops on an empty page even when the total says more (rows removed meanwhile)', async () => {
        const fetchPage = vi.fn((q: { limit: number; offset: number }) =>
            Promise.resolve({ items: q.offset === 0 ? [1, 2] : [], total: 10 }),
        );
        expect((await everyPage(fetchPage, (p) => p.items, 2)).rows).toEqual([1, 2]);
        expect(fetchPage).toHaveBeenCalledTimes(2);
    });
});
