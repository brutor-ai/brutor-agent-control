/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it, vi } from 'vitest';
import { everyPage, fetchEveryPage, MAX_PAGES, pageQuery, withPage } from '../paging';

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

/** A server holding `n` items, page size `size`, like the Admin API's lists. */
function sized(n: number, size: number) {
    const calls: number[] = [];
    // The first page is asked for without an offset: the route's first page, at its default size.
    const page = (p?: { offset: number }) => {
        const offset = p?.offset ?? 0;
        calls.push(offset);
        const items = Array.from({ length: Math.max(0, Math.min(size, n - offset)) }, (_, i) => offset + i);
        return Promise.resolve({ keys: items, total: n, limit: size, offset });
    };
    return { page, calls };
}

describe('fetchEveryPage', () => {
    it('makes one request when everything fits the first page', async () => {
        const s = sized(3, 500);
        const all = await fetchEveryPage(s.page, 'keys');
        expect(all.keys).toEqual([0, 1, 2]);
        expect(s.calls).toEqual([0]);
    });

    it('reaches the items beyond the first page', async () => {
        const s = sized(1203, 500);
        const all = await fetchEveryPage(s.page, 'keys');
        expect(all.keys).toHaveLength(1203);
        expect(all.keys[1202]).toBe(1202);
        expect(all.total).toBe(1203);
        expect(s.calls).toEqual([0, 500, 1000]);
    });

    it('asks again when the total is an exact multiple of the page', async () => {
        const s = sized(1000, 500);
        expect((await fetchEveryPage(s.page, 'keys')).keys).toHaveLength(1000);
        expect(s.calls).toEqual([0, 500]);
    });

    it('stops on an empty page when the list shrank while it was read', async () => {
        const page = vi
            .fn()
            .mockResolvedValueOnce({ keys: [1, 2], total: 9 })
            .mockResolvedValueOnce({ keys: [], total: 9 });
        const all = await fetchEveryPage(page, 'keys');
        expect(all).toMatchObject({ keys: [1, 2] });
        expect(page).toHaveBeenCalledTimes(2);
    });

    it('never loops forever on a server that does not advance', async () => {
        const page = vi.fn().mockResolvedValue({ keys: [1], total: 1_000_000 });
        await fetchEveryPage(page, 'keys');
        expect(page).toHaveBeenCalledTimes(MAX_PAGES);
    });

    it('keeps the first page document\'s other members', async () => {
        const page = vi
            .fn()
            .mockResolvedValueOnce({ events: [1], total: 2, open_count: 7 })
            .mockResolvedValueOnce({ events: [2], total: 2, open_count: 7 });
        expect(await fetchEveryPage(page, 'events')).toEqual({ events: [1, 2], total: 2, open_count: 7 });
    });

    it('propagates a failure of a later page', async () => {
        const page = vi
            .fn()
            .mockResolvedValueOnce({ keys: [1], total: 2 })
            .mockRejectedValueOnce(new Error('503'));
        await expect(fetchEveryPage(page, 'keys')).rejects.toThrow('503');
    });
});

describe('pageQuery and withPage', () => {
    it('ask for nothing on the first page: the route\'s first page at its default size', () => {
        expect(pageQuery()).toBe('');
        expect(withPage('', undefined)).toBe('');
        expect(withPage('?enabled_only=true', undefined)).toBe('?enabled_only=true');
    });

    it('start the query with the window when there is none, and join it to a query there is', () => {
        expect(pageQuery({ offset: 50 })).toBe('?offset=50');
        expect(pageQuery({ limit: 10, offset: 50 })).toBe('?limit=10&offset=50');
        expect(withPage('', { offset: 50 })).toBe('?offset=50');
        expect(withPage('?enabled_only=true', { offset: 50 })).toBe('?enabled_only=true&offset=50');
    });
});
