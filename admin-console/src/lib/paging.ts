/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { getArray, getNumber, isRecord } from './narrow';

/** The window of one page a list route is asked for. */
export interface PageWindow {
    limit?: number;
    offset?: number;
}

/** The query of one page: `?limit=&offset=`, or nothing for the route's first page. */
export function pageQuery(page?: PageWindow): string {
    const q = new URLSearchParams();
    if (page?.limit !== undefined) q.append('limit', String(page.limit));
    if (page?.offset !== undefined) q.append('offset', String(page.offset));
    const s = q.toString();
    return s ? `?${s}` : '';
}

/**
 * `query` (empty, or a query string starting with `?`) with the page's window
 * added: one interpolation in a request's path, so the route contract reads
 * the path the call names.
 */
export function withPage(query: string, page?: PageWindow): string {
    const window = pageQuery(page);
    return query && window ? `${query}&${window.slice(1)}` : `${query}${window}`;
}

/**
 * Every row of a server-paged list (`limit` + `offset` against `total`), for
 * a surface that must hold all of them: a count on a badge, an alert drawer,
 * a "latest per kind" card. A table shows one page with `Pagination` instead.
 *
 * Reads page after page of `pageSize` (the route's maximum) until the rows
 * reach the `total` the server answers; a page that comes back empty ends
 * the walk, so rows removed while it runs cannot loop it.
 */
export interface ServerPage {
    total: number;
}

export async function everyPage<P extends ServerPage, T>(
    fetchPage: (page: { limit: number; offset: number }) => Promise<P>,
    rowsOf: (page: P) => T[],
    pageSize: number,
): Promise<{ rows: T[]; last: P }> {
    const rows: T[] = [];
    for (let offset = 0; ; offset += pageSize) {
        const page = await fetchPage({ limit: pageSize, offset });
        const got = rowsOf(page);
        rows.push(...got);
        if (got.length === 0 || offset + got.length >= page.total) return { rows, last: page };
    }
}

/**
 * Read an offset-paginated list of the Admin API to its end, keeping the
 * first page's document: its other members (counts, filters) and, under
 * `itemsMember`, every item of every page.
 *
 * The first page is asked for without a window (`fetchPage(undefined)`), so
 * the route's own default page size is used and the helper never needs to
 * know its maximum; then `{ offset }` at what came so far, until the items
 * reach `total`. It stops on an empty page (a list that shrank while it was
 * read) and after `MAX_PAGES` (a server that never advances), never looping
 * forever. `everyPage` is the same walk for a caller that names the page size
 * and wants the rows alone.
 */
export const MAX_PAGES = 1000;

export async function fetchEveryPage<T>(
    fetchPage: (page?: { offset: number }) => Promise<T>,
    itemsMember: string,
): Promise<T> {
    const first = await fetchPage(undefined);
    if (!isRecord(first)) return first;
    const items: unknown[] = [...(getArray(first, itemsMember) ?? [])];
    let last: unknown = first;
    for (let pages = 1; pages < MAX_PAGES; pages += 1) {
        const total = getNumber(last, 'total');
        const got = getArray(last, itemsMember)?.length ?? 0;
        if (total === undefined || got === 0 || items.length >= total) break;
        last = await fetchPage({ offset: items.length });
        items.push(...(getArray(last, itemsMember) ?? []));
    }
    return { ...first, [itemsMember]: items };
}
