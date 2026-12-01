/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The query of one page: `?limit=&offset=`, or nothing for the route's first page. */
export function pageQuery(page?: { limit?: number; offset?: number }): string {
    const q = new URLSearchParams();
    if (page?.limit !== undefined) q.append('limit', String(page.limit));
    if (page?.offset !== undefined) q.append('offset', String(page.offset));
    const s = q.toString();
    return s ? `?${s}` : '';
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
