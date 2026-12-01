/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The pending second-factor resets the user screen holds whole: the client
 * reads every page of the server's paged list, with the status filter on
 * every page, so no pending reset past the first page is dropped.
 */

import { describe, expect, it, vi } from 'vitest';

import { AdminUsersApi } from '../adminUsers';

describe('the reset list is read whole', () => {
    it('reads every page of 500 with the status', async () => {
        const all = Array.from({ length: 501 }, (_, i) => ({ id: `r-${i}` }));
        const request = vi.fn((url: string) => {
            const q = new URL(url, 'http://x').searchParams;
            const limit = Number(q.get('limit'));
            const offset = Number(q.get('offset'));
            return Promise.resolve({ resets: all.slice(offset, offset + limit), total: all.length, limit, offset });
        });
        const c = Object.create(AdminUsersApi.prototype) as AdminUsersApi;
        (c as unknown as { request: typeof request }).request = request;
        const got = await c.listMfaResets('pending');
        expect(got.resets).toHaveLength(501);
        expect(got.total).toBe(501);
        expect(request.mock.calls.map(([u]) => u)).toEqual([
            '/v1/admin/mfa-resets?status=pending&limit=500&offset=0',
            '/v1/admin/mfa-resets?status=pending&limit=500&offset=500',
        ]);
    });
});
