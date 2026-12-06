/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The client's ownership read: the route, the kind in the query, the answer narrowed. */

import { afterEach, describe, expect, it, vi } from 'vitest';

import { ConfigApi } from '../config';

afterEach(() => vi.restoreAllMocks());

describe('ConfigApi.fetchConfigOwnership', () => {
    it('asks for one kind and narrows the answer', async () => {
        const request = vi.fn().mockResolvedValue({ resources: [{ kind: 'Skill', name: 'refund-check', resource_id: 'refund-check', stack: 'lending' }, { kind: 'Skill' }], total: 2 });
        const api = Object.create(ConfigApi.prototype) as ConfigApi & { request: typeof request };
        api.request = request;
        const list = await api.fetchConfigOwnership('Skill');
        expect(request).toHaveBeenCalledWith('/v1/admin/config/ownership?kind=Skill', { method: 'GET' });
        expect(list.resources).toHaveLength(1);
        expect(list.resources[0]).toMatchObject({ resourceId: 'refund-check', stack: 'lending' });
    });

    it('without a kind, asks for every kind the caller may read', async () => {
        const request = vi.fn().mockResolvedValue({ resources: [] });
        const api = Object.create(ConfigApi.prototype) as ConfigApi & { request: typeof request };
        api.request = request;
        await api.fetchConfigOwnership();
        expect(request).toHaveBeenCalledWith('/v1/admin/config/ownership', { method: 'GET' });
    });
});
