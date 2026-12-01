/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Service accounts, their tokens and a provider's initial access tokens are
 * paged by the Control Plane; the screens hold them whole. The client reads
 * every page and composes an account (or a provider's DCR settings) with
 * every one of its tokens.
 */

import { describe, expect, it, vi } from 'vitest';

import { AdminUsersApi } from '../adminUsers';
import { IdpApi } from '../idp';

function paged(rows: Record<string, unknown[]>, single: Record<string, unknown>) {
    return vi.fn((url: string) => {
        const u = new URL(url, 'http://x');
        const key = Object.keys(rows).find((k) => u.pathname.endsWith(k));
        if (!key) return Promise.resolve(single[u.pathname]);
        const limit = Number(u.searchParams.get('limit'));
        const offset = Number(u.searchParams.get('offset'));
        const all = rows[key];
        const name = key.endsWith('service-accounts') ? 'service_accounts' : 'tokens';
        return Promise.resolve({ [name]: all.slice(offset, offset + limit), total: all.length, limit, offset, not_grantable: ['x'] });
    });
}

function api<T>(proto: T, request: ReturnType<typeof vi.fn>): T {
    const c = Object.create(proto as object) as T;
    (c as unknown as { request: typeof request }).request = request;
    return c;
}

describe('service accounts and their tokens are read whole', () => {
    it('lists every account over pages of 500', async () => {
        const accounts = Array.from({ length: 700 }, (_, i) => ({ id: `sa-${i}` }));
        const request = paged({ '/v1/admin/service-accounts': accounts }, {});
        const got = await api(AdminUsersApi.prototype, request).listServiceAccounts();
        expect(got.service_accounts).toHaveLength(700);
        expect(got.not_grantable).toEqual(['x']);
        expect(request).toHaveBeenCalledTimes(2);
    });

    it('an account carries every one of its tokens', async () => {
        const tokens = Array.from({ length: 501 }, (_, i) => ({ id: `tok-${i}` }));
        const request = paged(
            { '/v1/admin/service-accounts/sa%2F1/tokens': tokens },
            { '/v1/admin/service-accounts/sa%2F1': { id: 'sa/1', name: 'ci-bot' } },
        );
        const got = await api(AdminUsersApi.prototype, request).getServiceAccount('sa/1');
        expect(got.name).toBe('ci-bot');
        expect(got.tokens).toHaveLength(501);
        expect(request.mock.calls.map(([u]) => u)).toEqual([
            '/v1/admin/service-accounts/sa%2F1',
            '/v1/admin/service-accounts/sa%2F1/tokens?limit=500&offset=0',
            '/v1/admin/service-accounts/sa%2F1/tokens?limit=500&offset=500',
        ]);
    });
});

describe('a provider\'s initial access tokens are read whole', () => {
    it('the DCR settings carry every token', async () => {
        const tokens = Array.from({ length: 1000 }, (_, i) => ({ id: `iat-${i}` }));
        const request = paged(
            { '/v1/admin/idps/idp-1/dcr/initial-access-tokens': tokens },
            { '/v1/admin/idps/idp-1/dcr': { idp_id: 'idp-1', dcr_mode: 'open', registration_endpoint: 'e' } },
        );
        const got = await api(IdpApi.prototype, request).getIdpDcr('idp-1');
        expect(got.dcr_mode).toBe('open');
        expect(got.initial_access_tokens).toHaveLength(1000);
        expect(request).toHaveBeenCalledTimes(3);
    });
});

describe('documentation exports are read whole', () => {
    it('every export of a framework over pages of 500', async () => {
        const { EvidenceApi } = await import('../evidence');
        const all = Array.from({ length: 501 }, (_, i) => ({ id: `doc-${i}` }));
        const request = vi.fn((url: string) => {
            const q = new URL(url, 'http://x').searchParams;
            const limit = Number(q.get('limit'));
            const offset = Number(q.get('offset'));
            return Promise.resolve({ items: all.slice(offset, offset + limit), total: all.length, limit, offset });
        });
        const got = await api(EvidenceApi.prototype, request).listSystemDocumentationExports('sys-a', 'soc2');
        expect(got.items).toHaveLength(501);
        expect(got.total).toBe(501);
        expect(request.mock.calls.map(([u]) => u)).toEqual([
            '/v1/admin/ai-systems/sys-a/documentation/exports?framework=soc2&limit=500&offset=0',
            '/v1/admin/ai-systems/sys-a/documentation/exports?framework=soc2&limit=500&offset=500',
        ]);
    });
});

describe('a run trajectory and its consequences are read whole', () => {
    function pagedRun(key: string, n: number) {
        const all = Array.from({ length: n }, (_, i) => ({ turn_id: `t-${i}` }));
        return vi.fn((url: string) => {
            const q = new URL(url, 'http://x').searchParams;
            const limit = Number(q.get('limit'));
            const offset = Number(q.get('offset'));
            return Promise.resolve({ run_id: 'r', within: 10, steps: [], [key]: all.slice(offset, offset + limit), total: n, limit, offset });
        });
    }

    it('every turn over pages of 500, the step filter on each', async () => {
        const { ResourceGroupsApi } = await import('../resourceGroups');
        const request = pagedRun('turns', 2001);
        const got = await api(ResourceGroupsApi.prototype, request).fetchRunTrajectory('r', 's1');
        expect(got.turns).toHaveLength(2001);
        expect(request).toHaveBeenCalledTimes(5);
        expect(request.mock.calls[4][0]).toBe('/v1/admin/runs/r/trajectory?step_id=s1&limit=500&offset=2000');
    });

    it('every consequence pair', async () => {
        const { ResourceGroupsApi } = await import('../resourceGroups');
        const request = pagedRun('pairs', 600);
        const got = await api(ResourceGroupsApi.prototype, request).fetchRunConsequences('r', 20);
        expect(got.pairs).toHaveLength(600);
        expect(request.mock.calls.map(([u]) => u)).toEqual([
            '/v1/admin/runs/r/consequences?within=20&limit=500&offset=0',
            '/v1/admin/runs/r/consequences?within=20&limit=500&offset=500',
        ]);
    });
});
