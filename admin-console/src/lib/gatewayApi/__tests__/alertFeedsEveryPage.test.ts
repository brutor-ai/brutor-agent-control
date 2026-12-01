/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The alert feeds a badge, a drawer or a breach panel holds whole: the
 * client reads every page of the server's paged list, so no alert past the
 * first page is dropped and the counts are the server's, over every match.
 */

import { describe, expect, it, vi } from 'vitest';

import { AlertsApi } from '../alerts';

function client(answer: (url: string) => unknown) {
    const c = Object.create(AlertsApi.prototype) as AlertsApi;
    const request = vi.fn((url: string) => Promise.resolve(answer(url)));
    (c as unknown as { request: typeof request }).request = request;
    return { c, request };
}

function paged(n: number, key: string, extra: Record<string, unknown>) {
    const all = Array.from({ length: n }, (_, i) => ({ id: `a-${i}` }));
    return (url: string) => {
        const q = new URL(url, 'http://x').searchParams;
        const limit = Number(q.get('limit'));
        const offset = Number(q.get('offset'));
        return { ...extra, [key]: all.slice(offset, offset + limit), total: n, limit, offset };
    };
}

describe('usage alerts are read whole', () => {
    it('the tenant feed reads every page of 500 with the filters', async () => {
        const { c, request } = client(paged(1201, 'alerts', { tenant_id: 't', active_count: 1201, hard_stop_count: 7, groups_affected: 3 }));
        const all = await c.fetchAllUsageAlerts({ status: 'active' });
        expect(all.alerts).toHaveLength(1201);
        expect(all.alerts[1200]).toEqual({ id: 'a-1200' });
        expect(all).toMatchObject({ total: 1201, hard_stop_count: 7, groups_affected: 3 });
        expect(request.mock.calls.map(([u]) => u)).toEqual([
            '/v1/admin/resource-groups/usage-alerts?status=active&limit=500&offset=0',
            '/v1/admin/resource-groups/usage-alerts?status=active&limit=500&offset=500',
            '/v1/admin/resource-groups/usage-alerts?status=active&limit=500&offset=1000',
        ]);
    });

    it('a group feed reads every page of 200', async () => {
        const { c, request } = client(paged(250, 'alerts', { group_id: 'g1', group_name: 'G', active_count: 250, hard_stop_count: 0 }));
        const all = await c.fetchGroupAlerts('g1', { status: 'active' });
        expect(all.alerts).toHaveLength(250);
        expect(request.mock.calls.map(([u]) => u)).toEqual([
            '/v1/admin/resource-groups/g1/usage-alerts?status=active&limit=200&offset=0',
            '/v1/admin/resource-groups/g1/usage-alerts?status=active&limit=200&offset=200',
        ]);
    });
});

describe('system alerts and the drift feed are read whole', () => {
    it('system alerts read every page of 500, the summary the server\'s', async () => {
        const summary = { total: 730, active: 700, acknowledged: 30, critical: 1, high: 0, medium: 0, low: 729, by_category: {} };
        const { c, request } = client(paged(730, 'alerts', { summary, timestamp: 't', tenant_scope: 'self' }));
        const all = await c.fetchSystemAlerts({ severity: 'low' });
        expect(all.alerts).toHaveLength(730);
        expect(all.summary).toEqual(summary);
        expect(request.mock.calls.map(([u]) => u)).toEqual([
            '/v1/admin/system-alerts?severity=low&limit=500&offset=0',
            '/v1/admin/system-alerts?severity=low&limit=500&offset=500',
        ]);
    });

    it('the drift feed reads every page of 500', async () => {
        const { ResourceGroupsApi } = await import('../resourceGroups');
        const c = Object.create(ResourceGroupsApi.prototype) as InstanceType<typeof ResourceGroupsApi>;
        const answer = paged(501, 'events', { open_count: 501, unexplained_count: 2 });
        const request = vi.fn((url: string) => Promise.resolve(answer(url)));
        (c as unknown as { request: typeof request }).request = request;
        const all = await c.fetchTenantDriftFeed({ status: 'active' });
        expect(all.events).toHaveLength(501);
        expect(all.unexplained_count).toBe(2);
        expect(request.mock.calls.map(([u]) => u)).toEqual([
            '/v1/admin/drift?status=active&limit=500&offset=0',
            '/v1/admin/drift?status=active&limit=500&offset=500',
        ]);
    });
});

describe('the adoption funnel is read whole', () => {
    it('every cluster of unattributed runs, past the first page of 100', async () => {
        const { ResourceGroupsApi } = await import('../resourceGroups');
        const c = Object.create(ResourceGroupsApi.prototype) as InstanceType<typeof ResourceGroupsApi>;
        const answer = paged(130, 'groups', { total_unattributed_runs: 900, total_cost_usd: 1.5, period_hours: 168 });
        const request = vi.fn((url: string) => Promise.resolve(answer(url)));
        (c as unknown as { request: typeof request }).request = request;
        const all = await c.fetchUnattributedRuns();
        expect(all.groups).toHaveLength(130);
        expect(all.total_unattributed_runs).toBe(900);
        expect(request.mock.calls.map(([u]) => u)).toEqual([
            '/v1/admin/runs/unattributed?period_hours=168&limit=100&offset=0',
            '/v1/admin/runs/unattributed?period_hours=168&limit=100&offset=100',
        ]);
    });
});
