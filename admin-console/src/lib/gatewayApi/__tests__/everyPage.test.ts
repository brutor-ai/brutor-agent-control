/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The lists a screen shows whole are read to their end: a server that holds
 * more than one page (500 keys, accounts, contract versions and drift
 * findings; 1000 policy verdicts) must not silently cut the screen at the
 * first. Each test stands a server of the route's real page size and proves
 * the last item is reachable, over the real client method.
 */

import { describe, expect, it, vi } from 'vitest';

import { AdminUsersApi } from '../adminUsers';
import { GroupResourcesApi } from '../groupResources';
import { LifecycleApi } from '../lifecycle';
import { ResourceGroupsApi } from '../resourceGroups';
import { RunPoliciesApi } from '../runPolicies';

/** The client with `request` replaced by a server of `n` items in pages of `size`. */
function against<A extends object>(
    Api: new () => A,
    member: string,
    n: number,
    size: number,
    item: (i: number) => unknown,
    extra: Record<string, unknown> = {},
) {
    const api = Object.create(Api.prototype as object) as A;
    const urls: string[] = [];
    const request = vi.fn((url: string) => {
        urls.push(url);
        const offset = Number(new URL(url, 'http://x').searchParams.get('offset') ?? 0);
        const count = Math.max(0, Math.min(size, n - offset));
        return Promise.resolve({
            [member]: Array.from({ length: count }, (_, i) => item(offset + i)),
            total: n,
            limit: size,
            offset,
            ...extra,
        });
    });
    (api as unknown as { request: typeof request }).request = request;
    return { api, urls };
}

describe('lists read to their end', () => {
    it('a group\'s API keys, past 500', async () => {
        const { api, urls } = against(GroupResourcesApi, 'keys', 1203, 500, (i) => ({ id: `k${i}` }));
        const all = await api.fetchGroupAPIKeys('g1');
        expect(all.keys).toHaveLength(1203);
        expect(all.keys[1202]).toEqual({ id: 'k1202' });
        expect(urls).toEqual([
            '/v1/admin/resource-groups/g1/api-keys',
            '/v1/admin/resource-groups/g1/api-keys?offset=500',
            '/v1/admin/resource-groups/g1/api-keys?offset=1000',
        ]);
    });

    it('the service accounts, past 500', async () => {
        const { api } = against(AdminUsersApi, 'service_accounts', 501, 500, (i) => ({ id: `s${i}` }));
        const all = await api.listServiceAccounts();
        expect(all.service_accounts).toHaveLength(501);
        expect(all.service_accounts[500]).toEqual({ id: 's500' });
    });

    it('a system\'s contract history, past 500, keeping active_version', async () => {
        const { api } = against(LifecycleApi, 'contracts', 700, 500, (i) => ({ version: 700 - i }), {
            active_version: 3,
            config_drifted: false,
        });
        const all = await api.fetchAISystemContracts('s1');
        expect(all.contracts).toHaveLength(700);
        expect(all.contracts[699]).toEqual({ version: 1 });
        expect(all.active_version).toBe(3);
    });

    it('a system\'s drift findings, past 500, with the period kept on every page', async () => {
        const { api, urls } = against(ResourceGroupsApi, 'events', 900, 500, (i) => ({ id: `d${i}` }), {
            open_count: 2,
            unexplained_count: 1,
        });
        const all = await api.fetchAISystemDrift('s1', 24);
        expect(all.events).toHaveLength(900);
        expect(all.open_count).toBe(2);
        expect(urls).toEqual([
            '/v1/admin/ai-systems/s1/drift?period_hours=24',
            '/v1/admin/ai-systems/s1/drift?period_hours=24&offset=500',
        ]);
    });

    it('a run\'s policy decisions, past 1000', async () => {
        const { api } = against(RunPoliciesApi, 'decisions', 1500, 1000, (i) => ({
            seq: i + 1,
            policy_id: 'p',
            policy_version: 1,
            kind: 'k',
            verdict: 'allow',
            mode: 'enforce',
            relied_on_seqs: [],
        }));
        const all = await api.fetchRunPolicyDecisions('r1');
        expect(all).toHaveLength(1500);
        expect(all[1499]?.seq).toBe(1500);
    });
});
