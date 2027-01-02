/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { afterEach, describe, expect, it, vi } from 'vitest';

import { GatewayAPIError } from '../gatewayApi/base';
import { GatewayApiClient } from '../gatewayApiClient';
import { currentTenantState, forgetTenantState, holdRequestsTo, stateAnswers, tenantStateOf } from '../tenantState';

const closing = {
    plan: {
        features: {},
        plans_url: 'https://cloud.example',
        state: {
            state: 'closing',
            message: 'This account is being closed.',
            kept_until: '2031-03-14T00:00:00Z',
            writes: ['POST /v1/admin/resource-groups/api-keys/{key_id}/revoke', 'POST /v1/admin/proxy-logs/query'],
        },
    },
};

afterEach(() => {
    forgetTenantState();
    vi.unstubAllGlobals();
});

describe('the state of the tenant', () => {
    it('is active where the installation answers none', () => {
        for (const answer of [null, {}, { plan: null }, { plan: { features: {} } }, { plan: { state: { state: 'active' } } }]) {
            const state = tenantStateOf(answer);
            expect(state.state).toBe('active');
            expect(stateAnswers(state, 'POST', '/v1/admin/mcp-servers')).toBe(true);
        }
    });

    it('lets reading and the listed writes through and nothing else', () => {
        const state = tenantStateOf(closing);
        const answers = (method: string, path: string) => stateAnswers(state, method, path);
        expect(answers('GET', '/v1/admin/mcp-servers')).toBe(true);
        expect(answers('POST', '/v1/admin/proxy-logs/query?page=2')).toBe(true);
        expect(answers('POST', '/v1/admin/resource-groups/api-keys/key-1/revoke')).toBe(true);
        expect(answers('POST', '/v1/admin/resource-groups/api-keys//revoke')).toBe(false);
        expect(answers('PUT', '/v1/admin/proxy-logs/query')).toBe(false);
        expect(answers('POST', '/v1/admin/mcp-servers')).toBe(false);
        expect(answers('DELETE', '/v1/admin/mcp-servers/s1')).toBe(false);
    });

    it('asks nothing at all of a suspended account, nor of one whose state cannot be read', () => {
        for (const state of [{ state: 'suspended' }, { state: 'something new' }, {}]) {
            const read = tenantStateOf({ plan: { state } });
            expect(read.state).toBe('suspended');
            expect(stateAnswers(read, 'GET', '/v1/admin/mcp-servers')).toBe(false);
        }
    });
});

describe('the client', () => {
    const client = () => new GatewayApiClient('http://control-plane.test');

    it('sends no request the state refuses, and says why', async () => {
        const fetch = vi.fn();
        vi.stubGlobal('fetch', fetch);
        holdRequestsTo(tenantStateOf(closing));
        const refused = await client().updateCurrentTenantSettings({ display_name: 'x' }).catch((e: unknown) => e);
        expect(refused).toBeInstanceOf(GatewayAPIError);
        expect((refused as GatewayAPIError).message).toBe('This account is being closed.');
        expect((refused as GatewayAPIError).status).toBe(403);
        expect(fetch).not.toHaveBeenCalled();
    });

    it('stops asking once an answer says that the account is suspended', async () => {
        const answer = { detail: { code: 'tenant_suspended', message: 'This account is suspended.', state: 'suspended' } };
        const fetch = vi.fn(() => Promise.resolve(new Response(JSON.stringify(answer), { status: 403 })));
        vi.stubGlobal('fetch', fetch);
        await expect(client().getCurrentTenant()).rejects.toThrow('This account is suspended.');
        expect(currentTenantState().state).toBe('suspended');
        await expect(client().getCurrentTenant()).rejects.toThrow('This account is suspended.');
        expect(fetch).toHaveBeenCalledTimes(1);
    });
});
