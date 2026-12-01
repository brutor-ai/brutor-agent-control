/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The client's call that clears a tenant administrator's failed sign-ins (so
 * its next sign-in needs no proof of work):
 * `DELETE /v1/admin/users/tenant/{admin_id}/failed-sign-ins`, no body, in the
 * caller's session. The control plane answers the administrator as it now is, or
 * refuses (403 without `admin:user:update` or for another tenant's
 * administrator, 404 for none such); a refusal reaches the caller.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { GatewayApiClient } from '../gatewayApiClient';
import { CSRF } from '../../test/controlPlane';
import { forgetSession, GatewayAPIError, holdSession } from '../gatewayApi/base';

const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

describe('GatewayApiClient — clearing a tenant administrator\'s failed sign-ins', () => {
    let client: GatewayApiClient;

    beforeEach(() => {
        localStorage.clear();
        client = new GatewayApiClient('http://control.test', () => undefined);
        holdSession(CSRF, null);
        vi.spyOn(console, 'log').mockImplementation(() => {});
        vi.spyOn(console, 'error').mockImplementation(() => {});
    });

    afterEach(() => {
        vi.restoreAllMocks();
        forgetSession();
    });

    it('deletes the failed sign-ins of that administrator, with the session and no body', async () => {
        const cleared = { id: 'u-2', username: 'bob', failed_sign_ins: 0 };
        vi.spyOn(globalThis, 'fetch').mockResolvedValue(json(cleared));

        await expect(client.clearTenantAdminFailedSignIns('u-2')).resolves.toEqual(cleared);

        expect(fetch).toHaveBeenCalledTimes(1);
        const [url, init] = vi.mocked(fetch).mock.calls[0] as [string, RequestInit];
        expect(url).toBe('http://control.test/v1/admin/users/tenant/u-2/failed-sign-ins');
        expect(init.method).toBe('DELETE');
        expect(init.body).toBeUndefined();
        expect(init.credentials).toBe('include');
        expect((init.headers as Record<string, string>)['X-CSRF-Token']).toBe(CSRF);
    });

    it('writes the id as one path segment', async () => {
        vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({}));

        await client.clearTenantAdminFailedSignIns('a/b?c');

        expect(vi.mocked(fetch).mock.calls[0][0]).toBe('http://control.test/v1/admin/users/tenant/a%2Fb%3Fc/failed-sign-ins');
    });

    it("hands a refusal to the caller with the control plane's words", async () => {
        vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ detail: 'Cannot act on an administrator of another tenant' }, 403));

        const refusal: unknown = await client.clearTenantAdminFailedSignIns('u-9').catch((error: unknown) => error);

        expect(refusal).toBeInstanceOf(GatewayAPIError);
        expect((refusal as GatewayAPIError).status).toBe(403);
        expect((refusal as GatewayAPIError).message).toBe('Cannot act on an administrator of another tenant');
    });
});
