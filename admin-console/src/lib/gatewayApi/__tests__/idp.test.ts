/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The identity provider module: "verify a token" sends the token in the
 * body and nowhere else, and reads the answer.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';

import { IdpApi } from '../idp';

class Client extends IdpApi {}

function client(response: unknown) {
    const c = Object.create(Client.prototype) as Client;
    const request = vi.fn().mockResolvedValue(response);
    const errorReporter = vi.fn();
    Object.assign(c as unknown as Record<string, unknown>, { request, errorReporter });
    return { c, request, errorReporter };
}

const TOKEN = 'eyJhbGciOiJFUzI1NiJ9.marker-token.signature';

describe('IdpApi.verifyIdpToken', () => {
    beforeEach(() => vi.clearAllMocks());

    it('posts the token in the body of the provider\'s verify route, its id escaped', async () => {
        const { c, request } = client({ verified: false, usable_on: null, checks: [{ check: 'format', status: 'fail', detail: 'not a JWT' }] });
        const read = await c.verifyIdpToken('idp/1', { token: TOKEN, resource_group_id: 'rg-1' });
        expect(request).toHaveBeenCalledWith('/v1/admin/idps/idp%2F1/verify-token', {
            method: 'POST',
            body: JSON.stringify({ token: TOKEN, resource_group_id: 'rg-1' }),
        });
        expect(String(request.mock.calls[0][0])).not.toContain('marker-token');
        expect(read.verified).toBe(false);
        expect(read.checks[0]).toEqual({ check: 'format', status: 'fail', detail: 'not a JWT' });
    });

    it('sends null for no resource group', async () => {
        const { c, request } = client({ verified: true, checks: [] });
        await c.verifyIdpToken('idp-1', { token: TOKEN });
        expect(request).toHaveBeenCalledWith('/v1/admin/idps/idp-1/verify-token', { method: 'POST', body: JSON.stringify({ token: TOKEN, resource_group_id: null }) });
    });

    it('reports a failure without the token', async () => {
        const { c, request, errorReporter } = client(null);
        request.mockRejectedValueOnce(new Error('HTTP 503'));
        await expect(c.verifyIdpToken('idp-1', { token: TOKEN })).rejects.toThrow('HTTP 503');
        expect(errorReporter).toHaveBeenCalledTimes(1);
        expect(JSON.stringify(errorReporter.mock.calls[0])).not.toContain('marker-token');
    });

    it('refuses an answer it cannot read', async () => {
        const { c } = client({ verified: 'yes' });
        await expect(c.verifyIdpToken('idp-1', { token: TOKEN })).rejects.toThrow(/verification answer/);
    });
});
