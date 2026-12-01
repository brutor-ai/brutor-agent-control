/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The client's part of enrolment at sign-in: `login` reports
 * `requires_2fa_enrollment` without storing anything, and the two enrolment
 * calls go to the control plane's two routes with the cookie the password
 * step set (the second step's token, which the page never sees) and no
 * token of their own; the second answers with the session, which is held.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { GatewayApiClient } from '../gatewayApiClient';
import { forgetSession, hasSession } from '../gatewayApi/base';

const json = (body: unknown, status = 200) =>
    new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

/** The last call of the enrolment (not the check, after it, that the browser kept the session cookie). */
function lastCall(): { url: string; init: RequestInit; headers: Record<string, string> } {
    const calls = vi.mocked(fetch).mock.calls.filter(([url]) => !String(url).endsWith('/v1/admin/session'));
    const [url, init] = calls[calls.length - 1];
    return { url: url as string, init: init as RequestInit, headers: (init?.headers ?? {}) as Record<string, string> };
}

describe('GatewayApiClient — enrolment at sign-in', () => {
    let client: GatewayApiClient;

    beforeEach(() => {
        localStorage.clear();
        client = new GatewayApiClient('http://control.test');
        vi.spyOn(console, 'log').mockImplementation(() => {});
        vi.spyOn(console, 'error').mockImplementation(() => {});
    });

    afterEach(() => {
        vi.restoreAllMocks();
        forgetSession();
    });

    it('login reports the enrolment challenge and stores no token', async () => {
        vi.spyOn(globalThis, 'fetch').mockResolvedValue(
            json({
                requires_2fa_enrollment: true,
                admin_type: 'tenant',
                tenant_id: 'acme',
                tenant_display_name: 'Acme Corp',
                admin: { username: 'admin', email: 'admin@acme.test' },
            }),
        );

        const result = await client.login({ username: 'admin', password: 'Admin123!', tenant_id: 'acme' });

        expect(result.requires_2fa_enrollment).toBe(true);
        expect(result.tenant_id).toBe('acme');
        expect(result.tenant_display_name).toBe('Acme Corp');
        expect(result.requires_2fa).toBeUndefined();
        expect(hasSession()).toBe(false);
        expect(localStorage.length).toBe(0);
    });

    it('starts setup with the cookie and nothing of its own in the body', async () => {
        const setup = { secret: 'JBSWY3DPEHPK3PXP', provisioning_uri: 'otpauth://totp/x', qr_code: 'data:image/png;base64,QQ==' };
        vi.spyOn(globalThis, 'fetch').mockImplementation(async () => json(setup));

        await expect(client.startTwoFactorEnrollment()).resolves.toEqual(setup);

        const { url, init, headers } = lastCall();
        expect(url).toBe('http://control.test/v1/admin/users/login/2fa/enroll/setup');
        expect(init.method).toBe('POST');
        expect(JSON.parse(init.body as string)).toEqual({});
        expect(init.credentials).toBe('include');
        expect(headers['Authorization']).toBeUndefined();
    });

    it('completes with the code, and holds the session it answered', async () => {
        const session = { csrf_token: 'csrf-1', session_expires_at: '2099-01-01T00:00:00+00:00', admin: { username: 'admin' }, tenant_id: 'acme', recovery_codes: ['A1B2-C3D4-E5F6'] };
        vi.spyOn(globalThis, 'fetch').mockImplementation(async () => json(session));

        await expect(client.completeTwoFactorEnrollment('123456')).resolves.toEqual(session);

        const { url, init, headers } = lastCall();
        expect(url).toBe('http://control.test/v1/admin/users/login/2fa/enroll/verify');
        expect(init.method).toBe('POST');
        expect(JSON.parse(init.body as string)).toEqual({ code: '123456' });
        expect(headers['Authorization']).toBeUndefined();
        expect(hasSession()).toBe(true);
        expect(localStorage.length).toBe(0);
    });

    it('passes the control plane\'s refusal on as the error message', async () => {
        vi.spyOn(globalThis, 'fetch').mockImplementation(async () => json({ detail: 'Invalid 2FA code' }, 401));
        await expect(client.completeTwoFactorEnrollment('000000')).rejects.toThrow('Invalid 2FA code');
    });
});
