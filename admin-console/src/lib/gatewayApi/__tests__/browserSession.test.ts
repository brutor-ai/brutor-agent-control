/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The console's session is the Control Plane's HttpOnly cookie, never a token
 * the page holds.
 *
 * - A sign-in stores nothing in localStorage or sessionStorage, and no
 *   request ever carries an `Authorization` header.
 * - Every request is sent with the cookie (`credentials: 'include'`); a
 *   write carries the session's CSRF token as `X-CSRF-Token`, a read none.
 * - The Control Plane's refusal of a dead session (401 `session_required`
 *   or `session_ended`) signs the console out; any other 401 (a wrong code)
 *   leaves the session alone.
 * - After a reload the session is asked for (`GET /v1/admin/session`), and
 *   its CSRF token is held from the answer.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { GatewayApiClient } from '../../gatewayApiClient';
import {
    CSRF_HEADER,
    forgetSession,
    GatewayAPIError,
    hasSession,
    SESSION_ENDED_EVENT,
    SessionEndedError,
} from '../base';

const BASE = 'https://control.example.test';

function answer(status: number, body: unknown): Response {
    return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
}

/** `GET /v1/admin/session` of a browser that kept the cookie. */
const KEPT = { admin_type: 'tenant', tenant_id: 't1', expires_at: '2099-01-01T00:00:00+00:00', csrf_token: 'csrf-of-the-session' };

const SIGNED_IN = {
    admin: { id: 'a1', username: 'admin', admin_type: 'tenant' },
    admin_type: 'tenant',
    tenant_id: 't1',
    tenant_display_name: 'T1',
    csrf_token: 'csrf-of-the-session',
    session_expires_at: '2099-01-01T00:00:00+00:00',
};

type Sent = { url: string; init: RequestInit };

function stubFetch(responses: Array<Response | ((sent: Sent) => Response)>): Sent[] {
    const sent: Sent[] = [];
    vi.stubGlobal(
        'fetch',
        vi.fn(async (url: string, init: RequestInit = {}) => {
            const call = { url, init };
            sent.push(call);
            const next = responses.shift();
            if (!next) throw new Error(`no answer for ${url}`);
            return typeof next === 'function' ? next(call) : next;
        }),
    );
    return sent;
}

const header = (init: RequestInit, name: string): string | undefined => {
    const headers = (init.headers ?? {}) as Record<string, string>;
    const key = Object.keys(headers).find((k) => k.toLowerCase() === name.toLowerCase());
    return key ? headers[key] : undefined;
};

describe('the browser session', () => {
    beforeEach(() => {
        forgetSession();
        localStorage.clear();
        sessionStorage.clear();
    });
    afterEach(() => {
        vi.unstubAllGlobals();
        forgetSession();
    });

    it('signs in without storing anything and holds the CSRF token in memory', async () => {
        stubFetch([answer(200, SIGNED_IN), answer(200, KEPT)]);
        const client = new GatewayApiClient(BASE);
        const result = await client.login({ username: 'admin', password: 'x', tenant_id: 't1' });
        expect(result.admin_type).toBe('tenant');
        expect(hasSession()).toBe(true);
        expect(localStorage.length).toBe(0);
        expect(sessionStorage.length).toBe(0);
    });

    it('sends every request with the cookie, a write with the CSRF token, and never an Authorization header', async () => {
        const sent = stubFetch([answer(200, SIGNED_IN), answer(200, KEPT), answer(200, { ok: 1 }), answer(200, { ok: 2 })]);
        const client = new GatewayApiClient(BASE);
        await client.login({ username: 'admin', password: 'x' });
        await client.request('/v1/admin/things');
        await client.request('/v1/admin/things', { method: 'POST', body: '{}' });
        for (const { init } of sent) {
            expect(init.credentials).toBe('include');
            expect(header(init, 'Authorization')).toBeUndefined();
        }
        expect(header(sent[2].init, CSRF_HEADER)).toBeUndefined();
        expect(header(sent[3].init, CSRF_HEADER)).toBe('csrf-of-the-session');
    });

    it('signs out on the refusal of a dead session', async () => {
        stubFetch([
            answer(200, SIGNED_IN),
            answer(200, KEPT),
            answer(401, { detail: { code: 'session_ended', message: 'Invalid or expired token: sign in again.' } }),
        ]);
        const ended = vi.fn();
        window.addEventListener(SESSION_ENDED_EVENT, ended);
        try {
            const client = new GatewayApiClient(BASE);
            await client.login({ username: 'admin', password: 'x' });
            await expect(client.request('/v1/admin/things')).rejects.toBeInstanceOf(SessionEndedError);
            expect(ended).toHaveBeenCalledTimes(1);
            expect(hasSession()).toBe(false);
        } finally {
            window.removeEventListener(SESSION_ENDED_EVENT, ended);
        }
    });

    it('keeps the session on any other 401', async () => {
        stubFetch([answer(200, SIGNED_IN), answer(200, KEPT), answer(401, { detail: 'Invalid TOTP code' })]);
        const ended = vi.fn();
        window.addEventListener(SESSION_ENDED_EVENT, ended);
        try {
            const client = new GatewayApiClient(BASE);
            await client.login({ username: 'admin', password: 'x' });
            const refused = client.request('/v1/admin/users/me/2fa/disable', { method: 'POST', body: '{}' });
            await expect(refused).rejects.toBeInstanceOf(GatewayAPIError);
            expect(ended).not.toHaveBeenCalled();
            expect(hasSession()).toBe(true);
        } finally {
            window.removeEventListener(SESSION_ENDED_EVENT, ended);
        }
    });

    it('restores a session after a reload from GET /v1/admin/session', async () => {
        const sent = stubFetch([
            answer(200, { admin_type: 'tenant', tenant_id: 't1', expires_at: '2099-01-01T00:00:00+00:00', csrf_token: 'restored' }),
            answer(200, { id: 'a1', username: 'admin', admin_type: 'tenant' }),
            answer(200, {}),
        ]);
        const client = new GatewayApiClient(BASE);
        const restored = await client.restoreSession();
        expect(restored.valid).toBe(true);
        expect(restored.admin_type).toBe('tenant');
        expect(sent[0].url).toBe(`${BASE}/v1/admin/session`);
        await client.request('/v1/admin/things', { method: 'DELETE' });
        expect(header(sent[2].init, CSRF_HEADER)).toBe('restored');
    });

    it('has no session after a reload without one', async () => {
        stubFetch([answer(401, { detail: { code: 'session_required', message: 'Authentication token required: sign in.' } })]);
        const restored = await new GatewayApiClient(BASE).restoreSession();
        expect(restored.valid).toBe(false);
        expect(hasSession()).toBe(false);
    });

    it('sends the second step of a sign-in without any token of its own', async () => {
        const sent = stubFetch([answer(200, { ...SIGNED_IN }), answer(200, KEPT)]);
        await new GatewayApiClient(BASE).completeTwoFactorLogin('123456');
        expect(JSON.parse(String(sent[0].init.body))).toEqual({ code: '123456' });
        expect(hasSession()).toBe(true);
    });

    it('says why when the browser did not keep the session cookie (another site, or plain HTTP)', async () => {
        stubFetch([
            answer(200, SIGNED_IN),
            answer(401, { detail: { code: 'session_required', message: 'Authentication token required: sign in.' } }),
        ]);
        const refused = await new GatewayApiClient(BASE).login({ username: 'admin', password: 'x' }).catch((e: unknown) => e);
        expect(refused).toBeInstanceOf(GatewayAPIError);
        expect((refused as GatewayAPIError).code).toBe('session_cookie_refused');
        expect((refused as GatewayAPIError).message).toMatch(/did not keep the session cookie/);
        expect(hasSession()).toBe(false);
    });
});
