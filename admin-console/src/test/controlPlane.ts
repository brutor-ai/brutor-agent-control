/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A control plane that would answer a system administrator, if asked: the
 * `fetch` double of `app/__tests__/communityPrincipals.test.tsx` and of its
 * Enterprise half under `enterprise/src/host/` (the comparisons with the
 * console that has the Enterprise extension).
 */

import { vi } from 'vitest';

import { forgetSession } from '../lib/gatewayApi/base';

export const TENANT_ADMIN = {
    id: 'ta-1',
    admin_type: 'tenant',
    username: 'admin',
    email: 'admin@acme.test',
    role_id: 'role-tenant-admin',
    role_name: 'Tenant Admin',
    tenant_id: 'acme',
    permissions: ['resourcegroup:read', 'assurance_inbox:read', 'system:read'],
    installation_has_system_admin: true,
    is_installation_operator: false,
};
/**
 * The `admin` of the control plane's answer to a system administrator's
 * sign-in, field for field (`SystemAdmin.to_dict()` in
 * `app/database/models/admin.py`, and what it is in the installation:
 * `installation_standing` in `app/core/admin_user/dependencies.py`). It has no `role_id` and no `role_name`:
 * a system administrator has no tenant role. What makes it hold every
 * permission there is `system:admin` among its `permissions`.
 */
export const SYSTEM_ADMIN = {
    id: 'sa-1',
    admin_type: 'system',
    username: 'sysadmin',
    email: 'root@platform.test',
    full_name: 'Platform Root',
    is_active: true,
    failed_sign_ins: 0,
    roles: ['super_admin'],
    permissions: ['system:admin'],
    last_login: null,
    created_at: '2026-11-15T09:00:00+00:00',
    totp_enabled: false,
    installation_has_system_admin: true,
    is_installation_operator: true,
};
/** The CSRF token of a session the fake issues. */
export const CSRF = 'csrf-of-the-session';

/** A sign-in answer that issued a session (its cookie is set; the body has its CSRF token). */
export function sessionAnswer(admin: Record<string, unknown>, extra: Record<string, unknown> = {}): Record<string, unknown> {
    return { csrf_token: CSRF, session_expires_at: '2099-01-01T00:00:00+00:00', admin, ...extra };
}

/** The browser's session cookie, as the fake holds it: the kind and tenant it is of, or none. */
export interface FakeSession {
    admin_type: unknown;
    tenant_id: string | null;
}

/** What the control plane answers (each test sets what it needs) and what it was asked. */
export const plane: {
    me: Record<string, unknown>;
    tenantLogin: Record<string, unknown>;
    secondFactor: Record<string, unknown>;
    /** The session cookie the browser holds; null for none. */
    session: FakeSession | null;
    requests: string[];
    /** The requests sent while the browser held the session cookie (so it went with them). */
    withSession: string[];
} = { me: TENANT_ADMIN, tenantLogin: {}, secondFactor: {}, session: null, requests: [], withSession: [] };

/** The browser holds a session of `adminType` (null: one that states no kind). */
export function holdCookie(adminType: unknown, tenantId: string | null = adminType === 'tenant' ? 'acme' : null): void {
    plane.session = { admin_type: adminType, tenant_id: tenantId };
}

const json = (status: number, payload: unknown) =>
    Promise.resolve(new Response(JSON.stringify(payload), { status, headers: { 'Content-Type': 'application/json' } }));

const NO_SESSION = { detail: { code: 'session_required', message: 'Authentication token required: sign in.' } };

function stubFetch(): void {
    vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
        const href = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
        const url = new URL(href);
        const method = (init?.method ?? 'GET').toUpperCase();
        const request = `${method} ${url.pathname}${url.search}`;
        plane.requests.push(request);
        const cookie = init?.credentials === 'include' ? plane.session : null;
        if (cookie) plane.withSession.push(request);

        // A sign-in step whose answer issued a session sets its cookie.
        const signIn = (answer: Record<string, unknown>, adminType: unknown) => {
            if (typeof answer.csrf_token === 'string') {
                const admin = (answer.admin ?? {}) as Record<string, unknown>;
                const tenant = typeof answer.tenant_id === 'string' ? answer.tenant_id : null;
                plane.session = { admin_type: answer.admin_type ?? admin.admin_type ?? adminType, tenant_id: tenant };
            }
            return json(200, answer);
        };
        if (url.pathname === '/v1/admin/users/tenant/login') return signIn(plane.tenantLogin, 'tenant');
        if (url.pathname === '/v1/admin/users/system/login') return signIn(sessionAnswer(SYSTEM_ADMIN), 'system');
        if (url.pathname === '/v1/admin/users/login/2fa') return signIn(plane.secondFactor, 'tenant');
        if (url.pathname === '/v1/admin/users/logout') {
            plane.session = null;
            return json(200, { message: 'Successfully logged out' });
        }
        if (url.pathname === '/v1/admin/session') {
            if (!cookie) return json(401, NO_SESSION);
            return json(200, { admin_type: cookie.admin_type, tenant_id: cookie.tenant_id, expires_at: '2099-01-01T00:00:00+00:00', csrf_token: CSRF });
        }
        if (url.pathname === '/v1/admin/users/me') return cookie ? json(200, plane.me) : json(401, NO_SESSION);
        if (url.pathname === '/v1/admin/tenants/current') return json(200, { id: 'acme', display_name: 'Acme Corp', features: {} });
        if (url.pathname === '/v1/admin/resource-groups/hierarchy-tree') return json(200, { tree: [] });
        return json(200, {});
    });
}

/** How every case starts: a tenant administrator's control plane, no session, the console quiet. For a `beforeEach`. */
export function resetControlPlane(): void {
    plane.me = TENANT_ADMIN;
    plane.tenantLogin = sessionAnswer(TENANT_ADMIN, { tenant_id: 'acme', tenant_display_name: 'Acme Corp' });
    plane.secondFactor = {};
    plane.session = null;
    plane.requests = [];
    plane.withSession = [];
    forgetSession();
    localStorage.clear();
    stubFetch();
    for (const method of ['log', 'warn', 'error', 'info', 'debug'] as const) {
        vi.spyOn(console, method).mockImplementation(() => {});
    }
}
