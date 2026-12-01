/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The gateway API client double of the `AuthProvider` tests, and the session
 * they find in storage. Shared by `hooks/__tests__/useAuth.test.tsx` and its
 * Enterprise half under `enterprise/src/host/` (the system administrator's
 * principal is the Enterprise extension's).
 *
 * A `vi.mock` cannot be shared (it is hoisted in the file it is written in):
 * each test file mocks `lib/gatewayApiClient` itself and takes the module
 * from here. This module does not import the provider, so that the mock
 * factory can await it; what renders the provider is in `permissionProbe`.
 */

import { vi } from 'vitest';

class SessionEndedError extends Error {
    constructor(message = 'session ended') {
        super(message);
        this.name = 'SessionEndedError';
    }
}

/** The client's answer to `restoreSession` when the browser holds no session. */
export const NO_SESSION = { valid: false } as const;

export const mocks = {
    SessionEndedError,
    restoreSession: vi.fn(async (): Promise<unknown> => NO_SESSION),
    login: vi.fn(),
    logout: vi.fn(async () => undefined),
};

/** `lib/gatewayApiClient`. */
export const gatewayApiClientModule = () => ({
    SESSION_ENDED_EVENT: 'gateway_session_ended',
    SessionEndedError: mocks.SessionEndedError,
    GatewayApiClient: class {
        restoreSession = mocks.restoreSession;
        login = mocks.login;
        logout = mocks.logout;
    },
});

/**
 * The session the browser holds (its cookie), as `restoreSession` answers
 * it: a tenant administrator's of tenant `acme`, or one of another kind
 * (`adminType`), which is of no tenant.
 */
export function sessionOf(user: Record<string, unknown>, adminType = 'tenant') {
    return { valid: true, user, admin_type: adminType, tenant_id: adminType === 'tenant' ? 'acme' : null };
}

/** The browser holds `user`'s session: what `restoreSession` answers from now on. */
export function seedSession(user: Record<string, unknown>, adminType = 'tenant') {
    mocks.restoreSession.mockResolvedValue(sessionOf(user, adminType));
}
