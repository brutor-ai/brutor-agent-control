/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The provider's part of enrolment at sign-in.
 *
 * `requires_2fa_enrollment` is not a session: `login` must leave the caller
 * anonymous with nothing stored and report '2FA_ENROLLMENT_REQUIRED',
 * distinct from '2FA_REQUIRED' (a code is owed) so the form shows the right
 * step. The second step's token is a cookie the page never sees. The response
 * that ends the enrolment has the shape of a browser sign-in (`csrf_token`;
 * the session is the cookie it set), and `complete2FALogin` installs it.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { render, screen, cleanup, waitFor, act } from '@testing-library/react';

vi.mock('../../lib/gatewayApiClient', async () => (await import('../../test/auth/authClient')).gatewayApiClientModule());

import { AuthProvider, useAuth } from '../useAuth';
import { mocks, NO_SESSION } from '../../test/auth/authClient';

function Probe() {
    const { user, isAuthenticated, isLoading, login, complete2FALogin } = useAuth();
    if (isLoading) return <div data-testid="state">loading</div>;
    return (
        <div>
            <span data-testid="state">{isAuthenticated ? 'authenticated' : 'anonymous'}</span>
            <span data-testid="username">{user?.username ?? '-'}</span>
            <span data-testid="tenant">{user?.tenant_id ?? '-'}</span>
            <span data-testid="tenant-name">{user?.tenant_display_name ?? '-'}</span>
            <button
                data-testid="login"
                onClick={() => {
                    login('u', 'p', 'tenant', 'acme').catch((e: Error) => {
                        const el = document.createElement('span');
                        el.setAttribute('data-testid', 'login-error');
                        el.textContent = `${e.message}:${Object.keys(e).join(',') || '-'}`;
                        document.body.appendChild(el);
                    });
                }}
            />
            <button
                data-testid="complete"
                onClick={() =>
                    complete2FALogin(
                        {
                            csrf_token: 'csrf-1',
                            admin: { username: 'new_mfa_admin', totp_enabled: true },
                            tenant_id: 'acme',
                            tenant_display_name: 'Acme Corp',
                            recovery_codes: ['A1B2-C3D4-E5F6'],
                        },
                        'tenant',
                    )
                }
            />
        </div>
    );
}

describe('AuthProvider — enrolment at sign-in', () => {
    beforeEach(() => {
        localStorage.clear();
        vi.clearAllMocks();
        mocks.restoreSession.mockResolvedValue(NO_SESSION);
        document.querySelectorAll('[data-testid="login-error"]').forEach((el) => el.remove());
        vi.spyOn(console, 'error').mockImplementation(() => {});
        vi.spyOn(console, 'warn').mockImplementation(() => {});
        vi.spyOn(console, 'log').mockImplementation(() => {});
    });

    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
    });

    const renderIt = () =>
        render(
            <AuthProvider>
                <Probe />
            </AuthProvider>,
        );

    it('does not authenticate when the server asks for enrolment', async () => {
        mocks.login.mockResolvedValue({
            requires_2fa_enrollment: true,
            tenant_id: 'acme',
            user: { username: 'u', email: 'u@acme.test' },
        });
        renderIt();
        await waitFor(() => expect(screen.getByTestId('state')).toHaveTextContent('anonymous'));

        act(() => {
            screen.getByTestId('login').click();
        });

        await waitFor(() =>
            expect(screen.getByTestId('login-error')).toHaveTextContent('2FA_ENROLLMENT_REQUIRED:tenant_id,tenant_display_name'),
        );
        expect(screen.getByTestId('state')).toHaveTextContent('anonymous');
        expect(screen.getByTestId('username')).toHaveTextContent('-');
        expect(localStorage.length).toBe(0);
    });

    it.each([
        ['an enrolment', { requires_2fa_enrollment: true }, '2FA_ENROLLMENT_REQUIRED'],
        ['a code', { requires_2fa: true }, '2FA_REQUIRED'],
    ])('writes nothing of a sign-in that owes %s to the browser console, and hands on no token', async (_what, answer, reported) => {
        // Even an answer that did carry a token (none does for a browser) is
        // not handed on: the error carries the tenant alone.
        mocks.login.mockResolvedValue({ ...answer, temp_token: 'temp-token-7f3a', tenant_id: 'acme', user: { username: 'u' } });
        renderIt();
        await waitFor(() => expect(screen.getByTestId('state')).toHaveTextContent('anonymous'));

        act(() => {
            screen.getByTestId('login').click();
        });
        await waitFor(() => expect(screen.getByTestId('login-error')).toHaveTextContent(`${reported}:tenant_id,tenant_display_name`));

        // Everything a console call was handed, own properties of errors included.
        const written = [console.error, console.warn, console.log]
            .flatMap((writer) => vi.mocked(writer).mock.calls.flat())
            .map((value: unknown) =>
                value !== null && typeof value === 'object'
                    ? JSON.stringify(Object.fromEntries(Object.getOwnPropertyNames(value).map((key) => [key, (value as Record<string, unknown>)[key]])))
                    : String(value),
            )
            .join('\n');
        expect(written).not.toContain('temp-token-7f3a');
    });

    it('installs the session the enrolment returned', async () => {
        renderIt();
        await waitFor(() => expect(screen.getByTestId('state')).toHaveTextContent('anonymous'));

        act(() => {
            screen.getByTestId('complete').click();
        });

        await waitFor(() => expect(screen.getByTestId('state')).toHaveTextContent('authenticated'));
        expect(screen.getByTestId('username')).toHaveTextContent('new_mfa_admin');
        expect(screen.getByTestId('tenant')).toHaveTextContent('acme');
        expect(screen.getByTestId('tenant-name')).toHaveTextContent('Acme Corp');
        // The recovery codes are shown once by the form; nothing is kept.
        expect(localStorage.length).toBe(0);
    });
});
