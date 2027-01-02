/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The console's own sign-in form (the hosted tenant's is the Enterprise extension's).
 *
 * Pinned: what login is called with (a system admin carries no tenant), the 2FA
 * branch keyed on '2FA_REQUIRED', that the code goes to /login/2fa with its
 * temp_token and a good response completes the session. Recovery codes are
 * three groups of four ("ABCD-EFGH-JKMN"): a form that strips non-digits and
 * caps at 6 would lock out an admin who has lost their authenticator.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';

const { auth, gatewayClient } = vi.hoisted(() => {
    const gatewayClient = { request: vi.fn() };
    const auth: { login: ReturnType<typeof vi.fn>; complete2FALogin: ReturnType<typeof vi.fn>; gatewayClient: unknown } = {
        login: vi.fn(),
        complete2FALogin: vi.fn(),
        gatewayClient,
    };
    return { gatewayClient, auth };
});
vi.mock('../../hooks/useAuth', async () => {
    // The client's own methods, issued through `gatewayClient.request`.
    const { clientOver } = await import('../../test/clientOver');
    auth.gatewayClient = clientOver(gatewayClient.request);
    return { useAuth: () => auth };
});
vi.mock('../BrutorLogo', () => ({ BrutorLogo: () => null }));

import LoginFormAlone from '../LoginForm';
// The console's own slot items (none), and a sign-in item that is nobody's:
// which tenant to sign in to is asked only where something contributes the
// question (slot `app.sign-in`). The real item and the system
// administrator's option are the Enterprise extension's; their cases are
// under `enterprise/`.
import { BUILTIN_SLOTS } from '../../app/builtinSlots';
import { SlotProvider } from '../../app/SlotProvider';
import { FAKE_SIGN_IN_SLOTS } from '../../test/fakeSignIn';
import { accountLocked, tooManySignIns } from '../../test/accountLocked';
import * as ownAddress from '../../app/ownAddress';

const LoginForm = () => (
    <SlotProvider slots={{ ...BUILTIN_SLOTS, ...FAKE_SIGN_IN_SLOTS }}>
        <LoginFormAlone />
    </SlotProvider>
);

/** The form as the Community console renders it: nothing contributed. */
const CommunityLoginForm = () => (
    <SlotProvider slots={BUILTIN_SLOTS}>
        <LoginFormAlone />
    </SlotProvider>
);

const twoFactorRequired = () => Object.assign(new Error('2FA_REQUIRED'), { second_factors: ['totp', 'recovery_code'], passkeys_at: [] });
const set = (ph: string, value: string) => fireEvent.change(screen.getByPlaceholderText(ph), { target: { value } });

beforeEach(() => {
    vi.clearAllMocks();
    auth.login.mockReset();
    auth.complete2FALogin.mockReset();
    gatewayClient.request.mockReset();
    auth.login.mockResolvedValue(undefined);
    vi.spyOn(console, 'log').mockImplementation(() => {});
    vi.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
});

describe('LoginForm', () => {
    const signIn = (who = 'Tenant') => fireEvent.click(screen.getByRole('button', { name: new RegExp(`^Sign in as ${who} Admin`) }));
    const enterPassword = () => {
        set('Enter your username', 'admin');
        set('Enter your password', 'secret');
    };

    it('signs a tenant admin in with the trimmed tenant', async () => {
        render(<LoginForm />);
        set('Enter tenant ID', '  acme  ');
        enterPassword();
        signIn();
        await waitFor(() => expect(auth.login).toHaveBeenCalledWith('admin', 'secret', 'tenant', 'acme'));
    });

    it('shows a failure, and typing clears it', async () => {
        auth.login.mockRejectedValue(new Error('Invalid credentials'));
        render(<LoginForm />);
        enterPassword();
        signIn();
        expect(await screen.findByText('Invalid credentials')).toBeInTheDocument();
        set('Enter your password', 'other');
        expect(screen.queryByText('Invalid credentials')).toBeNull();
    });

    it('too many sign-ins: how long to wait, not the bare refusal', async () => {
        auth.login.mockRejectedValue(tooManySignIns('sign_in_backoff', 8));
        render(<LoginForm />);
        enterPassword();
        signIn();
        expect(await screen.findByText('Too many failed sign-ins for this account. Try again in 8 seconds.')).toBeInTheDocument();
    });

    it('a failure with no message still says something', async () => {
        auth.login.mockRejectedValue({});
        render(<LoginForm />);
        enterPassword();
        signIn();
        expect(await screen.findByText('Login failed')).toBeInTheDocument();
    });

    it('reveals the password on request', () => {
        render(<LoginForm />);
        const input = screen.getByPlaceholderText('Enter your password');
        expect(input).toHaveAttribute('type', 'password');
        fireEvent.click(screen.getByTitle('Show password'));
        expect(input).toHaveAttribute('type', 'text');
        fireEvent.click(screen.getByTitle('Hide password'));
        expect(input).toHaveAttribute('type', 'password');
    });

    describe('2FA', () => {
        async function reachChallenge() {
            auth.login.mockRejectedValue(twoFactorRequired());
            render(<LoginForm />);
            set('Enter tenant ID', ' acme ');
            enterPassword();
            signIn();
            await screen.findByPlaceholderText('000000');
        }
        const verify = () => screen.getByRole('button', { name: 'Verify and sign in' });

        it('needs at least six characters, and posts the code alone (the second step\'s token is a cookie)', async () => {
            const resp = { csrf_token: 'csrf-1' };
            gatewayClient.request.mockResolvedValue(resp);
            await reachChallenge();
            expect(verify()).toBeDisabled();

            set('000000', '12 34 56');
            expect(verify()).toBeEnabled();
            fireEvent.click(verify());

            await waitFor(() =>
                expect(gatewayClient.request).toHaveBeenCalledWith('/v1/admin/users/login/2fa', {
                    method: 'POST',
                    body: JSON.stringify({ code: '123456' }),
                }),
            );
            await waitFor(() => expect(auth.complete2FALogin).toHaveBeenCalledWith(resp, 'tenant', 'acme'));
        });

        it('a response with no session, or a refusal, is reported and does not sign in', async () => {
            gatewayClient.request.mockResolvedValueOnce({});
            await reachChallenge();
            set('000000', '123456');
            fireEvent.click(verify());
            expect(await screen.findByText('2FA verification failed')).toBeInTheDocument();

            gatewayClient.request.mockRejectedValueOnce({});
            fireEvent.click(verify());
            expect(await screen.findByText('Invalid 2FA code')).toBeInTheDocument();
            expect(auth.complete2FALogin).not.toHaveBeenCalled();
        });

        // The second step answers 423 for an account deactivated since the
        // password verified, and 429 when too many codes were tried; the body
        // says which.
        it('a deactivated account, or too many codes: says what an administrator must do, or how long to wait', async () => {
            await reachChallenge();
            set('000000', '123456');

            gatewayClient.request.mockRejectedValueOnce(accountLocked('deactivated', 'Locked.'));
            fireEvent.click(verify());
            expect(await screen.findByText('This account is deactivated. An administrator must reactivate it.')).toBeInTheDocument();

            gatewayClient.request.mockRejectedValueOnce(accountLocked(undefined, 'Locked, somehow.'));
            fireEvent.click(verify());
            expect(await screen.findByText('Locked, somehow.')).toBeInTheDocument();

            gatewayClient.request.mockRejectedValueOnce(tooManySignIns('rate_limited', 300));
            fireEvent.click(verify());
            expect(await screen.findByText('Too many sign-in attempts from this address. Try again in 5 minutes.')).toBeInTheDocument();
            expect(auth.complete2FALogin).not.toHaveBeenCalled();
        });

        it('takes a recovery code as it is written', async () => {
            gatewayClient.request.mockResolvedValue({ csrf_token: 'csrf-1' });
            await reachChallenge();
            set('000000', 'ABCD-EFGH-JKMN');
            fireEvent.click(verify());
            await waitFor(() =>
                expect(gatewayClient.request).toHaveBeenCalledWith('/v1/admin/users/login/2fa', {
                    method: 'POST',
                    body: JSON.stringify({ code: 'ABCD-EFGH-JKMN' }),
                }),
            );
        });

        it('Back returns to the password form', async () => {
            await reachChallenge();
            fireEvent.click(screen.getByRole('button', { name: 'Back to sign in' }));
            expect(screen.getByPlaceholderText('Enter your password')).toBeInTheDocument();
        });
    });
});

describe('LoginForm, nothing contributed (the Community console)', () => {
    const signIn = () => fireEvent.click(screen.getByRole('button', { name: /^Sign in as Tenant Admin/ }));
    const enterPassword = () => {
        set('Enter your username', 'admin');
        set('Enter your password', 'secret');
    };

    it('asks for no tenant, and signs in without naming one', async () => {
        render(<CommunityLoginForm />);
        expect(screen.queryByPlaceholderText('Enter tenant ID')).toBeNull();
        expect(screen.queryByText(/tenant id/i)).toBeNull();
        expect(document.querySelectorAll('input')).toHaveLength(2);
        // With a user name and a password the form can be sent: no tenant is owed.
        const submit = screen.getByRole('button', { name: /^Sign in as Tenant Admin/ });
        expect(submit).toBeDisabled();
        enterPassword();
        expect(submit).toBeEnabled();
        expect(submit).toHaveTextContent(/^Sign in as Tenant Admin$/);
        signIn();
        await waitFor(() => expect(auth.login).toHaveBeenCalledWith('admin', 'secret', 'tenant', undefined));
    });

    it('says nothing of a multi-tenant edition, and has no choice of administrator', () => {
        render(<CommunityLoginForm />);
        expect(document.body.textContent).not.toMatch(/multi-tenant/i);
        expect(document.body.textContent).not.toMatch(/edition/i);
        expect(screen.queryByText('Administrator Type')).toBeNull();
        expect(screen.queryByText('Fake footer line')).toBeNull();
    });

    // There is no stock password: the administrator's is generated for each
    // installation (or chosen by whoever starts the control plane). The form
    // prints no credentials on the local machine either, which is where
    // the tests run and where the Community package is opened.
    it('prints no credentials, on the local machine either', () => {
        expect(['localhost', '127.0.0.1']).toContain(window.location.hostname);
        render(<CommunityLoginForm />);
        expect(document.body.textContent).not.toMatch(/Development Credentials/i);
        expect(document.body.textContent).not.toMatch(/Admin123/);
        expect(document.body.textContent).not.toMatch(/Change these credentials/i);
    });

    it('is headed by the product\'s name and carries it, without a version, at the foot', () => {
        render(<CommunityLoginForm />);
        expect(screen.getByRole('heading', { name: 'Brutor Agent Control' })).toBeInTheDocument();
        // Before sign-in nothing names the build's version (it helps whoever
        // looks for a deployment of a vulnerable release).
        expect(screen.getAllByText(/^Brutor Agent Control$/)).toHaveLength(2);
        expect(document.body.textContent).not.toMatch(/\bv\d+\.\d+/);
        expect(document.body.textContent).not.toMatch(/AI Control Plane|AI Gateway/);
    });

    it('is headed by the name of the edition whose page it runs in', () => {
        const meta = document.createElement('meta');
        meta.setAttribute('name', 'title');
        meta.setAttribute('content', 'Brutor Agent Control Enterprise Admin Console');
        document.head.appendChild(meta);
        try {
            render(<CommunityLoginForm />);
            expect(screen.getByRole('heading', { name: 'Brutor Agent Control Enterprise' })).toBeInTheDocument();
            expect(screen.getAllByText(/^Brutor Agent Control Enterprise$/)).toHaveLength(2);
        } finally {
            meta.remove();
        }
    });

    it('the 2FA code completes the session without a tenant', async () => {
        auth.login.mockRejectedValue(twoFactorRequired());
        const resp = { csrf_token: 'csrf-1' };
        gatewayClient.request.mockResolvedValue(resp);
        render(<CommunityLoginForm />);
        enterPassword();
        signIn();
        await screen.findByPlaceholderText('000000');
        set('000000', '123456');
        fireEvent.click(screen.getByRole('button', { name: 'Verify and sign in' }));
        await waitFor(() => expect(auth.complete2FALogin).toHaveBeenCalledWith(resp, 'tenant', undefined));
    });
});

describe('LoginForm, a sign-in item contributed', () => {
    it('shows the item\'s field with its initial value and its footer line', () => {
        render(<LoginForm />);
        expect(screen.getByPlaceholderText('Enter tenant ID')).toHaveValue('first');
        expect(screen.getByText('Fake footer line')).toBeInTheDocument();
        expect(document.body.textContent).not.toMatch(/Development Credentials/i);
        expect(screen.getByRole('button', { name: /^Sign in as Tenant Admin/ })).toHaveTextContent('(first)');
    });

    it('the tenant is owed: with the field emptied the form cannot be sent', () => {
        render(<LoginForm />);
        set('Enter your username', 'admin');
        set('Enter your password', 'secret');
        expect(screen.getByRole('button', { name: /^Sign in as Tenant Admin/ })).toBeEnabled();
        set('Enter tenant ID', '   ');
        expect(screen.getByRole('button', { name: /^Sign in as Tenant Admin/ })).toBeDisabled();
    });
});

describe('at the address of one tenant', () => {
    beforeEach(() => vi.spyOn(ownAddress, 'addressIs').mockReturnValue('tenant'));

    it('asks for no tenant and names none', async () => {
        render(<LoginForm />);
        expect(screen.queryByPlaceholderText('Enter tenant ID')).toBeNull();
        set('Enter your username', 'ada');
        set('Enter your password', 'secret');
        fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
        await waitFor(() => expect(auth.login).toHaveBeenCalledWith('ada', 'secret', 'tenant', undefined));
    });
});
