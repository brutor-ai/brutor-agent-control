/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Signing in with a passkey, as the page does it: alone, at the second step,
 * and as the first second factor; what is offered to whom, and that nothing is
 * a session before the Control Plane said so.
 */

import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

const browser = vi.hoisted(() => ({ here: null as string | null, create: vi.fn(), ask: vi.fn(), quiet: vi.fn() }));
const auth = vi.hoisted(() => ({
    login: vi.fn(),
    complete2FALogin: vi.fn(),
    gatewayClient: {
        askForSignInPasskey: vi.fn(), signInWithPasskey: vi.fn(), askForSecondStepPasskey: vi.fn(), completeSignInWithPasskey: vi.fn(),
        completeTwoFactorLogin: vi.fn(), askToEnrollPasskey: vi.fn(), enrollPasskey: vi.fn(), startTwoFactorEnrollment: vi.fn(),
    },
}));
vi.mock('../../hooks/useAuth', () => ({ useAuth: () => auth }));
vi.mock('../BrutorLogo', () => ({ BrutorLogo: () => null }));
vi.mock('../../lib/passkey', async (original) => ({
    ...(await original<object>()),
    whyNoPasskeysHere: () => browser.here,
    canOfferQuietly: () => browser.quiet() as unknown,
    createPasskey: (options: unknown) => browser.create(options) as unknown,
    askForPasskey: (options: unknown, quietly?: AbortSignal) => browser.ask(options, quietly) as unknown,
}));

import LoginForm from '../LoginForm';
import { PasskeyNotUsed } from '../../lib/passkey';

const SESSION = { csrf_token: 'c', admin: { username: 'ada' }, tenant_id: 't', recovery_codes: ['AAAA-1111-BBBB'] };
const client = auth.gatewayClient;
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));
const never = () => new Promise(() => {});

async function password(owed: 'requires' | 'enrol', more: object) {
    auth.login.mockRejectedValue(Object.assign(new Error(owed === 'enrol' ? '2FA_ENROLLMENT_REQUIRED' : '2FA_REQUIRED'), more));
    render(<LoginForm />);
    fireEvent.change(screen.getByLabelText('Username *'), { target: { value: 'ada' } });
    fireEvent.change(screen.getByLabelText('Password *'), { target: { value: 'pw' } });
    fireEvent.click(screen.getByRole('button', { name: /Sign in as/ }));
    await screen.findByRole('heading', { name: owed === 'enrol' ? /Add a passkey|Set up/ : 'Two-Factor Authentication' });
}

beforeEach(() => {
    vi.clearAllMocks();
    browser.here = null;
    browser.quiet.mockResolvedValue(false);
    browser.ask.mockResolvedValue({ id: 'mine' });
    browser.create.mockResolvedValue({ id: 'new' });
    client.askForSignInPasskey.mockResolvedValue({ challenge: 'anybody' });
    client.askForSecondStepPasskey.mockResolvedValue({ challenge: 'second' });
    client.askToEnrollPasskey.mockResolvedValue({ challenge: 'enrol' });
    client.startTwoFactorEnrollment.mockResolvedValue({ qr_code: 'data:,', secret: 'S', provisioning_uri: '' });
    vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
});

describe('a passkey alone', () => {
    it('signs in with nothing typed', async () => {
        client.signInWithPasskey.mockResolvedValue(SESSION);
        render(<LoginForm />);
        click('Sign in with a passkey');
        await waitFor(() => expect(auth.complete2FALogin).toHaveBeenCalledWith(SESSION, 'tenant'));
        expect(browser.ask).toHaveBeenCalledWith({ challenge: 'anybody' }, undefined);
        expect(client.signInWithPasskey).toHaveBeenCalledWith({ id: 'mine' }, 'tenant');
    });

    it('says why nothing came of it, and the password form is still there', async () => {
        browser.ask.mockRejectedValue(new PasskeyNotUsed('No passkey was used: the window was closed.'));
        render(<LoginForm />);
        click('Sign in with a passkey');
        expect(await screen.findByRole('alert')).toHaveTextContent('No passkey was used');
        expect(auth.complete2FALogin).not.toHaveBeenCalled();
        expect(screen.getByLabelText('Password *')).toBeEnabled();
    });

    it('is offered quietly below the user name, and the question ends with the page', async () => {
        browser.quiet.mockResolvedValue(true);
        browser.ask.mockImplementation(never);
        const { unmount } = render(<LoginForm />);
        await waitFor(() => expect(browser.ask).toHaveBeenCalledTimes(1));
        const signal = (browser.ask.mock.calls[0] as [unknown, AbortSignal])[1];
        expect(screen.getByLabelText('Username *')).toHaveAttribute('autocomplete', 'username webauthn');
        expect(signal.aborted).toBe(false);
        unmount();
        expect(signal.aborted).toBe(true);
    });

    it('is not offered where browsers have none', () => {
        browser.here = 'only at https';
        render(<LoginForm />);
        expect(screen.queryByRole('button', { name: 'Sign in with a passkey' })).toBeNull();
        expect(screen.getByLabelText('Username *')).toHaveAttribute('autocomplete', 'username');
    });
});

describe('the second step', () => {
    it('a passkey first, a code when asked for', async () => {
        await password('requires', { second_factors: ['passkey', 'totp', 'recovery_code'], passkeys_at: [] });
        expect(screen.queryByLabelText('Code')).toBeNull();
        client.completeSignInWithPasskey.mockResolvedValue(SESSION);
        click('Use your passkey');
        await waitFor(() => expect(auth.complete2FALogin).toHaveBeenCalledWith(SESSION, 'tenant', undefined));
        expect(client.completeSignInWithPasskey).toHaveBeenCalledWith({ id: 'mine' });
    });

    it('names the address a passkey belongs to, and takes a recovery code here', async () => {
        await password('requires', { second_factors: ['recovery_code'], passkeys_at: ['old.cloud.example'] });
        expect(screen.getByRole('link', { name: 'old.cloud.example' })).toHaveAttribute('href', 'https://old.cloud.example');
        expect(screen.queryByRole('button', { name: 'Use your passkey' })).toBeNull();
        client.completeTwoFactorLogin.mockResolvedValue(SESSION);
        fireEvent.change(screen.getByLabelText('Recovery code'), { target: { value: 'AAAA-1111-BBBB' } });
        click('Verify and sign in');
        await waitFor(() => expect(client.completeTwoFactorLogin).toHaveBeenCalledWith('AAAA-1111-BBBB'));
    });

    it('with nothing left it says who can help', async () => {
        await password('requires', { second_factors: [], passkeys_at: [] });
        expect(screen.getByText(/another administrator to reset your second factor/)).toBeInTheDocument();
        expect(screen.queryByRole('textbox')).toBeNull();
    });

    it('where only passkeys are taken, a code leads to adding one and is no session', async () => {
        await password('requires', { second_factors: ['totp'], passkeys_at: [], passkeys_only: true });
        client.completeTwoFactorLogin.mockResolvedValue({ requires_2fa_enrollment: true, enroll_with: ['passkey'], tenant_display_name: 'Acme' });
        fireEvent.change(screen.getByLabelText('Code'), { target: { value: '123456' } });
        click('Verify and sign in');
        expect(await screen.findByRole('heading', { name: 'Add a passkey' })).toBeInTheDocument();
        expect(auth.complete2FALogin).not.toHaveBeenCalled();
        expect(screen.queryByRole('button', { name: 'Use an authenticator app' })).toBeNull();
        // The old recovery codes go on: nothing to show, so straight in.
        client.enrollPasskey.mockResolvedValue({ ...SESSION, recovery_codes: [] });
        click('Add a passkey');
        await waitFor(() => expect(auth.complete2FALogin).toHaveBeenCalledTimes(1));
    });
});

describe('the first second factor', () => {
    it('a passkey: the browser, the recovery codes, and only then the session', async () => {
        client.enrollPasskey.mockResolvedValue(SESSION);
        await password('enrol', { enroll_with: ['passkey', 'totp'], tenant_display_name: 'Acme' });
        fireEvent.change(screen.getByLabelText('Name'), { target: { value: 'Work laptop' } });
        click('Add a passkey');
        expect(await screen.findByText('AAAA-1111-BBBB')).toBeInTheDocument();
        expect(client.enrollPasskey).toHaveBeenCalledWith('Work laptop', { id: 'new' });
        expect(auth.complete2FALogin).not.toHaveBeenCalled();
        expect(client.startTwoFactorEnrollment).not.toHaveBeenCalled();
        click('Continue to the console');
        expect(auth.complete2FALogin).toHaveBeenCalledWith(SESSION, 'tenant', undefined);
    });

    it('an app for who wants one, and back', async () => {
        await password('enrol', { enroll_with: ['passkey', 'totp'] });
        click('Use an authenticator app');
        expect(await screen.findByAltText(/QR code/)).toBeInTheDocument();
        click('Add a passkey instead');
        expect(await screen.findByRole('button', { name: 'Add a passkey' })).toBeInTheDocument();
    });

    it('where browsers have no passkeys: the app at once, and why', async () => {
        browser.here = 'Browsers have passkeys only at an https:// address, and at localhost.';
        await password('enrol', { enroll_with: ['passkey', 'totp'] });
        expect(await screen.findByAltText(/QR code/)).toBeInTheDocument();
        expect(screen.getByText(/only at an https/)).toBeInTheDocument();
        expect(screen.queryByRole('button', { name: /passkey/ })).toBeNull();
    });
});
