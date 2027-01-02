/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * How the signed-in administrator signs in: passkeys, an authenticator app,
 * recovery codes.
 *
 * Pinned: that nothing is changed without a proof of now, which is sent with
 * the act it was asked for; that a refused proof changes nothing and is said;
 * that an unknown state stays unknown, never rendered as "off"; that recovery
 * codes are shown once; and that a passkey that belongs to another address
 * says so. The browser's part (`lib/passkey.ts`) is a double here; the real one
 * was driven with a virtual authenticator.
 */

import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';

const request = vi.fn();
const browser = { here: null as string | null, create: vi.fn(), ask: vi.fn() };

vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => auth }));
vi.mock('../../../lib/passkey', async (original) => ({
    ...(await original<object>()),
    whyNoPasskeysHere: () => browser.here,
    createPasskey: (options: unknown) => browser.create(options) as unknown,
    askForPasskey: (options: unknown) => browser.ask(options) as unknown,
}));

import { TwoFactorSetup } from '../TwoFactorSetup';
import { clientOver } from '../../../test/clientOver';

const auth = { gatewayClient: clientOver(request) };
const ME = '/v1/admin/users/me';
const QR = { qr_code: 'data:image/png;base64,QQ==', secret: 'JBSWY3DPEHPK3PXP' };
const CODES = ['AAAA-1111-BBBB', 'CCCC-2222-DDDD'];
const mac = { id: 'p1', name: 'Mac', address: 'localhost', synced: false, created_at: '2026-12-01T10:00:00Z', last_used_at: null };

const status = (more: object = {}) => ({
    enabled: false, passkeys: 0, recovery_codes_remaining: 0, required: false, passkeys_only: false, prove_with: ['password'], ...more,
});

let state = { status: status(), passkeys: [] as object[], console_address: null as string | null };
let refuse: Record<string, Error> = {};

function serve(answers: Record<string, unknown> = {}) {
    request.mockImplementation((path: string) => {
        if (path in refuse) return Promise.reject(refuse[path]);
        if (path === `${ME}/2fa/status`) return Promise.resolve(state.status);
        if (path === `${ME}/passkeys` && !(path in answers)) return Promise.resolve({ passkeys: state.passkeys, most: 20, console_address: state.console_address });
        if (path === `${ME}/proof/passkey`) return Promise.resolve({ options: { challenge: 'for-a-proof' } });
        return path in answers ? Promise.resolve(answers[path]) : Promise.reject(new Error(`unexpected ${path}`));
    });
}
const sent = (path: string) =>
    (request.mock.calls as [string, RequestInit | undefined][])
        .filter(([p, init]) => p === path && init?.method !== undefined)
        .map(([, init]) => JSON.parse((init?.body as string | undefined) ?? '{}') as unknown);
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));
const type = (label: string, value: string) => fireEvent.change(screen.getByLabelText(label), { target: { value } });

describe('TwoFactorSetup', () => {
    beforeEach(() => {
        request.mockReset();
        browser.here = null;
        browser.create.mockReset().mockResolvedValue({ id: 'new' });
        browser.ask.mockReset().mockResolvedValue({ id: 'mine' });
        state = { status: status(), passkeys: [], console_address: null };
        refuse = {};
        vi.spyOn(console, 'error').mockImplementation(() => {});
    });
    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
    });

    it('a state that cannot be read stays unknown, and Retry asks again', async () => {
        refuse = { [`${ME}/2fa/status`]: new Error('boom') };
        serve();
        render(<TwoFactorSetup />);
        expect(await screen.findByRole('alert')).toHaveTextContent('boom');
        expect(screen.queryByRole('button', { name: /passkey|app/ })).toBeNull();
        await new Promise((resolve) => setTimeout(resolve, 30));
        expect(request.mock.calls.filter(([p]) => p === `${ME}/2fa/status`)).toHaveLength(1);
        refuse = {};
        click('Retry');
        expect(await screen.findByRole('button', { name: 'Add a passkey' })).toBeInTheDocument();
    });

    it('a first passkey: the password as proof, the browser, then the recovery codes, once', async () => {
        serve({ [`${ME}/passkeys/options`]: { options: { challenge: 'to-make-one' } } });
        const onStatusChange = vi.fn();
        render(<TwoFactorSetup onStatusChange={onStatusChange} />);
        fireEvent.click(await screen.findByRole('button', { name: 'Add a passkey' }));
        await screen.findByLabelText('Your current password');
        type('Your current password', 'the-password');
        click('Go on');
        await waitFor(() => expect(sent(`${ME}/passkeys/options`)).toEqual([{ current_password: 'the-password' }]));
        await screen.findByLabelText('Name');
        type('Name', 'Work laptop');
        state = { ...state, status: status({ passkeys: 1, recovery_codes_remaining: 10, prove_with: ['passkey'] }), passkeys: [{ ...mac, name: 'Work laptop' }] };
        serve({ [`${ME}/passkeys`]: { passkey: mac, recovery_codes: CODES, passkeys: state.passkeys, most: 20 } });
        click('Add a passkey');
        for (const code of CODES) expect(await screen.findByText(code)).toBeInTheDocument();
        expect(browser.create).toHaveBeenCalledWith({ challenge: 'to-make-one' });
        expect(sent(`${ME}/passkeys`)).toEqual([{ name: 'Work laptop', credential: { id: 'new' } }]);
        expect(onStatusChange).toHaveBeenCalledWith(true);
        click('Done');
        expect(screen.queryByText(CODES[0])).toBeNull();
    });

    it('removing takes a proof asked for that act, and a refused one changes nothing', async () => {
        state = { ...state, status: status({ enabled: true, passkeys: 1, recovery_codes_remaining: 9, prove_with: ['passkey', 'totp', 'recovery_code'] }), passkeys: [mac] };
        refuse = { [`${ME}/passkeys/p1/remove`]: new Error('This is not right, or it was used before. Try again.') };
        serve();
        render(<TwoFactorSetup />);
        fireEvent.click(await screen.findByRole('button', { name: 'Remove the passkey Mac' }));
        fireEvent.click(await screen.findByRole('button', { name: 'Remove with your passkey' }));
        expect(await screen.findByRole('alert')).toHaveTextContent('This is not right');
        expect(sent(`${ME}/proof/passkey`)).toEqual([{ act: 'remove_passkey' }]);
        expect(browser.ask).toHaveBeenCalledWith({ challenge: 'for-a-proof' });
        expect(sent(`${ME}/passkeys/p1/remove`)).toEqual([{ passkey: { id: 'mine' } }]);
        expect(screen.getByText('Mac')).toBeInTheDocument();

        refuse = {};
        serve({ [`${ME}/passkeys/p1/remove`]: { passkeys: [], most: 20 } });
        click('Type a code instead');
        type('Code of your authenticator app', '123456');
        state = { ...state, passkeys: [], status: status({ enabled: true }) };
        click('Remove');
        expect(await screen.findByText(/The passkey Mac is removed/)).toBeInTheDocument();
        expect(sent(`${ME}/passkeys/p1/remove`)[1]).toEqual({ code: '123456' });
        expect(screen.queryByText('Mac')).toBeNull();
    });

    it('Cancel at the proof changes nothing', async () => {
        state = { ...state, status: status({ enabled: true, prove_with: ['totp'] }) };
        serve();
        render(<TwoFactorSetup />);
        fireEvent.click(await screen.findByRole('button', { name: 'Remove the app' }));
        await screen.findByLabelText('Code of your authenticator app');
        click('Cancel');
        expect(screen.getByRole('button', { name: 'Remove the app' })).toBeInTheDocument();
        expect(sent(`${ME}/2fa/disable`)).toEqual([]);
    });

    it('an app: the proof, the picture, a first code; digits only, and a wrong one keeps the picture', async () => {
        refuse = { [`${ME}/2fa/verify`]: new Error('Invalid verification code. Please try again.') };
        serve({ [`${ME}/2fa/setup`]: QR });
        render(<TwoFactorSetup />);
        fireEvent.click(await screen.findByRole('button', { name: 'Set up an app' }));
        await screen.findByLabelText('Your current password');
        type('Your current password', 'the-password');
        click('Go on');
        expect(await screen.findByAltText(/QR code for your authenticator app/)).toHaveAttribute('src', QR.qr_code);
        expect(screen.getByText(QR.secret)).toBeInTheDocument();
        type('Enter the 6-digit code from your app:', '12a34');
        expect(screen.getByRole('button', { name: 'Verify' })).toBeDisabled();
        type('Enter the 6-digit code from your app:', '1234567');
        click('Verify');
        expect(await screen.findByRole('alert')).toHaveTextContent('Invalid verification code');
        expect(screen.getByAltText(/QR code/)).toBeInTheDocument();
        expect(sent(`${ME}/2fa/verify`)).toEqual([{ code: '123456' }]);
        refuse = {};
        serve({ [`${ME}/2fa/verify`]: { recovery_codes: [] } });
        await waitFor(() => expect(screen.getByRole('button', { name: 'Verify' })).toBeEnabled());
        click('Verify');
        expect(await screen.findByText('Your authenticator app is set up.')).toBeInTheDocument();
        expect(screen.queryByText(/won't be shown again/)).toBeNull();
    });

    it('new recovery codes: says how many are left, takes a proof, shows them once', async () => {
        state = { ...state, status: status({ enabled: true, recovery_codes_remaining: 1, prove_with: ['totp'] }) };
        serve({ [`${ME}/2fa/recovery-codes`]: { recovery_codes: CODES } });
        render(<TwoFactorSetup />);
        expect(await screen.findByText('1 recovery code left')).toBeInTheDocument();
        click('Make new recovery codes');
        await screen.findByLabelText('Code of your authenticator app');
        type('Code of your authenticator app', '123456');
        click('Make new codes');
        const panel = await screen.findByRole('region', { name: 'New recovery codes' });
        expect(within(panel).getByText(CODES[1])).toBeInTheDocument();
        expect(sent(`${ME}/2fa/recovery-codes`)).toEqual([{ code: '123456' }]);
    });

    it('where browsers have no passkeys it says so, and offers the app', async () => {
        browser.here = 'Browsers have passkeys only at an https:// address, and at localhost.';
        serve();
        render(<TwoFactorSetup />);
        expect(await screen.findByText(/only at an https/)).toBeInTheDocument();
        expect(screen.queryByRole('button', { name: 'Add a passkey' })).toBeNull();
        expect(screen.getByRole('button', { name: 'Set up an app' })).toBeInTheDocument();
    });

    it('a passkey of another address says where it works, and what to do when the address changed', async () => {
        state = { status: status({ passkeys: 1, prove_with: ['passkey'] }), passkeys: [{ ...mac, address: 'old.cloud.example' }], console_address: 'new.cloud.example' };
        serve();
        render(<TwoFactorSetup />);
        expect(await screen.findByText(/Works at old.cloud.example only, not here/)).toBeInTheDocument();
        expect(screen.getByText(/has a new address/)).toHaveTextContent(/new.cloud.example.*authenticator app or make new recovery codes/);
    });

    it('takes passkeys only: no app is offered', async () => {
        state = { ...state, status: status({ passkeys: 1, passkeys_only: true, prove_with: ['passkey'] }), passkeys: [mac] };
        serve();
        render(<TwoFactorSetup />);
        expect(await screen.findByText(/takes passkeys only/)).toBeInTheDocument();
        expect(screen.queryByRole('button', { name: 'Set up an app' })).toBeNull();
    });
});
