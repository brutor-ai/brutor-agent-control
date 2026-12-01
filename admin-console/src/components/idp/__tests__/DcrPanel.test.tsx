/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "Dynamic client registration" of an identity provider: who may register
 * an OAuth client against it (nobody, a holder of an initial access token,
 * anyone), where clients register, and its initial access tokens.
 *
 * Pinned: the mode shown is the control plane's and a change sends it; an
 * issued token is shown once; revoke sends the token's id; a viewer without
 * `idp:server:update` changes nothing.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';

const client = {
    getIdpDcr: vi.fn(),
    setIdpDcrMode: vi.fn(),
    issueDcrInitialAccessToken: vi.fn(),
    revokeDcrInitialAccessToken: vi.fn(),
};
const granted = new Set<string>();
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: (p: string) => granted.has(p) }) }));

import DcrPanel from '../DcrPanel';

const TOKEN = {
    id: 'iat-1',
    idp_id: 'idp-1',
    label: 'Claude Desktop rollout',
    max_uses: 5,
    uses: 1,
    created_by: 'admin',
    created_at: '2026-11-20T10:00:00Z',
    expires_at: '2026-11-21T10:00:00Z',
    revoked_at: null,
    last_used_at: null,
    state: 'active',
};
const SETTINGS = {
    idp_id: 'idp-1',
    dcr_mode: 'disabled',
    registration_endpoint: 'https://cp.example/v1/auth/dcr/acme/idp-1/register',
    initial_access_tokens: [TOKEN],
};
const SECRET = 'bdcr_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG';

describe('DcrPanel', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        vi.spyOn(console, 'error').mockImplementation(() => {});
        granted.clear();
        client.getIdpDcr.mockResolvedValue(SETTINGS);
        client.setIdpDcrMode.mockResolvedValue({ ...SETTINGS, dcr_mode: 'initial_access_token' });
        client.issueDcrInitialAccessToken.mockResolvedValue({ ...TOKEN, id: 'iat-2', token: SECRET });
        client.revokeDcrInitialAccessToken.mockResolvedValue({ ...TOKEN, state: 'revoked' });
    });

    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
    });

    const panel = () => render(<DcrPanel idp={{ id: 'idp-1', name: 'Okta' }} onClose={() => {}} />);

    it('shows the mode, the endpoint and the tokens; a reader changes nothing', async () => {
        panel();
        expect(await screen.findByText(SETTINGS.registration_endpoint)).toBeInTheDocument();
        expect(screen.getByLabelText('Nobody (off)')).toBeChecked();
        expect(screen.getByLabelText('Nobody (off)')).toBeDisabled();
        expect(screen.getByText('Claude Desktop rollout')).toBeInTheDocument();
        expect(screen.queryByRole('button', { name: 'Issue token' })).toBeNull();
        expect(screen.queryByRole('button', { name: 'Revoke' })).toBeNull();
    });

    it('sends a change of mode', async () => {
        granted.add('idp:server:update');
        panel();
        fireEvent.click(await screen.findByLabelText('With an initial access token'));
        await waitFor(() =>
            expect(client.setIdpDcrMode).toHaveBeenCalledWith('idp-1', { dcr_mode: 'initial_access_token' }),
        );
        await waitFor(() => expect(screen.getByLabelText('With an initial access token')).toBeChecked());
    });

    it('issues a token, shows it once, and revokes one', async () => {
        granted.add('idp:server:update');
        panel();
        fireEvent.click(await screen.findByRole('button', { name: 'Issue token' }));
        fireEvent.change(screen.getByPlaceholderText('What the token is for'), { target: { value: 'pilot' } });
        fireEvent.change(screen.getByLabelText('Expires in (hours)'), { target: { value: '48' } });
        fireEvent.change(screen.getByLabelText('Registrations'), { target: { value: '3' } });
        fireEvent.click(screen.getByRole('button', { name: 'Issue' }));
        await waitFor(() =>
            expect(client.issueDcrInitialAccessToken).toHaveBeenCalledWith('idp-1', {
                label: 'pilot',
                expires_in_hours: 48,
                max_uses: 3,
            }),
        );
        expect(await screen.findByText(SECRET)).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: "I've saved it" }));
        expect(screen.queryByText(SECRET)).toBeNull();

        const row = screen.getByText('Claude Desktop rollout').closest('tr') as HTMLElement;
        fireEvent.click(within(row).getByRole('button', { name: 'Revoke' }));
        await waitFor(() => expect(client.revokeDcrInitialAccessToken).toHaveBeenCalledWith('idp-1', 'iat-1'));
    });
});
