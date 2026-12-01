/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * OAuthAppClientForm and the client credentials grant: the client the gateway
 * obtains an MCP server's service token with.
 *
 * The grant can be chosen; it needs a confidential client with a secret (the
 * gateway authenticates as the client), which the form checks as the Control
 * Plane does before it sends anything. The token audience (the `resource`
 * sent with the grant) is an absolute URI or empty.
 */

import React from 'react';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';

import OAuthAppClientForm from '../OAuthAppClientForm';
import type { OAuthAppClientPayload } from '../OAuthAppClientForm';

const idps = [{ id: 'idp-1', name: 'Keycloak' }];

const existing: React.ComponentProps<typeof OAuthAppClientForm>['client'] = {
    id: 'c1',
    name: 'Billing service account',
    app_type: 'service',
    idp_id: 'idp-1',
    client_id: 'billing-svc',
    redirect_uri: 'https://gw.example/cb',
    scopes: ['billing.read'],
    client_type: 'confidential',
    supports_pkce: false,
    allowed_grant_types: ['client_credentials'],
    token_audience: 'https://billing.example/api',
};

const setup = (client: typeof existing | null = null) => {
    const onSave = vi.fn<(data: OAuthAppClientPayload) => Promise<void>>().mockResolvedValue(undefined);
    render(<OAuthAppClientForm client={client} idps={idps} onSave={onSave} onCancel={vi.fn()} />);
    return { onSave };
};

const input = (name: string) => document.querySelector(`input[name="${name}"]`) as HTMLInputElement;
const typeInto = (name: string, value: string) => fireEvent.change(input(name), { target: { value } });
const select = (name: string, value: string) =>
    fireEvent.change(document.querySelector(`select[name="${name}"]`) as HTMLSelectElement, { target: { value } });
const grant = (label: RegExp) => screen.getByRole('checkbox', { name: label });
const submit = () => fireEvent.click(screen.getByRole('button', { name: /create client|update client/i }));
const sent = async (onSave: ReturnType<typeof setup>['onSave']) => {
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    return onSave.mock.calls[0][0];
};

const fillNewClient = () => {
    typeInto('name', 'Billing service account');
    select('idp_id', 'idp-1');
    typeInto('client_id', 'billing-svc');
    typeInto('redirect_uri', 'https://gw.example/cb');
};

describe('OAuthAppClientForm: the client credentials grant', () => {
    beforeEach(() => vi.clearAllMocks());
    afterEach(() => cleanup());

    it('offers the grants, authorization code chosen for a new client', () => {
        setup();
        expect(grant(/Authorization code/)).toBeChecked();
        expect(grant(/Client credentials/)).not.toBeChecked();
        expect(grant(/Refresh token/)).not.toBeChecked();
    });

    it('sends the grant and the token audience', async () => {
        const { onSave } = setup();
        fillNewClient();
        typeInto('client_secret', 'a-secret');
        fireEvent.click(grant(/Authorization code/));
        fireEvent.click(grant(/Client credentials/));
        typeInto('token_audience', ' https://billing.example/api ');
        submit();
        const payload = await sent(onSave);
        expect(payload.allowed_grant_types).toEqual(['client_credentials']);
        expect(payload.token_audience).toBe('https://billing.example/api');
    });

    it('refuses the grant for a public client, as the Control Plane does', async () => {
        const { onSave } = setup();
        fillNewClient();
        select('client_type', 'public');
        fireEvent.click(grant(/Client credentials/));
        submit();
        expect(await screen.findByText(/needs a confidential client/)).toBeTruthy();
        expect(onSave).not.toHaveBeenCalled();
    });

    it('refuses the grant for a public client with a secret', async () => {
        const { onSave } = setup();
        fillNewClient();
        select('client_type', 'public_with_secret');
        typeInto('client_secret', 'a-secret');
        fireEvent.click(grant(/Client credentials/));
        submit();
        expect(await screen.findByText(/needs a confidential client/)).toBeTruthy();
        expect(onSave).not.toHaveBeenCalled();
    });

    it('requires a secret for the grant', async () => {
        const { onSave } = setup();
        fillNewClient();
        fireEvent.click(grant(/Client credentials/));
        submit();
        expect(await screen.findByText(/secret is required|needs a client secret/)).toBeTruthy();
        expect(onSave).not.toHaveBeenCalled();
    });

    it('requires at least one grant', async () => {
        const { onSave } = setup();
        fillNewClient();
        typeInto('client_secret', 'a-secret');
        fireEvent.click(grant(/Authorization code/));
        submit();
        expect(await screen.findByText(/at least one grant/i)).toBeTruthy();
        expect(onSave).not.toHaveBeenCalled();
    });

    it.each(['billing.example', '/relative', 'https://', 'https://a.example/#frag', 'has space:x'])(
        'refuses the token audience %s',
        async (audience) => {
            const { onSave } = setup();
            fillNewClient();
            typeInto('client_secret', 'a-secret');
            typeInto('token_audience', audience);
            submit();
            expect(await screen.findByText(/must be an absolute URI/)).toBeTruthy();
            expect(onSave).not.toHaveBeenCalled();
        },
    );

    it('editing keeps the grant and the audience, with the stored secret', async () => {
        const { onSave } = setup(existing);
        expect(grant(/Client credentials/)).toBeChecked();
        expect(input('token_audience').value).toBe('https://billing.example/api');
        submit();
        const payload = await sent(onSave);
        expect(payload.allowed_grant_types).toEqual(['client_credentials']);
        expect(payload.token_audience).toBe('https://billing.example/api');
        expect(payload.client_secret).toBeUndefined();
    });

    it('clearing the audience on edit sends an empty string, which removes it', async () => {
        const { onSave } = setup(existing);
        typeInto('token_audience', '');
        submit();
        expect((await sent(onSave)).token_audience).toBe('');
    });
});
