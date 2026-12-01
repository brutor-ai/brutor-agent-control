/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The MCP server form and the auth type "OAuth client credentials (service
 * account)": the gateway obtains the server's token itself, with one of the
 * tenant's OAuth App Clients.
 *
 * Choosing it asks for that client, from the clients that can be used for
 * the grant (active, confidential, `client_credentials` allowed; of the
 * server's identity provider when the form has one), shows what the gateway
 * will ask for with it (client id, scopes, token audience) read-only, and
 * offers no bearer token. The save carries `service_oauth_client_id` and the
 * client's identity provider; any other auth type sends no client.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup, fireEvent, waitFor, within } from '@testing-library/react';

const shared = vi.hoisted(() => () => import('../../../../../test/mcp/serverForm'));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn(), warning: vi.fn(), info: vi.fn() }));
vi.mock('../../../../../hooks/useGateway.ts', async () => (await shared()).useGatewayModule());
vi.mock('../../../../common/Toast.tsx', () => ({ useToast: () => toast }));
vi.mock('../ServerIcon.tsx', async () => (await shared()).blankModule());
vi.mock('../oauth/OAuthDiscoveryDisplay.tsx', async () => (await shared()).blankModule());
vi.mock('../../../../groups/subtabs/MCPLimitsForm.tsx', async () => (await shared()).blankModule());
vi.mock('../../../../groups/subtabs/MCPGovernanceForm.tsx', async () => (await shared()).blankModule());
vi.mock('../../../../common/AuditInfoTab', async () => (await shared()).blankModule());

import ServerForm from '../ServerForm';
import type { MCPServerConfig } from '../../../../../lib/types.ts';
import { gateway, resetServerForm } from '../../../../../test/mcp/serverForm';

const client = (over: Record<string, unknown>) => ({
    id: 'oac-1', name: 'Billing service account', idp_id: 'idp-1', client_id: 'billing-svc',
    scopes: ['billing.read', 'billing.write'], client_type: 'confidential', is_active: true,
    allowed_grant_types: ['client_credentials'], token_audience: 'https://billing.example/api', ...over,
});

const CLIENTS = [
    client({}),
    client({ id: 'oac-2', name: 'Other IdP account', idp_id: 'idp-2', client_id: 'other-svc', token_audience: null }),
    client({ id: 'oac-web', name: 'Web sign-in', allowed_grant_types: ['authorization_code'] }),
    client({ id: 'oac-public', name: 'Public app', client_type: 'public' }),
    client({ id: 'oac-off', name: 'Retired account', is_active: false }),
];

const stored = (over: Partial<MCPServerConfig> = {}): MCPServerConfig => ({
    id: 'srv-1',
    name: 'Billing',
    description: '',
    base_url: 'https://billing.example',
    mcp_endpoint_path: '/mcp',
    auth_type: 'none',
    has_auth_token: false,
    timeout: 30,
    enabled: true,
    ...over,
});

const onSave = vi.fn();
const renderForm = (server: MCPServerConfig | null) => render(<ServerForm server={server} onSave={onSave} onCancel={vi.fn()} />);
const choose = () => fireEvent.click(screen.getByRole('radio', { name: /OAuth client credentials \(service account\)/ }));
const picker = () => screen.getByLabelText<HTMLSelectElement>(/Service account client/);
const save = () => fireEvent.click(screen.getByRole('button', { name: /Update Server/ }));
const saved = async (): Promise<Record<string, unknown>> => {
    await waitFor(() => expect(onSave).toHaveBeenCalledTimes(1));
    return (onSave.mock.calls[0] as [Record<string, unknown>])[0];
};

beforeEach(() => {
    resetServerForm();
    onSave.mockResolvedValue(undefined);
    Object.assign(gateway, { fetchOAuthAppClients: vi.fn().mockResolvedValue({ clients: CLIENTS, total: CLIENTS.length }) });
});
afterEach(cleanup);

describe('ServerForm: OAuth client credentials', () => {
    it('is offered, and asks for nothing until it is chosen', () => {
        renderForm(stored());
        expect(screen.getByRole('radio', { name: /OAuth client credentials \(service account\)/ })).toBeInTheDocument();
        expect(screen.queryByLabelText(/Service account client/)).toBeNull();
    });

    it('offers only the clients that can be used for the grant, and no bearer token', async () => {
        renderForm(stored({ auth_type: 'bearer', has_auth_token: false }));
        expect(screen.getByLabelText('Bearer Token')).toBeInTheDocument();
        choose();
        await waitFor(() => expect(within(picker()).getAllByRole('option').length).toBeGreaterThan(1));
        const offered = within(picker()).getAllByRole('option').map((o) => o.getAttribute('value')).filter(Boolean);
        expect(offered).toEqual(['oac-1', 'oac-2']);
        expect(screen.queryByLabelText('Bearer Token')).toBeNull();
    });

    it('offers the clients of the server\'s identity provider when it has one', async () => {
        renderForm(stored({ auth_type: 'oauth', idp_id: 'idp-2' }));
        choose();
        await waitFor(() => expect(within(picker()).getAllByRole('option').length).toBeGreaterThan(1));
        const offered = within(picker()).getAllByRole('option').map((o) => o.getAttribute('value')).filter(Boolean);
        expect(offered).toEqual(['oac-2']);
    });

    it('shows what the gateway asks for with the chosen client, read-only', async () => {
        renderForm(stored());
        choose();
        await waitFor(() => expect(within(picker()).getAllByRole('option').length).toBeGreaterThan(1));
        fireEvent.change(picker(), { target: { value: 'oac-1' } });
        const shown = screen.getByTestId('service-client-details');
        expect(shown).toHaveTextContent('billing-svc');
        expect(shown).toHaveTextContent('billing.read billing.write');
        expect(shown).toHaveTextContent('https://billing.example/api');
        expect(within(shown).queryAllByRole('textbox')).toHaveLength(0);
    });

    it('requires a client: the save is not sent without one', async () => {
        renderForm(stored());
        choose();
        await waitFor(() => expect(within(picker()).getAllByRole('option').length).toBeGreaterThan(1));
        expect(picker()).toBeRequired();
        save();
        expect(await screen.findByTestId('service-client-required')).toHaveTextContent(/Choose the OAuth App Client/);
        expect(onSave).not.toHaveBeenCalled();
    });

    it('saves the client and its identity provider, and names no token', async () => {
        renderForm(stored({ auth_type: 'oauth', idp_id: undefined }));
        choose();
        await waitFor(() => expect(within(picker()).getAllByRole('option').length).toBeGreaterThan(1));
        fireEvent.change(picker(), { target: { value: 'oac-2' } });
        save();
        const payload = await saved();
        expect(payload.auth_type).toBe('oauth_client_credentials');
        expect(payload.service_oauth_client_id).toBe('oac-2');
        expect(payload.idp_id).toBe('idp-2');
        expect('auth_token' in payload).toBe(false);
    });

    it('a stored service server shows its client chosen', async () => {
        renderForm(stored({ auth_type: 'oauth_client_credentials', service_oauth_client_id: 'oac-1', idp_id: 'idp-1' }));
        await waitFor(() => expect(picker().value).toBe('oac-1'));
        expect(screen.getByTestId('service-client-details')).toHaveTextContent('billing-svc');
    });

    it('switching away sends no client, so the stored one is cleared', async () => {
        renderForm(stored({ auth_type: 'oauth_client_credentials', service_oauth_client_id: 'oac-1', idp_id: 'idp-1' }));
        await waitFor(() => expect(picker().value).toBe('oac-1'));
        fireEvent.click(screen.getByRole('radio', { name: /No Authentication/ }));
        expect(screen.queryByLabelText(/Service account client/)).toBeNull();
        save();
        const payload = await saved();
        expect(payload.auth_type).toBe('none');
        expect(payload.service_oauth_client_id).toBeNull();
    });

    it('says so when no client can be used for the grant', async () => {
        Object.assign(gateway, {
            fetchOAuthAppClients: vi.fn().mockResolvedValue({ clients: [CLIENTS[2], CLIENTS[3]], total: 2 }),
        });
        renderForm(stored());
        choose();
        expect(await screen.findByTestId('service-client-none')).toHaveTextContent(/client_credentials/);
    });
});
