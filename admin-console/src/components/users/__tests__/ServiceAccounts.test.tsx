/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Service accounts: automation's own principal for the admin API.
 *
 * Pinned: an account is created with permissions the viewer holds and that
 * a service account may hold (the list answer's `not_grantable` are never
 * offered); a token is shown once, with its prefix kept in the list
 * afterwards; revoke, deactivate and delete send what they say; a viewer
 * without `service_account:manage` reads and changes nothing.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';

const client = {
    listServiceAccounts: vi.fn(),
    getServiceAccount: vi.fn(),
    createServiceAccount: vi.fn(),
    updateServiceAccount: vi.fn(),
    deleteServiceAccount: vi.fn(),
    issueServiceAccountToken: vi.fn(),
    revokeServiceAccountToken: vi.fn(),
    fetchPermissions: vi.fn(),
};
const gateway = { gatewayClient: client, isAuthenticated: true };
const granted = new Set<string>();
const auth = {
    user: { id: 'me', tenant_id: 'acme', admin_type: 'tenant', permissions: [] as string[] },
    hasPermission: (permission: string) => granted.has(permission),
};
const confirm = vi.fn();

vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => gateway }));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => auth }));
vi.mock('../../common/ConfirmationDialog', () => ({ useConfirm: () => confirm }));

import ServiceAccounts from '../ServiceAccounts';

const ACCOUNT = {
    id: 'sa-1',
    tenant_id: 'acme',
    name: 'ci-bot',
    description: 'Deploys',
    permissions: ['mcp:server:read'],
    is_active: true,
    created_by: 'admin',
    created_at: '2026-11-20T10:00:00Z',
    updated_at: '2026-11-20T10:00:00Z',
    last_used_at: null,
};
const TOKEN = {
    id: 'tok-1',
    service_account_id: 'sa-1',
    name: 'deploy',
    token_prefix: 'bsa_AbCdEfGh',
    permissions: null,
    expires_at: '2027-02-18T10:00:00Z',
    created_by: 'admin',
    created_at: '2026-11-20T10:00:00Z',
    last_used_at: null,
    last_used_ip: null,
    revoked_at: null,
    revoked_by: null,
    state: 'active',
};
const SECRET = 'bsa_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg';
const CATALOGUE = {
    permissions_by_category: {
        mcp: [
            { name: 'mcp:server:read', display_name: 'Read MCP servers', description: '', category: 'mcp' },
            { name: 'mcp:server:update', display_name: 'Update MCP servers', description: '', category: 'mcp' },
        ],
        admin: [
            { name: 'admin:user:create', display_name: 'Create admins', description: '', category: 'admin' },
            { name: 'roles:read', display_name: 'Read roles', description: '', category: 'admin' },
        ],
    },
    total_permissions: 4,
};

describe('ServiceAccounts', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        vi.spyOn(console, 'error').mockImplementation(() => {});
        granted.clear();
        granted.add('service_account:read');
        auth.user.permissions = ['service_account:read'];
        confirm.mockResolvedValue(true);
        client.listServiceAccounts.mockResolvedValue({ service_accounts: [ACCOUNT], not_grantable: ['admin:user:create'] });
        client.getServiceAccount.mockResolvedValue({ ...ACCOUNT, tokens: [TOKEN] });
        client.createServiceAccount.mockResolvedValue({ ...ACCOUNT, tokens: [] });
        client.updateServiceAccount.mockResolvedValue({ ...ACCOUNT, tokens: [TOKEN] });
        client.deleteServiceAccount.mockResolvedValue(undefined);
        client.issueServiceAccountToken.mockResolvedValue({ ...TOKEN, token: SECRET });
        client.revokeServiceAccountToken.mockResolvedValue({ ...TOKEN, state: 'revoked' });
        client.fetchPermissions.mockResolvedValue(CATALOGUE);
    });

    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
    });

    it('lists the accounts; a reader is offered no change', async () => {
        render(<ServiceAccounts />);
        expect(await screen.findByText('ci-bot')).toBeInTheDocument();
        expect(screen.queryByRole('button', { name: 'Create service account' })).toBeNull();
        expect(screen.queryByTitle('Delete')).toBeNull();
    });

    it('creates an account with permissions the viewer holds and may grant, never a not-grantable one', async () => {
        granted.add('service_account:manage');
        auth.user.permissions = ['service_account:manage', 'mcp:server:read', 'admin:user:create'];
        render(<ServiceAccounts />);
        fireEvent.click(await screen.findByRole('button', { name: 'Create service account' }));
        await screen.findByLabelText('mcp:server:read');
        // Held but never grantable; grantable but not held: neither is offered.
        expect(screen.queryByLabelText('admin:user:create')).toBeNull();
        expect(screen.queryByLabelText('mcp:server:update')).toBeNull();
        fireEvent.change(screen.getByPlaceholderText('ci-deployer'), { target: { value: 'new-bot' } });
        fireEvent.click(screen.getByLabelText('mcp:server:read'));
        fireEvent.click(screen.getByRole('button', { name: 'Create' }));
        await waitFor(() =>
            expect(client.createServiceAccount).toHaveBeenCalledWith({
                name: 'new-bot',
                description: null,
                permissions: ['mcp:server:read'],
            }),
        );
    });

    it('issues a token, shows it once, and keeps only its prefix afterwards', async () => {
        granted.add('service_account:manage');
        const writeText = vi.fn().mockResolvedValue(undefined);
        Object.defineProperty(navigator, 'clipboard', { value: { writeText }, configurable: true });
        render(<ServiceAccounts />);
        fireEvent.click(await screen.findByText('ci-bot'));
        await screen.findByText('bsa_AbCdEfGh…');
        fireEvent.click(screen.getByRole('button', { name: 'Issue token' }));
        fireEvent.change(screen.getByPlaceholderText('What the token is for'), { target: { value: 'deploy' } });
        fireEvent.change(screen.getByLabelText('Expires in (days)'), { target: { value: '30' } });
        fireEvent.click(screen.getByRole('button', { name: 'Issue' }));
        await waitFor(() =>
            expect(client.issueServiceAccountToken).toHaveBeenCalledWith('sa-1', { name: 'deploy', expires_in_days: 30 }),
        );
        expect(await screen.findByText(SECRET)).toBeInTheDocument();
        fireEvent.click(screen.getByRole('button', { name: 'Copy token' }));
        expect(writeText).toHaveBeenCalledWith(SECRET);
        fireEvent.click(screen.getByRole('button', { name: "I've saved it" }));
        expect(screen.queryByText(SECRET)).toBeNull();
    });

    it('revokes a token, deactivates and deletes an account', async () => {
        granted.add('service_account:manage');
        render(<ServiceAccounts />);
        fireEvent.click(await screen.findByText('ci-bot'));
        const token = (await screen.findByText('bsa_AbCdEfGh…')).closest('tr') as HTMLElement;
        fireEvent.click(within(token).getByRole('button', { name: 'Revoke' }));
        await waitFor(() => expect(client.revokeServiceAccountToken).toHaveBeenCalledWith('sa-1', 'tok-1'));

        // The account's buttons stay disabled while the previous request is in flight.
        await waitFor(() => expect(screen.getByRole('button', { name: 'Deactivate' })).toBeEnabled());
        fireEvent.click(screen.getByRole('button', { name: 'Deactivate' }));
        await waitFor(() => expect(client.updateServiceAccount).toHaveBeenCalledWith('sa-1', { is_active: false }));

        fireEvent.click(screen.getByTitle('Delete'));
        await waitFor(() => expect(client.deleteServiceAccount).toHaveBeenCalledWith('sa-1'));
    });

    it("shows a refusal in the control plane's words", async () => {
        granted.add('service_account:manage');
        auth.user.permissions = ['service_account:manage', 'mcp:server:read'];
        client.createServiceAccount.mockRejectedValue(new Error('You can grant only permissions you hold.'));
        render(<ServiceAccounts />);
        fireEvent.click(await screen.findByRole('button', { name: 'Create service account' }));
        fireEvent.change(screen.getByPlaceholderText('ci-deployer'), { target: { value: 'new-bot' } });
        fireEvent.click(await screen.findByLabelText('mcp:server:read'));
        fireEvent.click(screen.getByRole('button', { name: 'Create' }));
        expect(await screen.findByText('You can grant only permissions you hold.')).toBeInTheDocument();
    });
});
