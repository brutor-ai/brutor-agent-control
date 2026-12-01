/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * An administrator who lost the second factor, and one who was deactivated,
 * get back in through another administrator.
 *
 * - "Reset 2FA" is offered for an administrator with 2FA (never for oneself)
 *   to a viewer who holds `admin:mfa:reset`, and asks for a reason.
 * - The pending resets are listed with Approve and Cancel; the control
 *   plane's refusals (dual control, ...) are shown in its words.
 * - "Reactivate" is offered for a deactivated administrator to a viewer who
 *   may update administrators, and sends `is_active: true`.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';

import { GatewayAPIError } from '../../../lib/gatewayApi/base';

const client = {
    fetchTenantAdminUsers: vi.fn(),
    fetchRoles: vi.fn(),
    createTenantAdminUser: vi.fn(),
    updateTenantAdminUser: vi.fn(),
    assignRoleToAdmin: vi.fn(),
    deleteTenantAdminUser: vi.fn(),
    clearTenantAdminFailedSignIns: vi.fn(),
    listMfaResets: vi.fn(),
    requestMfaReset: vi.fn(),
    approveMfaReset: vi.fn(),
    cancelMfaReset: vi.fn(),
};
const gateway = { gatewayClient: client, isAuthenticated: true };
const granted = new Set<string>();
const auth = {
    user: { id: 'me', tenant_id: 'acme', admin_type: 'tenant' },
    hasPermission: (permission: string) => granted.has(permission),
};
const confirm = vi.fn();

vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => gateway }));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => auth }));
vi.mock('../../common/ConfirmationDialog', () => ({ useConfirm: () => confirm }));

import AdminUserManagement from '../AdminUserManagement';

const base = {
    email: 'x@acme.test',
    full_name: null,
    tenant_id: 'acme',
    role_id: 'r-admin',
    role_name: 'Tenant Admin',
    permissions: [],
    is_active: true,
    failed_sign_ins: 0,
    last_login: null,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: null,
};
const ME = { ...base, id: 'me', username: 'me', totp_enabled: true };
const CAROL = { ...base, id: 'u-3', username: 'carol', totp_enabled: true };
const DAN = { ...base, id: 'u-4', username: 'dan', totp_enabled: false, is_active: false };
const PENDING = {
    id: 'reset-1',
    admin_type: 'tenant',
    target_admin_id: 'u-3',
    target_username: 'carol',
    tenant_id: 'acme',
    reason: 'Lost phone; checked on a call.',
    via: 'api',
    status: 'pending',
    requested_by: 'alice',
    requested_by_id: 'u-1',
    requested_at: '2026-11-20T10:00:00Z',
    expires_at: '2026-11-21T10:00:00Z',
    approved_by: null,
    completed_at: null,
    cancelled_by: null,
    cancelled_at: null,
};

const row = (name: string) => screen.getByText(name, { selector: 'div' }).closest('tr') as HTMLElement;

describe('AdminUserManagement: second factors and reactivation', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        vi.spyOn(console, 'error').mockImplementation(() => {});
        granted.clear();
        confirm.mockResolvedValue(true);
        client.fetchTenantAdminUsers.mockResolvedValue({ admins: [ME, CAROL, DAN] });
        client.fetchRoles.mockResolvedValue({ roles: [] });
        client.listMfaResets.mockResolvedValue({ resets: [] });
        client.requestMfaReset.mockResolvedValue({ ...PENDING });
        client.approveMfaReset.mockResolvedValue({ ...PENDING, status: 'completed' });
        client.cancelMfaReset.mockResolvedValue({ ...PENDING, status: 'cancelled' });
        client.updateTenantAdminUser.mockResolvedValue({});
    });

    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
    });

    it('offers no reset without the permission, and asks for no list of resets', async () => {
        render(<AdminUserManagement />);
        await screen.findByText('carol');
        expect(within(row('carol')).queryByTitle('Reset 2FA')).toBeNull();
        expect(client.listMfaResets).not.toHaveBeenCalled();
    });

    it('offers a reset for an administrator with 2FA, never for oneself, and sends the reason', async () => {
        granted.add('admin:mfa:reset');
        render(<AdminUserManagement />);
        await screen.findByText('carol');
        expect(within(row('me')).queryByTitle('Reset 2FA')).toBeNull();
        expect(within(row('dan')).queryByTitle('Reset 2FA')).toBeNull();
        fireEvent.click(within(row('carol')).getByTitle('Reset 2FA'));
        const submit = screen.getByRole('button', { name: 'Request reset' });
        expect(submit).toBeDisabled();
        fireEvent.change(screen.getByPlaceholderText(/Why/), { target: { value: 'Lost phone; checked on a call.' } });
        fireEvent.click(submit);
        await waitFor(() =>
            expect(client.requestMfaReset).toHaveBeenCalledWith({
                admin_type: 'tenant',
                admin_id: 'u-3',
                reason: 'Lost phone; checked on a call.',
            }),
        );
        expect(await screen.findByText(/waits for a second administrator/)).toBeInTheDocument();
    });

    it('lists pending resets and approves one; a refusal is shown in the control plane\'s words', async () => {
        granted.add('admin:mfa:reset');
        client.listMfaResets.mockResolvedValue({ resets: [PENDING] });
        client.approveMfaReset.mockRejectedValueOnce(
            new GatewayAPIError('A second administrator approves a reset.', 403, undefined, {
                detail: { code: 'mfa_reset_dual_control', message: 'A second administrator approves a reset.' },
            }),
        );
        render(<AdminUserManagement />);
        const pending = await screen.findByTestId('mfa-reset-reset-1');
        expect(within(pending).getByText(/alice/)).toBeInTheDocument();
        fireEvent.click(within(pending).getByRole('button', { name: 'Approve' }));
        expect(await screen.findByText('A second administrator approves a reset.')).toBeInTheDocument();
        fireEvent.click(within(pending).getByRole('button', { name: 'Approve' }));
        await waitFor(() => expect(client.approveMfaReset).toHaveBeenCalledTimes(2));
        expect(await screen.findByText(/second factor of "carol" is reset/)).toBeInTheDocument();
    });

    it('cancels a pending reset', async () => {
        granted.add('admin:mfa:reset');
        client.listMfaResets.mockResolvedValue({ resets: [PENDING] });
        render(<AdminUserManagement />);
        const pending = await screen.findByTestId('mfa-reset-reset-1');
        fireEvent.click(within(pending).getByRole('button', { name: 'Cancel' }));
        await waitFor(() => expect(client.cancelMfaReset).toHaveBeenCalledWith('reset-1'));
    });

    it('reactivates a deactivated administrator for a viewer who may update administrators', async () => {
        render(<AdminUserManagement />);
        await screen.findByText('dan');
        expect(within(row('dan')).queryByTitle('Reactivate')).toBeNull();
        cleanup();

        granted.add('admin:user:update');
        render(<AdminUserManagement />);
        await screen.findByText('dan');
        expect(within(row('carol')).queryByTitle('Reactivate')).toBeNull();
        fireEvent.click(within(row('dan')).getByTitle('Reactivate'));
        await waitFor(() => expect(client.updateTenantAdminUser).toHaveBeenCalledWith('u-4', { is_active: true }));
    });
});
