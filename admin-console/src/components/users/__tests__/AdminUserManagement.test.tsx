/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Who administers this tenant. The screen's sharp edges are the tenant the new
 * admin lands in (the server 403s a tenant admin naming any tenant but their
 * own), the password checks before anything is sent, and the delete
 * confirmation. An administrator with failed sign-ins is shown with how many,
 * and a viewer who may update administrators (and nobody else) can clear
 * them, which lifts the proof of work at its next sign-in. There is no lock.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';

const client = {
    fetchTenantAdminUsers: vi.fn(),
    fetchRoles: vi.fn(),
    createTenantAdminUser: vi.fn(),
    updateTenantAdminUser: vi.fn(),
    assignRoleToAdmin: vi.fn(),
    deleteTenantAdminUser: vi.fn(),
    clearTenantAdminFailedSignIns: vi.fn(),
};
const gateway = { gatewayClient: client, isAuthenticated: true };
/** What the signed-in administrator may do. Clearing failed sign-ins needs `admin:user:update`, as the control plane's route does. */
const granted = new Set<string>();
const auth: {
    user: { tenant_id?: string; admin_type?: string; id?: string } | null;
    hasPermission: (permission: string) => boolean;
} = {
    user: { tenant_id: 'acme', admin_type: 'tenant' },
    hasPermission: (permission) => granted.has(permission),
};
const confirm = vi.fn();

vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => gateway }));
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => auth }));
vi.mock('../../common/ConfirmationDialog', () => ({ useConfirm: () => confirm }));

import { SlotProvider } from '../../../app/SlotProvider';
import type { AdminInvitationsSlotItem } from '../../../app/slots';
import AdminUserManagement from '../AdminUserManagement';

const ALICE = {
    id: 'u-1',
    username: 'alice',
    email: 'alice@acme.test',
    full_name: 'Alice A',
    tenant_id: 'acme',
    role_id: 'r-admin',
    role_name: 'Tenant Admin',
    permissions: ['a:b', 'c:d'],
    is_active: true,
    failed_sign_ins: 0,
    totp_enabled: false,
    last_login: null,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: null,
};
const BOB = {
    ...ALICE,
    id: 'u-2',
    username: 'bob',
    email: 'bob@acme.test',
    full_name: null,
    is_active: false,
    failed_sign_ins: 6,
    last_login: '2026-06-01T10:00:00Z',
};
const ROLES = [
    { id: 'r-admin', name: 'Tenant Admin', is_system: true, for_administrators: true, permission_count: 40 },
    { id: 'r-view', name: 'Viewer', is_system: false, for_administrators: true, permission_count: 3 },
    { id: 'r-user', name: 'Tenant User', is_system: true, for_administrators: false, permission_count: 2 },
];

const click = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));
const fill = (placeholder: string, value: string) =>
    fireEvent.change(screen.getByPlaceholderText(placeholder), { target: { value } });
const row = (name: string) => screen.getByText(name).closest('tr') as HTMLElement;
const inRow = (name: string, title: string) => within(row(name)).getByTitle(title);

async function renderLoaded() {
    render(<AdminUserManagement />);
    await screen.findByText('alice');
}

function fillCreateForm() {
    fill('Enter username', 'carol');
    fill('Enter email', 'carol@acme.test');
    fill('Enter password', 'correct-horse');
    fill('Confirm password', 'correct-horse');
}

/** The modal's own submit, not the page button of the same family. */
const createButton = () => screen.getByRole('button', { name: 'Create User' });

describe('AdminUserManagement', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        vi.spyOn(console, 'log').mockImplementation(() => {});
        vi.spyOn(console, 'error').mockImplementation(() => {});
        auth.user = { tenant_id: 'acme', admin_type: 'tenant' };
        granted.clear();
        granted.add('admin:user:update');
        confirm.mockResolvedValue(true);
        client.fetchTenantAdminUsers.mockResolvedValue({ admins: [ALICE, BOB] });
        client.fetchRoles.mockResolvedValue({ roles: ROLES });
        client.createTenantAdminUser.mockResolvedValue({});
        client.updateTenantAdminUser.mockResolvedValue({});
        client.assignRoleToAdmin.mockResolvedValue({});
        client.deleteTenantAdminUser.mockResolvedValue({});
        client.clearTenantAdminFailedSignIns.mockResolvedValue({ ...BOB, failed_sign_ins: 0 });
    });

    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
    });

    describe('listing', () => {
        it('shows each admin\'s role and state', async () => {
            await renderLoaded();

            expect(within(row('alice')).getByText('Tenant Admin')).toBeInTheDocument();
            expect(within(row('alice')).getByText('(2 perms)')).toBeInTheDocument();
            expect(within(row('alice')).getByText('Active')).toBeInTheDocument();
            expect(within(row('alice')).getByText('Never')).toBeInTheDocument();
            expect(within(row('bob')).getByText('Inactive')).toBeInTheDocument();
            expect(within(row('bob')).getByText('6 failed sign-ins')).toBeInTheDocument();
            expect(screen.queryByText('Locked')).not.toBeInTheDocument();
        });

        it('shows why the list could not load', async () => {
            client.fetchRoles.mockRejectedValue(new Error('no permission'));
            render(<AdminUserManagement />);

            expect(await screen.findByText('no permission')).toBeInTheDocument();
            expect(screen.getByText(/No admin users found/)).toBeInTheDocument();
        });
    });

    describe('where administrators are invited', () => {
        const item = (here: boolean): AdminInvitationsSlotItem => ({
            id: 'x',
            isHere: () => here,
            Button: ({ onOpen }) => <button onClick={onOpen}>Invite</button>,
            PasswordButton: ({ user, onOpen }) => <button onClick={onOpen}>{`link for ${user.username}`}</button>,
            Panel: ({ inviting, onClose, roles, passwordOf, onPasswordClosed }) => (passwordOf ? <button onClick={onPasswordClosed}>{`asked for ${passwordOf.username}`}</button> : inviting ? <button onClick={onClose}>{`form with ${roles.length} roles`}</button> : <p>no form</p>),
        });
        const renderWith = async (here: boolean) => {
            render(<SlotProvider slots={{ 'admin-users.invitations': [item(here)] }}><AdminUserManagement /></SlotProvider>);
            await screen.findByText('alice');
        };

        it('has their button and form in place of its own, and nowhere a password', async () => {
            await renderWith(true);
            expect(screen.queryByRole('button', { name: 'Create Admin User' })).not.toBeInTheDocument();
            expect(screen.getByText('no form')).toBeInTheDocument();
            click('Invite');
            fireEvent.click(screen.getByText(`form with ${ROLES.length} roles`));
            expect(screen.getByText('no form')).toBeInTheDocument();
            expect(document.querySelector('input[type="password"]')).toBeNull();
        });

        it('has a link for a new password on every row, and the panel is told whose', async () => {
            await renderWith(true);
            click('link for bob');
            click('asked for bob');
            expect(screen.getByText('no form')).toBeInTheDocument();
        });

        it('is as ever where nobody is invited', async () => {
            await renderWith(false);
            expect(screen.queryByRole('button', { name: /link for/ })).not.toBeInTheDocument();
            expect(screen.queryByText('no form')).not.toBeInTheDocument();
            click('Create Admin User');
            expect(document.querySelectorAll('input[type="password"]')).toHaveLength(2);
        });
    });

    describe('creating', () => {
        it('creates the admin in the caller\'s own tenant, with the fields entered', async () => {
            await renderLoaded();
            click('Create Admin User');
            fillCreateForm();
            fill('Enter full name (optional)', 'Carol C');
            fireEvent.change(screen.getByRole('combobox'), { target: { value: 'r-view' } });

            fireEvent.click(createButton());

            await waitFor(() =>
                expect(client.createTenantAdminUser).toHaveBeenCalledWith({
                    tenant_id: 'acme',
                    username: 'carol',
                    email: 'carol@acme.test',
                    password: 'correct-horse',
                    full_name: 'Carol C',
                    role_id: 'r-view',
                }),
            );
            await waitFor(() => expect(screen.queryByText('Confirm Password *')).not.toBeInTheDocument());
            expect(client.fetchTenantAdminUsers).toHaveBeenCalledTimes(2);
        });

        it('leaves the role out when none is picked, so the server applies its default', async () => {
            await renderLoaded();
            click('Create Admin User');
            fillCreateForm();

            fireEvent.click(createButton());

            await waitFor(() => expect(client.createTenantAdminUser).toHaveBeenCalledTimes(1));
            const body = client.createTenantAdminUser.mock.calls[0][0] as Record<string, unknown>;
            expect(body).not.toHaveProperty('role_id');
            expect(body.full_name).toBeUndefined();
        });

        it('does not send the new admin of an administrator of no tenant to the default tenant', async () => {
            // There is no fallback to `default` for a system administrator.
            // (The screen is opened from Users, which a system
            // administrator does not have.)
            auth.user = { admin_type: 'system' };
            await renderLoaded();
            click('Create Admin User');
            fillCreateForm();

            fireEvent.click(createButton());

            expect(await screen.findByText(/Could not determine which tenant/)).toBeInTheDocument();
            expect(client.createTenantAdminUser).not.toHaveBeenCalled();
        });

        it('refuses to guess the tenant when the session does not say', async () => {
            auth.user = { admin_type: 'tenant' };
            await renderLoaded();
            click('Create Admin User');
            fillCreateForm();

            fireEvent.click(createButton());

            expect(await screen.findByText(/Could not determine which tenant/)).toBeInTheDocument();
            expect(client.createTenantAdminUser).not.toHaveBeenCalled();
        });

        it.each<[string, { username?: string; email?: string; password?: string; confirm?: string }]>([
            ['a short username', { username: 'ab' }],
            ['a malformed email', { email: 'not-an-email' }],
            ['a short password', { password: 'short', confirm: 'short' }],
            ['a blank password of eight spaces', { password: '        ', confirm: '        ' }],
            ['mismatched passwords', { confirm: 'different-horse' }],
        ])('will not submit with %s', async (_label, over) => {
            await renderLoaded();
            click('Create Admin User');
            fillCreateForm();
            if (over.username) fill('Enter username', over.username);
            if (over.email) fill('Enter email', over.email);
            if (over.password) fill('Enter password', over.password);
            if (over.confirm) fill('Confirm password', over.confirm);

            expect(createButton()).toBeDisabled();
            fireEvent.click(createButton());
            expect(client.createTenantAdminUser).not.toHaveBeenCalled();
        });

        it('says a password of spaces is refused, in the words of the rule', async () => {
            await renderLoaded();
            click('Create Admin User');
            fill('Enter password', '          ');
            fill('Confirm password', '          ');
            expect(screen.getByText('Must be at least 8 characters and not blank')).toHaveClass('text-red-600');
            expect(createButton()).toBeDisabled();
        });

        it('tells the operator what is wrong with the password as they type', async () => {
            await renderLoaded();
            click('Create Admin User');
            expect(screen.getByText('Must be at least 8 characters and not blank')).toBeInTheDocument();

            fill('Enter password', 'short');
            fill('Confirm password', 'other');
            expect(screen.getByText('Must be at least 8 characters and not blank')).toHaveClass('text-red-600');
            expect(screen.getByText('Passwords do not match')).toBeInTheDocument();

            fill('Enter password', 'correct-horse');
            fill('Confirm password', 'correct-horse');
            expect(screen.getAllByText('✓ Passwords match').length).toBeGreaterThan(0);
            expect(screen.queryByText('Passwords do not match')).not.toBeInTheDocument();
        });

        it('reveals the passwords on request', async () => {
            await renderLoaded();
            click('Create Admin User');
            const password = screen.getByPlaceholderText('Enter password');
            const confirmBox = screen.getByPlaceholderText('Confirm password');
            expect(password).toHaveAttribute('type', 'password');

            fireEvent.click(password.parentElement?.querySelector('button') as HTMLButtonElement);
            fireEvent.click(confirmBox.parentElement?.querySelector('button') as HTMLButtonElement);

            expect(password).toHaveAttribute('type', 'text');
            expect(confirmBox).toHaveAttribute('type', 'text');
        });

        it('shows a server refusal and keeps what was typed', async () => {
            client.createTenantAdminUser.mockRejectedValue(new Error('username already taken'));
            await renderLoaded();
            click('Create Admin User');
            fillCreateForm();

            fireEvent.click(createButton());

            expect(await screen.findByText('username already taken')).toBeInTheDocument();
            expect(screen.getByPlaceholderText('Enter username')).toHaveValue('carol');
        });

        it('sends nothing when cancelled', async () => {
            await renderLoaded();
            click('Create Admin User');
            fillCreateForm();

            click('Cancel');

            expect(screen.queryByPlaceholderText('Enter username')).not.toBeInTheDocument();
            expect(client.createTenantAdminUser).not.toHaveBeenCalled();
        });
    });

    describe('editing', () => {
        const modal = () => screen.getByText('Edit Admin User').parentElement as HTMLElement;
        const box = (index: number) => modal().querySelectorAll('input')[index];

        it('sends the edited fields for that admin, and reloads', async () => {
            await renderLoaded();
            fireEvent.click(inRow('alice', 'Edit User'));
            expect(box(0)).toHaveValue('alice@acme.test');

            fireEvent.change(box(0), { target: { value: 'new@acme.test' } });
            fireEvent.change(box(1), { target: { value: 'Alice B' } });
            fireEvent.click(within(modal()).getByRole('checkbox'));
            click('Update User');

            await waitFor(() =>
                expect(client.updateTenantAdminUser).toHaveBeenCalledWith('u-1', {
                    email: 'new@acme.test',
                    full_name: 'Alice B',
                    is_active: false,
                }),
            );
            await waitFor(() => expect(screen.queryByText('Edit Admin User')).not.toBeInTheDocument());
            expect(client.fetchTenantAdminUsers).toHaveBeenCalledTimes(2);
        });

        it('sends a blanked name, so it actually clears', async () => {
            await renderLoaded();
            fireEvent.click(inRow('alice', 'Edit User'));

            fireEvent.change(box(1), { target: { value: '' } });
            click('Update User');

            await waitFor(() =>
                expect(client.updateTenantAdminUser).toHaveBeenCalledWith(
                    'u-1',
                    expect.objectContaining({ full_name: '' }),
                ),
            );
        });

        it('shows a refused update', async () => {
            client.updateTenantAdminUser.mockRejectedValue(new Error('email in use'));
            await renderLoaded();
            fireEvent.click(inRow('alice', 'Edit User'));

            click('Update User');

            expect(await screen.findByText('email in use')).toBeInTheDocument();
        });

        it('sends nothing when cancelled', async () => {
            await renderLoaded();
            fireEvent.click(inRow('bob', 'Edit User'));

            click('Cancel');

            expect(screen.queryByText('Edit Admin User')).not.toBeInTheDocument();
            expect(client.updateTenantAdminUser).not.toHaveBeenCalled();
        });
    });

    describe('changing a role', () => {
        const submitRole = () =>
            within(screen.getByText('Change User Role').parentElement as HTMLElement).getByRole('button', {
                name: 'Change Role',
            });

        it('assigns the chosen role to that admin', async () => {
            await renderLoaded();
            fireEvent.click(inRow('alice', 'Change Role'));
            expect(screen.getByRole('combobox')).toHaveValue('r-admin');
            expect(screen.queryByRole('option', { name: /Tenant User/ })).toBeNull();

            fireEvent.change(screen.getByRole('combobox'), { target: { value: 'r-view' } });
            fireEvent.click(submitRole());

            await waitFor(() =>
                expect(client.assignRoleToAdmin).toHaveBeenCalledWith('u-1', { role_id: 'r-view' }),
            );
            await waitFor(() => expect(screen.queryByText('Change User Role')).not.toBeInTheDocument());
        });

        it('cannot be submitted without a role', async () => {
            await renderLoaded();
            fireEvent.click(inRow('alice', 'Change Role'));

            fireEvent.change(screen.getByRole('combobox'), { target: { value: '' } });

            expect(submitRole()).toBeDisabled();
            click('Cancel');
            expect(client.assignRoleToAdmin).not.toHaveBeenCalled();
        });

        it('shows a refused change', async () => {
            client.assignRoleToAdmin.mockRejectedValue(new Error('role not in tenant'));
            await renderLoaded();
            fireEvent.click(inRow('alice', 'Change Role'));

            fireEvent.click(submitRole());

            expect(await screen.findByText('role not in tenant')).toBeInTheDocument();
        });
    });

    describe('deleting', () => {
        it('deletes only after confirming, naming the admin', async () => {
            await renderLoaded();

            fireEvent.click(inRow('bob', 'Delete User'));

            await waitFor(() => expect(client.deleteTenantAdminUser).toHaveBeenCalledWith('u-2'));
            expect(confirm).toHaveBeenCalledWith(
                expect.objectContaining({ title: 'Delete admin user?', message: expect.stringContaining('"bob"') as string }),
            );
            await waitFor(() => expect(client.fetchTenantAdminUsers).toHaveBeenCalledTimes(2));
        });

        it('does nothing when the operator backs out', async () => {
            confirm.mockResolvedValue(false);
            await renderLoaded();

            fireEvent.click(inRow('bob', 'Delete User'));

            await waitFor(() => expect(confirm).toHaveBeenCalled());
            expect(client.deleteTenantAdminUser).not.toHaveBeenCalled();
        });

        it('shows a refused delete', async () => {
            client.deleteTenantAdminUser.mockRejectedValue(new Error('cannot delete the last admin'));
            await renderLoaded();

            fireEvent.click(inRow('alice', 'Delete User'));

            expect(await screen.findByText('cannot delete the last admin')).toBeInTheDocument();
        });
    });

    describe('clearing failed sign-ins', () => {
        const clear = (name: string) => within(row(name)).queryByTitle('Clear failed sign-ins');

        it('is offered on an admin with failed sign-ins, and on no other', async () => {
            await renderLoaded();

            expect(clear('bob')).toBeInTheDocument();
            expect(within(row('alice')).queryByText(/failed sign-in/)).not.toBeInTheDocument();
            expect(clear('alice')).not.toBeInTheDocument();
            expect(screen.queryByTitle('Unlock User')).not.toBeInTheDocument();
        });

        it.each<[string, string[]]>([
            ['no permission at all', []],
            ['every admin-user permission but update', ['admin:user:read', 'admin:user:create', 'admin:user:delete']],
        ])('is not offered to a viewer with %s; the count still shows', async (_label, permissions) => {
            granted.clear();
            permissions.forEach((permission) => granted.add(permission));
            await renderLoaded();

            expect(within(row('bob')).getByText('6 failed sign-ins')).toBeInTheDocument();
            expect(clear('bob')).not.toBeInTheDocument();
        });

        it('clears only after confirming, naming the admin; reloads the list and says so', async () => {
            await renderLoaded();
            client.fetchTenantAdminUsers.mockResolvedValue({ admins: [ALICE, { ...BOB, failed_sign_ins: 0 }] });

            fireEvent.click(clear('bob') as HTMLElement);

            await waitFor(() => expect(client.clearTenantAdminFailedSignIns).toHaveBeenCalledWith('u-2'));
            expect(client.clearTenantAdminFailedSignIns).toHaveBeenCalledTimes(1);
            expect(confirm).toHaveBeenCalledWith(
                expect.objectContaining({
                    title: 'Clear failed sign-ins?',
                    message: expect.stringContaining('"bob"') as string,
                    confirmLabel: 'Clear',
                }),
            );
            expect(await screen.findByText('The failed sign-ins of "bob" are cleared.')).toBeInTheDocument();
            expect(client.fetchTenantAdminUsers).toHaveBeenCalledTimes(2);
            expect(within(row('bob')).queryByText(/failed sign-in/)).not.toBeInTheDocument();
            expect(clear('bob')).not.toBeInTheDocument();
        });

        it('does nothing when the operator backs out', async () => {
            confirm.mockResolvedValue(false);
            await renderLoaded();

            fireEvent.click(clear('bob') as HTMLElement);

            await waitFor(() => expect(confirm).toHaveBeenCalled());
            expect(client.clearTenantAdminFailedSignIns).not.toHaveBeenCalled();
            expect(client.fetchTenantAdminUsers).toHaveBeenCalledTimes(1);
        });

        it('shows a refused clear, and the count stays', async () => {
            client.clearTenantAdminFailedSignIns.mockRejectedValue(new Error('Cannot act on an administrator of another tenant'));
            await renderLoaded();

            fireEvent.click(clear('bob') as HTMLElement);

            expect(await screen.findByText('Cannot act on an administrator of another tenant')).toBeInTheDocument();
            expect(screen.queryByText(/are cleared/)).not.toBeInTheDocument();
            expect(within(row('bob')).getByText('6 failed sign-ins')).toBeInTheDocument();
        });

        it('a later action clears the report', async () => {
            await renderLoaded();
            fireEvent.click(clear('bob') as HTMLElement);
            await screen.findByText('The failed sign-ins of "bob" are cleared.');

            fireEvent.click(inRow('alice', 'Delete User'));

            await waitFor(() => expect(client.deleteTenantAdminUser).toHaveBeenCalledWith('u-1'));
            await waitFor(() => expect(screen.queryByText(/are cleared/)).not.toBeInTheDocument());
        });
    });

    describe('one\'s own row', () => {
        it('offers neither reactivating nor an Active switch on one\'s own account', async () => {
            auth.user = { tenant_id: 'acme', admin_type: 'tenant', id: 'u-2' };
            await renderLoaded();

            expect(within(row('bob')).queryByTitle('Reactivate')).not.toBeInTheDocument();
            fireEvent.click(inRow('bob', 'Edit User'));
            expect(screen.queryByText('Active', { selector: 'span.text-sm' })).not.toBeInTheDocument();
        });

        it('an edit sends `is_active` only when it changed', async () => {
            await renderLoaded();
            fireEvent.click(inRow('alice', 'Edit User'));
            click('Update User');

            await waitFor(() => expect(client.updateTenantAdminUser).toHaveBeenCalled());
            expect(client.updateTenantAdminUser.mock.calls[0][1]).not.toHaveProperty('is_active');
        });
    });
});
