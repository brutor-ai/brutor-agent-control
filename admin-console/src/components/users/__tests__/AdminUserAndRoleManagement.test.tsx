/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Admin Users & Roles shell: each tab reaches its own screen, and the signed-in
 * admin reaches the user list, which uses it to guard self-edits. Panels are
 * stubbed because each has its own tests. Service Accounts is there for a
 * viewer who holds `service_account:read`, and for nobody else.
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, cleanup } from '@testing-library/react';

vi.mock('../AdminUserManagement', () => ({
    default: ({ currentUser }: { currentUser?: { username: string } }) => (
        <div>panel: admins for {currentUser?.username ?? 'nobody'}</div>
    ),
}));
vi.mock('../RoleManagement', () => ({ default: () => <div>panel: roles</div> }));
vi.mock('../TenantAdminSessions', () => ({ default: () => <div>panel: sessions</div> }));
vi.mock('../ServiceAccounts', () => ({
    default: () => <div>panel: service accounts</div>,
    SERVICE_ACCOUNT_READ: 'service_account:read',
}));
const READS_ADMINISTRATORS = ['admin:user:read', 'roles:read'];
const granted = new Set(READS_ADMINISTRATORS);
vi.mock('../../../hooks/useAuth', () => ({ useAuth: () => ({ hasPermission: (p: string) => granted.has(p) }) }));

import AdminUserAndRoleManagement from '../AdminUserAndRoleManagement';

describe('AdminUserAndRoleManagement', () => {
    afterEach(() => {
        cleanup();
        granted.clear();
        READS_ADMINISTRATORS.forEach((permission) => granted.add(permission));
    });

    it.each([
        ['roles:read', ['Roles & Permissions'], 'panel: roles'],
        ['service_account:read', ['Service Accounts'], 'panel: service accounts'],
        ['admin:user:read', ['Admin Users', 'Tenant Admin Sessions'], 'panel: admins for nobody'],
    ])('has only the tabs of a role that holds %s, and opens on the first', (permission, tabs, panel) => {
        granted.clear();
        granted.add(permission);
        render(<AdminUserAndRoleManagement />);
        expect(screen.getAllByRole('button').map((tab) => tab.textContent)).toEqual(tabs);
        expect(screen.getByText(panel)).toBeInTheDocument();
    });

    it('opens on admin users and passes the signed-in admin through', () => {
        render(<AdminUserAndRoleManagement currentUser={{ username: 'ada' }} />);
        expect(screen.getByText('panel: admins for ada')).toBeInTheDocument();
    });

    it.each([
        ['Roles & Permissions', 'panel: roles'],
        ['Tenant Admin Sessions', 'panel: sessions'],
    ])('%s shows only its own panel', (tab, panel) => {
        render(<AdminUserAndRoleManagement />);
        fireEvent.click(screen.getByRole('button', { name: tab }));

        expect(screen.getByText(panel)).toBeInTheDocument();
        expect(screen.queryByText('panel: admins for nobody')).not.toBeInTheDocument();
    });

    it('comes back to admin users', () => {
        render(<AdminUserAndRoleManagement />);
        fireEvent.click(screen.getByRole('button', { name: 'Roles & Permissions' }));
        fireEvent.click(screen.getByRole('button', { name: 'Admin Users' }));
        expect(screen.getByText('panel: admins for nobody')).toBeInTheDocument();
    });

    it('Service Accounts: for a viewer who may read them, and nobody else', () => {
        render(<AdminUserAndRoleManagement />);
        expect(screen.queryByRole('button', { name: 'Service Accounts' })).toBeNull();
        cleanup();

        granted.add('service_account:read');
        render(<AdminUserAndRoleManagement />);
        fireEvent.click(screen.getByRole('button', { name: 'Service Accounts' }));
        expect(screen.getByText('panel: service accounts')).toBeInTheDocument();
    });
});
