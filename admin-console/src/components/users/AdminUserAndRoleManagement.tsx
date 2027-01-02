/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState } from 'react';
import { Users, Shield, Activity, Bot } from 'lucide-react';
import AdminUserManagement from './AdminUserManagement';
import RoleManagement from './RoleManagement';
import TenantAdminSessions from './TenantAdminSessions';
import ServiceAccounts, { SERVICE_ACCOUNT_READ } from './ServiceAccounts';
import { ADMIN_USER_READ, ROLES_READ } from './administrationRead';
import { useAuth } from '../../hooks/useAuth';

interface AdminUserAndRoleManagementProps {
    currentUser?: any;
}

/**
 * Manage the tenant's admin user list and role definitions.
 *
 * Scope contract: everything rendered here manipulates OTHER admin
 * users / role configurations — it is not the logged-in admin's own
 * settings. Self-scoped settings (profile, MFA, password change)
 * live in `TenantAdminProfile`, a sibling tab under User Management.
 * The split is intentional: a "Security" tab next to "Admin Users"
 * would conflate "manage other admins" with "my own 2FA".
 *
 * Service accounts (automation's principal for the admin API) are here too,
 * for a viewer who holds `service_account:read`.
 */
const AdminUserAndRoleManagement: React.FC<AdminUserAndRoleManagementProps> = ({ currentUser }) => {
    const { hasPermission } = useAuth();
    const canSeeAdministrators = hasPermission(ADMIN_USER_READ);
    const canSeeRoles = hasPermission(ROLES_READ);
    const canSeeServiceAccounts = hasPermission(SERVICE_ACCOUNT_READ);
    // The first that the viewer may read is open.
    const [activeSubTab, setActiveSubTab] = useState<'users' | 'roles' | 'sessions' | 'service-accounts'>(
        canSeeAdministrators ? 'users' : canSeeRoles ? 'roles' : 'service-accounts',
    );

    const tabButtonCls = (active: boolean) =>
        `flex items-center space-x-2 px-4 py-3 border-b-2 transition-colors ${
            active
                ? 'border-primary-500 text-primary-600 bg-primary-50'
                : 'border-transparent text-secondary hover:text-default hover:bg-surface-alt'
        }`;

    return (
        <div className="h-full app-column">
            {/* Sub-tabs Navigation */}
            <div className="flex border-b border-default bg-surface px-6">
                {canSeeAdministrators && (
                    <button
                        onClick={() => setActiveSubTab('users')}
                        className={tabButtonCls(activeSubTab === 'users')}
                    >
                        <Users className="w-4 h-4" />
                        <span className="font-medium">Admin Users</span>
                    </button>
                )}
                {canSeeRoles && (
                    <button
                        onClick={() => setActiveSubTab('roles')}
                        className={tabButtonCls(activeSubTab === 'roles')}
                    >
                        <Shield className="w-4 h-4" />
                        <span className="font-medium">Roles & Permissions</span>
                    </button>
                )}
                {canSeeAdministrators && (
                    <button
                        onClick={() => setActiveSubTab('sessions')}
                        className={tabButtonCls(activeSubTab === 'sessions')}
                    >
                        <Activity className="w-4 h-4" />
                        <span className="font-medium">Tenant Admin Sessions</span>
                    </button>
                )}
                {canSeeServiceAccounts && (
                    <button
                        onClick={() => setActiveSubTab('service-accounts')}
                        className={tabButtonCls(activeSubTab === 'service-accounts')}
                    >
                        <Bot className="w-4 h-4" />
                        <span className="font-medium">Service Accounts</span>
                    </button>
                )}
            </div>

            {/* Sub-tab Content */}
            <div className="scroll-region">
                {activeSubTab === 'users' && <AdminUserManagement currentUser={currentUser} />}
                {activeSubTab === 'roles' && <RoleManagement />}
                {activeSubTab === 'sessions' && <TenantAdminSessions />}
                {activeSubTab === 'service-accounts' && canSeeServiceAccounts && <ServiceAccounts />}
            </div>
        </div>
    );
};

export default AdminUserAndRoleManagement;
