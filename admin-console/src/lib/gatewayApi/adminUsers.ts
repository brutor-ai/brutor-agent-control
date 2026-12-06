/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Roles and the administrators of the tenant; resets of an administrator's
 * second factor; service accounts and their admin API tokens.
 *
 * A module of the Admin Console's API client. Its methods are
 * installed on `GatewayApiClient` by the module registry (./modules.ts);
 * call them on the client, not on this class.
 */

import type { ApiBodyExactly, ApiQuery, ApiResponse } from '../api/controlPlaneTypes';
import { GatewayApiBase } from './base';
import { everyPage } from '../paging';

/** The largest page the reset list answers. */
export const MFA_RESETS_PAGE_MAX = 500;
/** The largest page the service account and token lists answer. */
export const SERVICE_ACCOUNTS_PAGE_MAX = 500;

/** A session of a tenant administrator, as the list of sessions answers it. */
export interface TenantAdminSession {
    id: string;
    tenant_id: string;
    admin_id: string;
    admin_username: string | null;
    admin_email: string | null;
    ip_address: string | null;
    user_agent: string | null;
    risk_score: number;
    created_at: string | null;
    last_activity: string | null;
    expires_at: string | null;
    is_active: boolean;
    is_expired: boolean;
    deactivation_reason: string | null;
    /** The session this request was made with. */
    is_current: boolean;
    /** The session's kind: `console` (the console's, or a script's), `cli` (the Brutor CLI's). */
    kind: string;
    /** The permissions the session may use; null: every one the person holds. */
    scope: string[] | null;
    /** Self-reported at sign-in: the client's label and the machine's name. */
    client: string | null;
    host_label: string | null;
    /** A CLI session: when it ends unless a request comes first. */
    idle_expires_at: string | null;
}

/** One page of the sessions of a tenant's administrators, with the `total` matching. */
export interface TenantAdminSessionList {
    sessions: TenantAdminSession[];
    total: number;
    limit: number;
    offset: number;
    /** The caller's own session, whichever page it is on. */
    current_session_id: string | null;
}

/**
 * A reset of an administrator's second factor. A tenant administrator's
 * reset is pending until a second administrator approves it (dual control);
 * a system administrator's request completes at once. Every step takes
 * `admin:mfa:reset`.
 */
export type MfaReset = ApiResponse<'/v1/admin/mfa-resets', 'post'>;

/**
 * Service accounts: automation's own principal for the admin API. An account
 * holds permissions its creator holds, never one of the list answer's
 * `not_grantable`; a token is shown once, expires within a year and may
 * narrow the account's permissions.
 */
export type ServiceAccountList = ApiResponse<'/v1/admin/service-accounts', 'get'>;
export type ServiceAccountTokenPage = ApiResponse<'/v1/admin/service-accounts/{account_id}/tokens', 'get'>;
export type ServiceAccountTokenInfo = ServiceAccountTokenPage['tokens'][number];
/** An account with every one of its tokens (the route pages them; the client reads them whole). */
export type ServiceAccountDetail = ApiResponse<'/v1/admin/service-accounts/{account_id}', 'get'> & {
    tokens: ServiceAccountTokenInfo[];
};
export type IssuedServiceAccountToken = ApiResponse<'/v1/admin/service-accounts/{account_id}/tokens', 'post'>;

export class AdminUsersApi extends GatewayApiBase {

    // =============================================================================
    // Role Management Operations
    // =============================================================================

    /**
     * List all roles for current tenant
     */
    async fetchRoles(): Promise<ApiResponse<'/v1/admin/users/roles', 'get'>> {
        try {
            return await this.request('/v1/admin/users/roles');
        } catch (error) {
            this.errorReporter(error, {
                operation: 'fetch_roles',
                resource: 'roles'
            });
            throw error;
        }
    }

    /**
     * Get detailed information about a specific role
     */
    async fetchRoleById(roleId: string): Promise<ApiResponse<'/v1/admin/users/roles/{role_id}', 'get'>> {
        try {
            return await this.request(`/v1/admin/users/roles/${roleId}`);
        } catch (error) {
            this.errorReporter(error, {
                operation: 'fetch_role',
                resource: 'role',
                roleId
            });
            throw error;
        }
    }

    /**
     * Create a new custom role
     */
    async createRole<Sent>(data: ApiBodyExactly<'/v1/admin/users/roles', 'post', Sent>): Promise<ApiResponse<'/v1/admin/users/roles', 'post'>> {
        try {
            return await this.request('/v1/admin/users/roles', {
                method: 'POST',
                body: JSON.stringify(data)
            });
        } catch (error) {
            this.errorReporter(error, {
                operation: 'create_role',
                resource: 'role',
                roleName: data.name
            });
            throw error;
        }
    }

    /**
     * Update an existing custom role
     */
    async updateRole<Sent>(roleId: string, data: ApiBodyExactly<'/v1/admin/users/roles/{role_id}', 'patch', Sent>): Promise<ApiResponse<'/v1/admin/users/roles/{role_id}', 'patch'>> {
        try {
            return await this.request(`/v1/admin/users/roles/${roleId}`, {
                method: 'PATCH',
                body: JSON.stringify(data)
            });
        } catch (error) {
            this.errorReporter(error, {
                operation: 'update_role',
                resource: 'role',
                roleId
            });
            throw error;
        }
    }

    /**
     * Delete a custom role
     */
    async deleteRole(roleId: string): Promise<any> {
        try {
            return await this.request(`/v1/admin/users/roles/${roleId}`, {
                method: 'DELETE'
            });
        } catch (error) {
            this.errorReporter(error, {
                operation: 'delete_role',
                resource: 'role',
                roleId
            });
            throw error;
        }
    }

    /**
     * Assign a role to an admin user
     */
    async assignRoleToAdmin<Sent>(adminId: string, data: ApiBodyExactly<'/v1/admin/users/tenant/{admin_id}/role', 'patch', Sent>): Promise<ApiResponse<'/v1/admin/users/tenant/{admin_id}/role', 'patch'>> {
        try {
            return await this.request(`/v1/admin/users/tenant/${adminId}/role`, {
                method: 'PATCH',
                body: JSON.stringify(data)
            });
        } catch (error) {
            this.errorReporter(error, {
                operation: 'assign_role',
                resource: 'admin',
                adminId,
                roleId: data.role_id
            });
            throw error;
        }
    }

    /**
     * List all available permissions
     */
    async fetchPermissions(): Promise<ApiResponse<'/v1/admin/users/permissions', 'get'>> {
        try {
            return await this.request('/v1/admin/users/permissions');
        } catch (error) {
            this.errorReporter(error, {
                operation: 'fetch_permissions',
                resource: 'permissions'
            });
            throw error;
        }
    }

    // =============================================================================
    // Admin User Management Operations
    // =============================================================================

    /**
     * Fetch all tenant admin users
     * Returns admins with role_id and role_name
     */
    async fetchTenantAdminUsers(): Promise<any> {
        try {
            return await this.request('/v1/admin/users/tenant');
        } catch (error) {
            this.errorReporter(error, {
                operation: 'fetch_admin_users',
                resource: 'admins'
            });
            throw error;
        }
    }

    /**
     * Fetch a specific admin user by ID
     */
    async fetchAdminUserById(adminId: string): Promise<ApiResponse<'/v1/admin/users/tenant/{admin_id}', 'get'>> {
        try {
            return await this.request(`/v1/admin/users/tenant/${adminId}`);
        } catch (error) {
            this.errorReporter(error, {
                operation: 'fetch_admin_user',
                resource: 'admin',
                adminId
            });
            throw error;
        }
    }

    /**
     * Create a new tenant admin user
     * role_id is optional - if not provided, defaults to "Tenant Admin" system role
     */
    async createTenantAdminUser<Sent>(data: ApiBodyExactly<'/v1/admin/users/tenant', 'post', Sent>): Promise<any> {
        try {
            return await this.request('/v1/admin/users/tenant', {
                method: 'POST',
                body: JSON.stringify(data)
            });
        } catch (error) {
            this.errorReporter(error, {
                operation: 'create_admin_user',
                resource: 'admin',
                username: data.username
            });
            throw error;
        }
    }

    /**
     * Update an existing tenant admin user
     * To change role, use assignRoleToAdmin instead
     */
    async updateTenantAdminUser<Sent>(adminId: string, data: ApiBodyExactly<'/v1/admin/users/tenant/{admin_id}', 'patch', Sent>): Promise<ApiResponse<'/v1/admin/users/tenant/{admin_id}', 'patch'>> {
        try {
            return await this.request(`/v1/admin/users/tenant/${adminId}`, {
                method: 'PATCH',
                body: JSON.stringify(data)
            });
        } catch (error) {
            this.errorReporter(error, {
                operation: 'update_admin_user',
                resource: 'admin',
                adminId
            });
            throw error;
        }
    }

    /**
     * Clear a tenant administrator's failed sign-ins: its next sign-in needs
     * no proof of work. Needs `admin:user:update`; a tenant administrator may
     * clear those of administrators of its own tenant. Answers the
     * administrator as it now is.
     */
    async clearTenantAdminFailedSignIns(
        adminId: string,
    ): Promise<ApiResponse<'/v1/admin/users/tenant/{admin_id}/failed-sign-ins', 'delete'>> {
        try {
            return await this.request(`/v1/admin/users/tenant/${encodeURIComponent(adminId)}/failed-sign-ins`, {
                method: 'DELETE'
            });
        } catch (error) {
            this.errorReporter(error, {
                operation: 'clear_admin_failed_sign_ins',
                resource: 'admin',
                adminId
            });
            throw error;
        }
    }

    /**
     * Delete a tenant admin user
     * @param hardDelete - If true, permanently delete. If false, soft delete (deactivate)
     */
    async deleteTenantAdminUser(adminId: string, hardDelete: boolean = false): Promise<any> {
        try {
            const url = hardDelete
                ? `/v1/admin/users/tenant/${adminId}?hard_delete=true`
                : `/v1/admin/users/tenant/${adminId}`;

            return await this.request(url, {
                method: 'DELETE'
            });
        } catch (error) {
            this.errorReporter(error, {
                operation: 'delete_admin_user',
                resource: 'admin',
                adminId
            });
            throw error;
        }
    }

    /**
     * The sessions of the signed-in tenant administrator's own tenant; the
     * ended ones too when `include_inactive` is set.
     * GET /v1/admin/users/tenant/sessions
     */
    async listTenantAdminSessions(
        query: Pick<NonNullable<ApiQuery<'/v1/admin/users/tenant/sessions', 'get'>>, 'include_inactive'> & {
            offset: number;
            limit: number;
        },
    ): Promise<TenantAdminSessionList> {
        const qs =
            `?limit=${query.limit}&offset=${query.offset}` + (query.include_inactive ? '&include_inactive=true' : '');
        return this.request<TenantAdminSessionList>(`/v1/admin/users/tenant/sessions${qs}`);
    }

    /**
     * End one session of a tenant administrator.
     * POST /v1/admin/users/tenant/sessions/{session_id}/revoke
     */
    async revokeTenantAdminSession(sessionId: string): Promise<unknown> {
        return this.request<unknown>(
            `/v1/admin/users/tenant/sessions/${encodeURIComponent(sessionId)}/revoke`,
            { method: 'POST' },
        );
    }

    // =============================================================================
    // Second-factor resets
    // =============================================================================
    /**
     * Every reset in the caller's scope with this effective status, newest
     * first: every page of the list (the route pages at most 500).
     * GET /v1/admin/mfa-resets
     */
    async listMfaResets(status?: MfaReset['status']): Promise<ApiResponse<'/v1/admin/mfa-resets', 'get'>> {
        type Page = ApiResponse<'/v1/admin/mfa-resets', 'get'>;
        const filter = status ? `status=${encodeURIComponent(status)}&` : '';
        const { rows, last } = await everyPage(
            (page) => this.request<Page>(`/v1/admin/mfa-resets?${filter}limit=${page.limit}&offset=${page.offset}`),
            (r) => r.resets,
            MFA_RESETS_PAGE_MAX,
        );
        return { ...last, resets: rows, limit: rows.length, offset: 0 };
    }

    /**
     * Ask for the reset of an administrator's second factor.
     * POST /v1/admin/mfa-resets
     */
    async requestMfaReset<Sent>(body: ApiBodyExactly<'/v1/admin/mfa-resets', 'post', Sent>): Promise<MfaReset> {
        return this.request('/v1/admin/mfa-resets', { method: 'POST', body: JSON.stringify(body) });
    }

    /**
     * Approve a pending reset: completes it.
     * POST /v1/admin/mfa-resets/{reset_id}/approve
     */
    async approveMfaReset(resetId: string): Promise<ApiResponse<'/v1/admin/mfa-resets/{reset_id}/approve', 'post'>> {
        return this.request(`/v1/admin/mfa-resets/${encodeURIComponent(resetId)}/approve`, { method: 'POST' });
    }

    /**
     * Cancel a pending reset.
     * POST /v1/admin/mfa-resets/{reset_id}/cancel
     */
    async cancelMfaReset(resetId: string): Promise<ApiResponse<'/v1/admin/mfa-resets/{reset_id}/cancel', 'post'>> {
        return this.request(`/v1/admin/mfa-resets/${encodeURIComponent(resetId)}/cancel`, { method: 'POST' });
    }

    // =============================================================================
    // Service accounts
    // =============================================================================
    /** Every service account of the tenant: every page of GET /v1/admin/service-accounts (at most 500 a page). */
    async listServiceAccounts(): Promise<ServiceAccountList> {
        const { rows, last } = await everyPage(
            (page) => this.request<ServiceAccountList>(`/v1/admin/service-accounts?limit=${page.limit}&offset=${page.offset}`),
            (r) => r.service_accounts,
            SERVICE_ACCOUNTS_PAGE_MAX,
        );
        return { ...last, service_accounts: rows, limit: rows.length, offset: 0 };
    }

    /** Every token of an account, newest first: every page of GET /v1/admin/service-accounts/{account_id}/tokens. */
    async listServiceAccountTokens(accountId: string): Promise<ServiceAccountTokenInfo[]> {
        const { rows } = await everyPage(
            (page) => this.request<ServiceAccountTokenPage>(
                `/v1/admin/service-accounts/${encodeURIComponent(accountId)}/tokens?limit=${page.limit}&offset=${page.offset}`,
            ),
            (r) => r.tokens,
            SERVICE_ACCOUNTS_PAGE_MAX,
        );
        return rows;
    }

    /** GET /v1/admin/service-accounts/{account_id}, with every one of its tokens. */
    async getServiceAccount(accountId: string): Promise<ServiceAccountDetail> {
        const account = await this.request<ApiResponse<'/v1/admin/service-accounts/{account_id}', 'get'>>(
            `/v1/admin/service-accounts/${encodeURIComponent(accountId)}`,
        );
        return { ...account, tokens: await this.listServiceAccountTokens(accountId) };
    }

    /** POST /v1/admin/service-accounts: a new account has no token yet. */
    async createServiceAccount<Sent>(
        body: ApiBodyExactly<'/v1/admin/service-accounts', 'post', Sent>,
    ): Promise<ServiceAccountDetail> {
        const account = await this.request<ApiResponse<'/v1/admin/service-accounts', 'post'>>(
            '/v1/admin/service-accounts', { method: 'POST', body: JSON.stringify(body) },
        );
        return { ...account, tokens: [] };
    }

    /** PATCH /v1/admin/service-accounts/{account_id}, answered with every one of its tokens. */
    async updateServiceAccount<Sent>(
        accountId: string,
        body: ApiBodyExactly<'/v1/admin/service-accounts/{account_id}', 'patch', Sent>,
    ): Promise<ServiceAccountDetail> {
        const account = await this.request<ApiResponse<'/v1/admin/service-accounts/{account_id}', 'patch'>>(
            `/v1/admin/service-accounts/${encodeURIComponent(accountId)}`, { method: 'PATCH', body: JSON.stringify(body) },
        );
        return { ...account, tokens: await this.listServiceAccountTokens(accountId) };
    }

    /** DELETE /v1/admin/service-accounts/{account_id}: the account and its tokens. */
    async deleteServiceAccount(accountId: string): Promise<void> {
        await this.request(`/v1/admin/service-accounts/${encodeURIComponent(accountId)}`, { method: 'DELETE' });
    }

    /** POST /v1/admin/service-accounts/{account_id}/tokens: the token is in this answer only. */
    async issueServiceAccountToken<Sent>(
        accountId: string,
        body: ApiBodyExactly<'/v1/admin/service-accounts/{account_id}/tokens', 'post', Sent>,
    ): Promise<IssuedServiceAccountToken> {
        return this.request(`/v1/admin/service-accounts/${encodeURIComponent(accountId)}/tokens`, { method: 'POST', body: JSON.stringify(body) });
    }

    /** DELETE /v1/admin/service-accounts/{account_id}/tokens/{token_id} */
    async revokeServiceAccountToken(
        accountId: string,
        tokenId: string,
    ): Promise<ApiResponse<'/v1/admin/service-accounts/{account_id}/tokens/{token_id}', 'delete'>> {
        return this.request(`/v1/admin/service-accounts/${encodeURIComponent(accountId)}/tokens/${encodeURIComponent(tokenId)}`, { method: 'DELETE' });
    }
}
