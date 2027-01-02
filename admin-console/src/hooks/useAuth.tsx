/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { createContext, useContext, useState, useEffect, ReactNode, useMemo, useCallback } from 'react';
import { RoleContext } from '../app/role';
import { GatewayApiClient, SESSION_ENDED_EVENT } from '../lib/gatewayApiClient';
import { PASSWORD_CHANGE_REQUIRED_EVENT, sessionExpiresAt } from '../lib/gatewayApi/base';
import { runBackground } from '../lib/asyncSafe';
import { debugLog } from '../lib/debugLog';
import { errorKind, isRecord } from '../lib/narrow';
import { useSlot, type PrincipalSlotItem } from '../app/slots';
import type { components } from '../lib/generated/control-plane-api';

/** The `admin_type` of the one principal this provider knows by itself. */
const TENANT_ADMIN_TYPE = 'tenant';

/**
 * The kind of administrator a session is of, from everything that states it
 * (what was stored, what was asked for, what the control plane answered).
 * Statements that are absent are skipped. The answer is the stated type when
 * there is at least one statement, every one is a known type and they all
 * agree; anything else is `null`, which is no session. There is no default:
 * a session of a kind nobody here knows is not signed in.
 */
function statedAdminType(isKnown: (type: string) => boolean, statements: readonly unknown[]): string | null {
    const stated = statements.filter((statement) => statement !== undefined && statement !== null);
    const [first] = stated;
    if (typeof first !== 'string' || !isKnown(first)) return null;
    return stated.every((statement) => statement === first) ? first : null;
}

/** What `value` states under `key`, of whatever type; undefined when it states nothing. */
function statement(value: unknown, key: string): unknown {
    return isRecord(value) ? value[key] : undefined;
}

/** The message of a sign-in that answered for another kind of administrator. */
const UNKNOWN_ADMIN_TYPE = 'Sign-in refused: unknown administrator type';

/** The administrator as the control plane answers it (`/v1/admin/users/me`). */
type AnsweredAdmin = components['schemas']['CurrentAdminResponse'];

interface User {
    id: string;
    username: string;
    email: string;
    full_name?: string;
    /** A tenant administrator's role; a system administrator has none and answers none. */
    role_id?: AnsweredAdmin['role_id'];
    role_name?: AnsweredAdmin['role_name'];
    permissions: AnsweredAdmin['permissions'];
    last_login?: string;
    avatar_url?: string;
    totp_enabled?: boolean;
    admin_type?: string;
    tenant_id?: string;
    tenant_display_name?: string;
    is_trial?: boolean;
    trial_ends_at?: string;
    suspended?: boolean;
    suspension_reason?: string;
    /** Whether the administrator operates what the whole installation shares (the schedulers, say). */
    is_installation_operator?: boolean;
    /** Whether the installation has a system administrator above its tenants. */
    installation_has_system_admin?: boolean;
    /**
     * The password was generated for this account and must be changed
     * before anything else (`AdminResponse.password_change_required`).
     */
    password_change_required?: AnsweredAdmin['password_change_required'];
}

interface AuthContextType {
    user: User | null;
    isAuthenticated: boolean;
    isLoading: boolean;
    login: (username: string, password: string, adminType?: string, tenantId?: string) => Promise<void>;
    /**
     * Second step of the password + TOTP flow. The 2FA login endpoint
     * answers `{admin, tenant_id, tenant_display_name, is_trial, csrf_token,
     * ...}` and sets the session cookie; the client has held the session
     * already. This sets the same state the password-only `login()` sets.
     * Also ends an enrolment at sign-in (see TwoFactorEnrollmentStep).
     */
    complete2FALogin: (resp: any, adminType: string, tenantIdFallback?: string) => void;
    logout: () => Promise<void>;
    hasRole: (role: string) => boolean;
    hasPermission: (permission: string) => boolean;
    gatewayClient: GatewayApiClient;
    isTokenExpired: boolean;
    /** Ask the Control Plane again whether the session holds; false (and signed out) when it does not. */
    refreshToken: () => Promise<boolean>;
    isTenantAdmin: () => boolean;
    /**
     * The contributed principal (slot `app.principals`) the administrator is
     * signed in as; null for a tenant administrator and when signed out. A
     * contributed principal is of no tenant.
     */
    principal: PrincipalSlotItem | null;
    getCurrentTenantId: () => string | null;
    /**
     * The signed-in account must change its password before anything else:
     * its sign-in or `/me` said so, or a route was refused with 403
     * `password_change_required`. Only changing it, signing out and `/me`
     * are answered until then.
     */
    passwordChangeRequired: boolean;
    /** The password was changed: the session carries on as it is. */
    passwordChanged: () => void;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

interface AuthProviderProps {
    children: ReactNode;
    gatewayUrl?: string;
}

export const AuthProvider: React.FC<AuthProviderProps> = ({
                                                              children,
                                                              gatewayUrl = 'http://localhost:5050'
                                                          }) => {
    const [user, setUser] = useState<User | null>(null);
    const [isLoading, setIsLoading] = useState(true);
    const [isTokenExpired, setIsTokenExpired] = useState(false);

    // The kinds of administrator there are: the tenant administrator, and
    // whatever is contributed. Without a provider of slots, only the first.
    const principals = useSlot('app.principals');
    const isKnownAdminType = useCallback(
        (type: string) => type === TENANT_ADMIN_TYPE || principals.some((p) => p.id === type),
        [principals],
    );

    // The session has ended (expired, signed out elsewhere, revoked):
    // nothing of it is kept. The cookie is the Control Plane's to expire;
    // nothing of the session is stored in the browser.
    const handleTokenExpired = useCallback(() => {
        console.warn('The session has ended - clearing the auth state');
        setIsTokenExpired(true);
        setUser(null);
        debugLog('Session cleared: the session ended');
    }, []);

    // One client per provider; the session it sends is the browser's cookie.
    const gatewayClient = useMemo(
        () =>
            new GatewayApiClient(
                gatewayUrl,
                (error, context) => {
                    console.error(`Auth service error in ${context?.operation ?? 'a request'}:`, errorKind(error));
                },
                handleTokenExpired,
            ),
        [gatewayUrl, handleTokenExpired],
    );

    // The user of a session the Control Plane vouches for, or null: the kind
    // of administrator as the session says and as the profile says must be
    // one this console knows, and the same.
    const userOfSession = useCallback(
        (restored: { valid: boolean; user?: any; admin_type?: string; tenant_id?: string | null }): User | null => {
            if (!restored.valid || !restored.user) return null;
            const adminType = statedAdminType(isKnownAdminType, [restored.admin_type, statement(restored.user, 'admin_type')]);
            if (!adminType) return null;
            return {
                ...restored.user,
                admin_type: adminType,
                tenant_id: adminType === TENANT_ADMIN_TYPE ? restored.tenant_id ?? restored.user.tenant_id ?? undefined : undefined,
            };
        },
        [isKnownAdminType],
    );

    // Ask the Control Plane again whether the session holds.
    const refreshToken = useCallback(async (): Promise<boolean> => {
        try {
            const restored = userOfSession(await gatewayClient.restoreSession());
            if (restored) {
                setUser((current) => ({ ...restored, tenant_display_name: current?.tenant_display_name ?? restored.tenant_display_name }));
                setIsTokenExpired(false);
                debugLog('Session confirmed again');
                return true;
            }
            handleTokenExpired();
            return false;
        } catch (error) {
            console.error('Session check failed:', errorKind(error));
            handleTokenExpired();
            return false;
        }
    }, [gatewayClient, handleTokenExpired, userOfSession]);

    // Listen for the end of the session, wherever a request learnt of it.
    useEffect(() => {
        const handleGlobalTokenExpired = () => {
            handleTokenExpired();
        };

        if (typeof window !== 'undefined') {
            window.addEventListener(SESSION_ENDED_EVENT, handleGlobalTokenExpired);
            return () => {
                window.removeEventListener(SESSION_ENDED_EVENT, handleGlobalTokenExpired);
            };
        }
    }, [handleTokenExpired]);

    // Sets whether the signed-in account owes a password change. Nothing when signed out.
    const setPasswordChangeRequired = useCallback((owed: boolean) => {
        setUser((current) => (!current || !!current.password_change_required === owed ? current : { ...current, password_change_required: owed }));
    }, []);

    // A route refused until the password is changed, wherever it was asked:
    // the console goes to its change-password screen.
    useEffect(() => {
        const owed = () => setPasswordChangeRequired(true);
        window.addEventListener(PASSWORD_CHANGE_REQUIRED_EVENT, owed);
        return () => window.removeEventListener(PASSWORD_CHANGE_REQUIRED_EVENT, owed);
    }, [setPasswordChangeRequired]);

    // On start: the session the browser holds, if the Control Plane vouches for it.
    useEffect(() => {
        const checkAuthStatus = async () => {
            try {
                const restored = await gatewayClient.restoreSession();
                const restoredUser = userOfSession(restored);
                if (restoredUser) {
                    debugLog('Session restored');
                    setUser(restoredUser);
                    setIsTokenExpired(false);
                } else {
                    if (restored.valid) {
                        // A session of a kind this console does not know, or
                        // two statements that disagree: no session.
                        console.warn('The session is of an unknown administrator type - signing out');
                        await gatewayClient.logout();
                    }
                    debugLog('No session');
                }
            } catch (error) {
                // Any other failure — the control plane is unreachable, it
                // returned a 5xx, CORS rejected the call — means we could
                // NOT establish who this is. The only safe outcome is no
                // session: land on the sign-in screen.
                //
                // No fallback user is ever set here: anyone can make this
                // request fail — by blocking it, or by waiting for a
                // control-plane blip — and a client that renders any
                // privileged surface on an auth *failure* is exactly
                // backwards. Fail closed.
                console.error('Auth check failed - no session:', errorKind(error));
                handleTokenExpired();
            } finally {
                setIsLoading(false);
            }
        };

        runBackground(checkAuthStatus(), 'check auth status');
    }, [gatewayClient, handleTokenExpired, userOfSession]);

    // The session's end, as the Control Plane stated it: signed out when it
    // passes, without waiting for a refused request. Checked every 60 seconds.
    useEffect(() => {
        if (!user) return;

        const checkSession = () => {
            const ends = sessionExpiresAt();
            if (ends && Date.parse(ends) <= Date.now()) {
                console.warn('Session ended (detected by periodic check)');
                handleTokenExpired();
            }
        };

        const interval = setInterval(checkSession, 60_000);
        return () => clearInterval(interval);
    }, [user, handleTokenExpired]);

    const login = async (
        username: string,
        password: string,
        adminType: string = TENANT_ADMIN_TYPE,
        tenantId?: string
    ): Promise<void> => {
        try {
            // The tenant administrator's sign-in is this console's own; any
            // other kind of administrator signs in the way its contributed
            // principal says. A kind nobody contributed cannot sign in.
            const contributed = principals.find((p) => p.id === adminType);
            if (adminType !== TENANT_ADMIN_TYPE && !contributed) {
                throw new Error(UNKNOWN_ADMIN_TYPE);
            }
            const result = contributed
                ? await contributed.signIn(gatewayClient, { username, password })
                : await gatewayClient.login({ username, password, tenant_id: tenantId });

            // A code is owed: no session was issued, and the second step's
            // token is a cookie the page never sees.
            if (result.requires_2fa) {
                throw Object.assign(new Error('2FA_REQUIRED'), {
                    tenant_id: result.tenant_id,
                    tenant_display_name: result.tenant_display_name,
                    second_factors: result.second_factors,
                    passkeys_at: result.passkeys_at,
                    passkeys_only: result.passkeys_only,
                });
            }

            // The tenant's policy requires 2FA and this admin has none: no
            // session was issued. Reported like the challenge above, under
            // its own name, so the form shows the enrolment step.
            if (result.requires_2fa_enrollment) {
                throw Object.assign(new Error('2FA_ENROLLMENT_REQUIRED'), {
                    tenant_id: result.tenant_id,
                    tenant_display_name: result.tenant_display_name,
                    enroll_with: result.enroll_with,
                });
            }

            // The answer may say what kind of administrator it is for. It has
            // to be the kind that was asked for: an answer for another kind
            // is not a session of this one, and it is signed out at once.
            if (statedAdminType(isKnownAdminType, [adminType, statement(result.user, 'admin_type')]) !== adminType) {
                await gatewayClient.logout();
                throw new Error(UNKNOWN_ADMIN_TYPE);
            }

            // Extract user data and add admin type info
            // Use tenant_id from the response (backend resolves it), fallback to request param
            const resolvedTenantId = result.tenant_id || result.user?.tenant_id || tenantId;
            const tenantDisplayName = result.tenant_display_name || resolvedTenantId;
            const userData: User = {
                ...result.user,
                admin_type: adminType,
                tenant_id: adminType === TENANT_ADMIN_TYPE ? resolvedTenantId : undefined,
                tenant_display_name: adminType === TENANT_ADMIN_TYPE ? tenantDisplayName : undefined,
                is_trial: result.is_trial,
                trial_ends_at: result.trial_ends_at,
                suspended: result.suspended,
                suspension_reason: result.suspension_reason,
                password_change_required: result.password_change_required === true,
            };

            // Set user state and clear expiration flag
            setUser(userData);
            setIsTokenExpired(false);

            debugLog('Signed in', adminType);
        } catch (error) {
            // The kind alone: an answer that owes a code or an enrolment
            // is thrown with its tenant on it.
            console.error('Login error:', errorKind(error));
            throw error;
        }
    };

    const complete2FALogin = (
        resp: any,
        adminType: string,
        tenantIdFallback?: string,
    ): void => {
        // As in `login`: the kind of administrator asked for must be one this
        // console knows, and the answer must not be for another; such an
        // answer's session is signed out at once.
        const answered: unknown = resp;
        const stated = [adminType, statement(answered, 'admin_type'), statement(statement(answered, 'admin'), 'admin_type')];
        if (statedAdminType(isKnownAdminType, stated) !== adminType) {
            runBackground(gatewayClient.logout(), 'sign out a session of another kind');
            throw new Error(UNKNOWN_ADMIN_TYPE);
        }

        // The answer issued a session: its cookie is set and the client holds
        // its CSRF token. Without one there is no session to show.
        if (typeof statement(answered, 'csrf_token') !== 'string') {
            throw new Error('2FA response issued no session');
        }

        const rawAdmin = resp?.admin || {};
        const resolvedTenantId = resp?.tenant_id || rawAdmin?.tenant_id || tenantIdFallback;
        const tenantDisplayName = resp?.tenant_display_name || resolvedTenantId;

        const userData: User = {
            ...rawAdmin,
            admin_type: adminType,
            tenant_id: adminType === TENANT_ADMIN_TYPE ? resolvedTenantId : undefined,
            tenant_display_name: adminType === TENANT_ADMIN_TYPE ? tenantDisplayName : undefined,
            is_trial: resp?.is_trial,
            trial_ends_at: resp?.trial_ends_at,
            suspended: resp?.suspended,
            suspension_reason: resp?.suspension_reason,
            password_change_required: statement(answered, 'password_change_required') === true || statement(statement(answered, 'admin'), 'password_change_required') === true,
        };

        setUser(userData);
        setIsTokenExpired(false);
    };

    const logout = async (): Promise<void> => {
        try {
            // The Control Plane ends the session and expires its cookies.
            await gatewayClient.logout();
        } catch (error) {
            console.error('Logout error:', errorKind(error));
            // Continue with local cleanup even if server logout fails
        } finally {
            // Always clean up the state (the client has forgotten the session)
            setUser(null);
            setIsTokenExpired(false);
            debugLog('Signed out');
        }
    };

    const hasRole = (roleName: string): boolean => {
        if (!user || !user.role_name) {
            return false;
        }
        // Check if user has the specific role or is a Tenant Admin (which has all permissions)
        return user.role_name === roleName || user.role_name === 'Tenant Admin';
    };

    // The contributed principal the user is signed in as, if any
    const principal = principals.find((p) => p.id === user?.admin_type) ?? null;

    const hasPermission = useCallback((permission: string): boolean => {
        if (!user || !user.permissions || !Array.isArray(user.permissions)) {
            return false;
        }
        // The principal the user is signed in as may hold every permission.
        // No other principal is asked: what one says of a role id is about
        // its own kind of session (a tenant administrator whose role id is
        // stated as another principal's is not that principal).
        if (principal?.holdsEveryPermission(user)) {
            return true;
        }
        // Check if user has the specific permission or wildcard
        return user.permissions.includes(permission) || user.permissions.includes('*');
    }, [user, principal]);

    // Check if current user is tenant admin
    const isTenantAdmin = (): boolean => {
        return user?.admin_type === TENANT_ADMIN_TYPE;
    };

    // Get current tenant ID (only for tenant admins)
    const getCurrentTenantId = (): string | null => {
        if (!user || user.admin_type !== TENANT_ADMIN_TYPE) {
            return null;
        }
        return user.tenant_id || null;
    };

    // User is authenticated ONLY if user exists AND token is not expired
    const isAuthenticated = !!user && !isTokenExpired;

    const passwordChangeRequired = isAuthenticated && user?.password_change_required === true;
    const passwordChanged = useCallback(() => setPasswordChangeRequired(false), [setPasswordChangeRequired]);

    const contextValue: AuthContextType = {
        user,
        isAuthenticated,
        isLoading,
        login,
        complete2FALogin,
        logout,
        hasRole,
        hasPermission,
        gatewayClient,
        isTokenExpired,
        refreshToken,
        isTenantAdmin,
        principal,
        getCurrentTenantId,
        passwordChangeRequired,
        passwordChanged,
    };

    return React.createElement(
        AuthContext.Provider,
        { value: contextValue },
        React.createElement(RoleContext.Provider, { value: hasPermission }, children),
    );
};

export const useAuth = (): AuthContextType => {
    const context = useContext(AuthContext);
    if (!context) {
        throw new Error('useAuth must be used within an AuthProvider');
    }
    return context;
};