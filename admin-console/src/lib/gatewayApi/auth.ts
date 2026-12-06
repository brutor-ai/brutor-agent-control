/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Sign-in, sign-out and the restoring of a console session. The session is
 * an HttpOnly cookie the Control Plane sets and the page never reads
 * (./base.ts); a second step's token is a cookie too. And the CLI's device
 * sign-in as the person sees it here: what a user code asks for, and the
 * decision, made with the console's session (a CLI session never approves).
 *
 * A module of the Admin Console's API client. Its methods are
 * installed on `GatewayApiClient` by the module registry (./modules.ts);
 * call them on the client, not on this class.
 */

import {
    forgetSession,
    GatewayApiBase,
    GatewayAPIError,
    holdSession,
    SessionEndedError,
    withServerDetail,
    type PasswordSignIn,
    type PasswordSignInAnswer,
} from './base';
import type { ApiBodyExactly, ApiRequestBody } from '../api/controlPlaneTypes';
import { withProofOfWork } from '../proofOfWork';

/** What a device sign-in asks for, before the person decides. */
export interface DeviceAuthorizationView {
    user_code: string;
    client_kind: string;
    /** Self-reported: the client's label (`X-Brutor-Client`). */
    client: string | null;
    /** Self-reported: the machine's name the client gave. */
    host_label: string | null;
    /** The address the client started from. */
    ip_address: string | null;
    /** Self-reported: the client's User-Agent. */
    user_agent: string | null;
    /** What the client asked for; null: every permission the person holds. */
    requested_scope: string[] | null;
    read_only: boolean;
    /** What approving grants: the request, within the person's permissions; null: all of theirs. */
    granted_scope: string[] | null;
    /** Asked for, but not the person's to grant: left out. */
    not_held: string[];
    created_at: string;
    expires_at: string;
}

/** The answer of a decision. */
export interface DeviceDecision {
    user_code: string;
    status: 'approved' | 'denied';
    granted_scope: string[] | null;
}

/**
 * What starts an enrolment in 2FA: the secret for the authenticator app, as
 * text, as an `otpauth://` URI and as a QR code (a data URI).
 */
export interface TwoFactorEnrollmentSetup {
    secret: string;
    provisioning_uri: string;
    qr_code: string;
}

/**
 * The answers of the second-factor routes, as far as the console reads them.
 * Written by hand: the Control Plane serves these routes without a response
 * model, so the contract types each answer `unknown`.
 */
export interface TwoFactorLoginSession {
    /** The session's CSRF token; the session itself is the cookie the answer set. */
    csrf_token?: string;
    session_expires_at?: string;
    [key: string]: unknown;
}
export interface TwoFactorStatus {
    enabled: boolean;
    verified_at?: string;
    /** How many of the administrator's recovery codes are still unused. */
    recovery_codes_remaining?: number;
}
export interface TwoFactorSetupSecret {
    qr_code: string;
    secret: string;
}
/** Recovery codes: each signs in once in place of a code; returned this once, stored hashed. */
export interface TwoFactorRecoveryCodes {
    recovery_codes?: string[];
}

/**
 * What ends an enrolment at sign-in: the response of a tenant admin's
 * password sign-in, plus the recovery codes, which are returned this once.
 */
export interface TwoFactorEnrollmentSession {
    /** The session's CSRF token; the session itself is the cookie the answer set. */
    csrf_token?: string;
    session_expires_at?: string;
    admin_type?: string;
    admin: Record<string, unknown>;
    tenant_id?: string;
    tenant_display_name?: string;
    is_trial?: boolean;
    trial_ends_at?: string | null;
    suspended?: boolean;
    suspension_reason?: string | null;
    recovery_codes: string[];
}

export class AuthApi extends GatewayApiBase {

    // =============================================================================
    // Authentication Operations
    // =============================================================================

    /**
     * Sign a tenant administrator in.
     *
     * @param credentials Login credentials
     * @param credentials.username Username
     * @param credentials.password Password
     * @param credentials.tenant_id Tenant ID (optional: the Control Plane resolves it from the user name when omitted)
     */
    async login(credentials: {
        username: string;
        password: string;
        tenant_id?: string;
    }): Promise<PasswordSignIn> {
        try {
            const requestBody = {
                username: credentials.username,
                password: credentials.password,
                ...(credentials.tenant_id ? { tenant_id: credentials.tenant_id } : {}),
            };
            // A sign-in starts no matter what was held before.
            forgetSession();

            // After too many failed sign-ins of the account the answer is a
            // challenge (428), answered and sent again (`proofOfWork.ts`).
            const response = await withProofOfWork((proof) => {
                const body = (proof ? { ...requestBody, proof_of_work: proof } : requestBody) satisfies ApiRequestBody<'/v1/admin/users/tenant/login', 'post'>;
                return this.request<PasswordSignInAnswer>('/v1/admin/users/tenant/login', {
                    method: 'POST',
                    body: JSON.stringify(body),
                });
            });
            const signedIn = this.acceptPasswordSignIn(response, 'tenant');
            await this.confirmSessionKept();
            return signedIn;
        } catch (error) {
            this.errorReporter(error, {
                operation: 'tenant_admin_login',
                resource: 'auth',
                username: credentials.username,
                tenant_id: credentials.tenant_id
            });
            throw withServerDetail(error);
        }
    }

    /**
     * Enrolment at sign-in, first step: have the control plane generate a
     * TOTP secret for the admin the second-step cookie names. There is no
     * session yet.
     */
    async startTwoFactorEnrollment(): Promise<TwoFactorEnrollmentSetup> {
        forgetSession();
        try {
            return await this.request<TwoFactorEnrollmentSetup>('/v1/admin/users/login/2fa/enroll/setup', {
                method: 'POST',
                body: JSON.stringify({} satisfies ApiRequestBody<'/v1/admin/users/login/2fa/enroll/setup', 'post'>),
            });
        } catch (error) {
            throw withServerDetail(error);
        }
    }

    /**
     * Enrolment at sign-in, second step: verify a code from the
     * authenticator app. The answer sets the session cookie and carries the
     * recovery codes; the session is held here, and the caller shows the
     * recovery codes (they are returned once) before it hands the answer to
     * `complete2FALogin`.
     */
    async completeTwoFactorEnrollment(code: string): Promise<TwoFactorEnrollmentSession> {
        forgetSession();
        try {
            const answer = await this.request<TwoFactorEnrollmentSession>('/v1/admin/users/login/2fa/enroll/verify', {
                method: 'POST',
                body: JSON.stringify({ code } satisfies ApiRequestBody<'/v1/admin/users/login/2fa/enroll/verify', 'post'>),
            });
            this.holdAnsweredSession(answer);
            await this.confirmSessionKept();
            return answer;
        } catch (error) {
            throw withServerDetail(error);
        }
    }

    /**
     * The second step of a sign-in with a second factor: a code (the
     * second step's token is the cookie the password step set). The answer
     * sets the session cookie; the session is held here, and the caller
     * hands the answer to `complete2FALogin`. A refusal is thrown as it
     * came: the form reads an account lock from it.
     * POST /v1/admin/users/login/2fa
     */
    async completeTwoFactorLogin(code: string): Promise<TwoFactorLoginSession> {
        const answer = await this.request<TwoFactorLoginSession>('/v1/admin/users/login/2fa', {
            method: 'POST',
            body: JSON.stringify({ code } satisfies ApiRequestBody<'/v1/admin/users/login/2fa', 'post'>),
        });
        this.holdAnsweredSession(answer);
        await this.confirmSessionKept();
        return answer;
    }

    /**
     * Whether the signed-in administrator has a second factor.
     * GET /v1/admin/users/me/2fa/status
     */
    async getTwoFactorStatus(): Promise<TwoFactorStatus> {
        return this.request<TwoFactorStatus>('/v1/admin/users/me/2fa/status');
    }

    /**
     * Have the Control Plane generate a TOTP secret for the signed-in administrator.
     * POST /v1/admin/users/me/2fa/setup
     */
    async startTwoFactorSetup(): Promise<TwoFactorSetupSecret> {
        return this.request<TwoFactorSetupSecret>('/v1/admin/users/me/2fa/setup', { method: 'POST' });
    }

    /**
     * Verify a code from the authenticator app and switch the second factor
     * on. Answers with the recovery codes, which are returned this once.
     * POST /v1/admin/users/me/2fa/verify
     */
    async verifyTwoFactorSetup(code: string): Promise<TwoFactorRecoveryCodes> {
        return this.request<TwoFactorRecoveryCodes>('/v1/admin/users/me/2fa/verify', {
            method: 'POST',
            body: JSON.stringify({ code } satisfies ApiRequestBody<'/v1/admin/users/me/2fa/verify', 'post'>),
        });
    }

    /**
     * Replace the signed-in administrator's recovery codes with new ones (the
     * old ones, used or not, stop working). Takes a current code from the
     * authenticator app. Answers with the new codes, returned this once.
     * POST /v1/admin/users/me/2fa/recovery-codes
     */
    async regenerateRecoveryCodes(code: string): Promise<TwoFactorRecoveryCodes> {
        return this.request<TwoFactorRecoveryCodes>('/v1/admin/users/me/2fa/recovery-codes', {
            method: 'POST',
            body: JSON.stringify({ code } satisfies ApiRequestBody<'/v1/admin/users/me/2fa/recovery-codes', 'post'>),
        });
    }

    /**
     * Switch the second factor of the signed-in administrator off.
     * POST /v1/admin/users/me/2fa/disable
     */
    async disableTwoFactor(code: string): Promise<unknown> {
        return this.request<unknown>('/v1/admin/users/me/2fa/disable', {
            method: 'POST',
            body: JSON.stringify({ code } satisfies ApiRequestBody<'/v1/admin/users/me/2fa/disable', 'post'>),
        });
    }

    /**
     * Change the signed-in administrator's own password. The current
     * password is part of the request: a session alone does not change it.
     * POST /v1/admin/users/me/change-password
     */
    async changeOwnPassword<Sent>(
        passwords: ApiBodyExactly<'/v1/admin/users/me/change-password', 'post', Sent>,
    ): Promise<unknown> {
        return this.request<unknown>('/v1/admin/users/me/change-password', {
            method: 'POST',
            body: JSON.stringify(passwords),
        });
    }

    /**
     * Sign out: the Control Plane ends the session and expires its cookies.
     * The held session is forgotten whatever the answer.
     */
    async logout(): Promise<void> {
        try {
            await this.request('/v1/admin/users/logout', { method: 'POST' });
        } catch (error) {
            if (!(error instanceof SessionEndedError)) {
                this.errorReporter(error, { operation: 'logout', resource: 'auth' });
            }
        } finally {
            forgetSession();
        }
    }

    /**
     * The session the browser holds, if any: `GET /v1/admin/session` (its
     * CSRF token and end, which are held from here on) and the administrator
     * it is of (`GET /v1/admin/users/me`). `{ valid: false }` when there is
     * none or it has ended.
     */
    async restoreSession(): Promise<{ valid: boolean; user?: any; admin_type?: string; tenant_id?: string | null }> {
        try {
            const session = await this.request<{
                admin_type: string;
                tenant_id?: string | null;
                expires_at?: string | null;
                csrf_token?: string | null;
            }>('/v1/admin/session', { method: 'GET', retries: 0 });
            if (!session.csrf_token) {
                // A session presented as a bearer token: not this browser's.
                forgetSession();
                return { valid: false };
            }
            holdSession(session.csrf_token, session.expires_at ?? null);
            const user = await this.request('/v1/admin/users/me', { method: 'GET' });
            return { valid: true, user, admin_type: session.admin_type, tenant_id: session.tenant_id ?? null };
        } catch (error) {
            if (error instanceof SessionEndedError || (error instanceof GatewayAPIError && error.status === 401)) {
                forgetSession();
                return { valid: false };
            }
            this.errorReporter(error, { operation: 'restore_session', resource: 'auth' });
            throw error;
        }
    }

    // =============================================================================
    // The CLI's device sign-in
    // =============================================================================
    /**
     * What the sign-in with this user code asks for.
     * GET /v1/admin/auth/device/{user_code}
     */
    async lookUpDeviceSignIn(userCode: string): Promise<DeviceAuthorizationView> {
        return this.request<DeviceAuthorizationView>(`/v1/admin/auth/device/${encodeURIComponent(userCode)}`);
    }

    /**
     * Approve it: the CLI that started it receives a CLI session of the
     * person's, with the granted scope.
     * POST /v1/admin/auth/device/{user_code}/approve
     */
    async approveDeviceSignIn(userCode: string): Promise<DeviceDecision> {
        return this.request<DeviceDecision>(`/v1/admin/auth/device/${encodeURIComponent(userCode)}/approve`, { method: 'POST' });
    }

    /**
     * Deny it.
     * POST /v1/admin/auth/device/{user_code}/deny
     */
    async denyDeviceSignIn(userCode: string): Promise<DeviceDecision> {
        return this.request<DeviceDecision>(`/v1/admin/auth/device/${encodeURIComponent(userCode)}/deny`, { method: 'POST' });
    }
}
