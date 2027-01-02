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
import type { components } from '../generated/control-plane-api';
import type { FreshProof, ProvedAct } from '../freshProof';
import type { PasskeyAnswer } from '../passkey';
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
/** How the signed-in administrator proves who they are, and what is asked of them. */
export type TwoFactorStatus = components['schemas']['SecondFactorStatus'];

type BrowserQuestion = components['schemas']['BrowserOptions'];
export type Passkey = components['schemas']['Passkey'];
export type PasskeyList = components['schemas']['PasskeyList'];
export type PasskeysOnly = components['schemas']['PasskeysOnly'];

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

/** A refused step said in the Control Plane's own words. */
async function inItsWords<Answer>(asked: Promise<Answer>): Promise<Answer> {
    try {
        return await asked;
    } catch (error) {
        throw withServerDetail(error);
    }
}

interface AnsweredSession {
    csrf_token?: string;
    session_expires_at?: string;
}

/** Keep the session a sign-in step answered with, if it did, or throw what it was refused with. */
async function signedInBy<Answer extends AnsweredSession>(
    keep: (answer: AnsweredSession) => Promise<void>, asked: Promise<Answer>,
): Promise<Answer> {
    const answer = await inItsWords(asked);
    if (typeof answer.csrf_token === 'string') await keep(answer);
    return answer;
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

    // --- passkeys: signing in ---------------------------------------------------

    /**
     * What to ask the browser for a sign-in with a passkey alone: the same for everyone.
     * POST /v1/admin/users/login/passkey/options
     */
    async askForSignInPasskey(): Promise<unknown> {
        const answer = await inItsWords(this.request<BrowserQuestion>('/v1/admin/users/login/passkey/options', { method: 'POST', retries: 0 }));
        return answer.options;
    }

    /**
     * Sign in with what the browser answered. `adminType`: whose sign-in page
     * this is; the passkey must be of that kind, and of `tenantId` when one was typed.
     * POST /v1/admin/users/login/passkey
     */
    async signInWithPasskey(credential: PasskeyAnswer, adminType: string, tenantId?: string): Promise<TwoFactorLoginSession> {
        const body = {
            credential, admin_type: adminType, ...(tenantId ? { tenant_id: tenantId } : {}),
        } satisfies ApiRequestBody<'/v1/admin/users/login/passkey', 'post'>;
        return signedInBy((answer) => { this.holdAnsweredSession(answer); return this.confirmSessionKept(); }, this.request<TwoFactorLoginSession>('/v1/admin/users/login/passkey', {
            method: 'POST', body: JSON.stringify(body), retries: 0,
        }));
    }

    /**
     * What to ask the browser at the second step, after the password.
     * POST /v1/admin/users/login/2fa/passkey
     */
    async askForSecondStepPasskey(): Promise<unknown> {
        const answer = await inItsWords(this.request<BrowserQuestion>('/v1/admin/users/login/2fa/passkey', {
            method: 'POST', body: JSON.stringify({} satisfies ApiRequestBody<'/v1/admin/users/login/2fa/passkey', 'post'>), retries: 0,
        }));
        return answer.options;
    }

    /**
     * The second step with a passkey.
     * POST /v1/admin/users/login/2fa
     */
    async completeSignInWithPasskey(passkey: PasskeyAnswer): Promise<TwoFactorLoginSession> {
        return signedInBy((answer) => { this.holdAnsweredSession(answer); return this.confirmSessionKept(); }, this.request<TwoFactorLoginSession>('/v1/admin/users/login/2fa', {
            method: 'POST', body: JSON.stringify({ passkey } satisfies ApiRequestBody<'/v1/admin/users/login/2fa', 'post'>), retries: 0,
        }));
    }

    /**
     * What to ask the browser to make the passkey a sign-in requires.
     * POST /v1/admin/users/login/2fa/enroll/passkey/options
     */
    async askToEnrollPasskey(): Promise<unknown> {
        const answer = await inItsWords(this.request<BrowserQuestion>('/v1/admin/users/login/2fa/enroll/passkey/options', {
            method: 'POST', body: JSON.stringify({} satisfies ApiRequestBody<'/v1/admin/users/login/2fa/enroll/passkey/options', 'post'>), retries: 0,
        }));
        return answer.options;
    }

    /**
     * Add it, and be signed in. Carries the recovery codes (once), if they are the first.
     * POST /v1/admin/users/login/2fa/enroll/passkey
     */
    async enrollPasskey(name: string, credential: PasskeyAnswer): Promise<TwoFactorEnrollmentSession> {
        const body = { name, credential } satisfies ApiRequestBody<'/v1/admin/users/login/2fa/enroll/passkey', 'post'>;
        return signedInBy((answer) => { this.holdAnsweredSession(answer); return this.confirmSessionKept(); }, this.request<TwoFactorEnrollmentSession>('/v1/admin/users/login/2fa/enroll/passkey', {
            method: 'POST', body: JSON.stringify(body), retries: 0,
        }));
    }

    // --- passkeys: the signed-in administrator's own ------------------------------

    /**
     * What to ask the browser for a proof that it is the person: good for `act` alone.
     * POST /v1/admin/users/me/proof/passkey
     */
    async askForProof(act: ProvedAct, about?: string): Promise<unknown> {
        const answer = await inItsWords(this.request<BrowserQuestion>('/v1/admin/users/me/proof/passkey', {
            method: 'POST', body: JSON.stringify({ act, ...(about === undefined ? {} : { about }) } satisfies ApiRequestBody<'/v1/admin/users/me/proof/passkey', 'post'>), retries: 0,
        }));
        return answer.options;
    }

    /** GET /v1/admin/users/me/passkeys */
    async listPasskeys(): Promise<PasskeyList> {
        return this.request<PasskeyList>('/v1/admin/users/me/passkeys');
    }

    /**
     * What to ask the browser to make a passkey. Takes a fresh proof.
     * POST /v1/admin/users/me/passkeys/options
     */
    async askToAddPasskey(proof: FreshProof): Promise<unknown> {
        const answer = await inItsWords(this.request<BrowserQuestion>('/v1/admin/users/me/passkeys/options', {
            method: 'POST', body: JSON.stringify(proof satisfies ApiRequestBody<'/v1/admin/users/me/passkeys/options', 'post'>), retries: 0,
        }));
        return answer.options;
    }

    /**
     * Add the one it made. Recovery codes come with the first second factor.
     * POST /v1/admin/users/me/passkeys
     */
    async addPasskey(name: string, credential: PasskeyAnswer): Promise<components['schemas']['AddedPasskey']> {
        return inItsWords(this.request<components['schemas']['AddedPasskey']>('/v1/admin/users/me/passkeys', {
            method: 'POST', body: JSON.stringify({ name, credential } satisfies ApiRequestBody<'/v1/admin/users/me/passkeys', 'post'>), retries: 0,
        }));
    }

    /** PATCH /v1/admin/users/me/passkeys/{passkey_id} */
    async renamePasskey(id: string, name: string): Promise<Passkey> {
        return this.request<Passkey>(`/v1/admin/users/me/passkeys/${encodeURIComponent(id)}`, {
            method: 'PATCH',
            body: JSON.stringify({ name } satisfies ApiRequestBody<'/v1/admin/users/me/passkeys/{passkey_id}', 'patch'>),
        });
    }

    /**
     * Remove one: every other session of the person ends. Takes a fresh proof.
     * POST /v1/admin/users/me/passkeys/{passkey_id}/remove
     */
    async removePasskey(id: string, proof: FreshProof): Promise<PasskeyList> {
        return inItsWords(this.request<PasskeyList>(`/v1/admin/users/me/passkeys/${encodeURIComponent(id)}/remove`, {
            method: 'POST', body: JSON.stringify(proof satisfies ApiRequestBody<'/v1/admin/users/me/passkeys/{passkey_id}/remove', 'post'>), retries: 0,
        }));
    }

    /** Whether the tenant's administrators use passkeys only. GET /v1/admin/tenants/current/passkeys-only */
    async getPasskeysOnly(): Promise<PasskeysOnly> {
        return this.request<PasskeysOnly>('/v1/admin/tenants/current/passkeys-only');
    }

    /** Switch it on, with a passkey as proof. PUT /v1/admin/tenants/current/passkeys-only */
    async switchPasskeysOnlyOn(proof: FreshProof): Promise<PasskeysOnly> {
        return inItsWords(this.request<PasskeysOnly>('/v1/admin/tenants/current/passkeys-only', {
            method: 'PUT', body: JSON.stringify({ proof } satisfies ApiRequestBody<'/v1/admin/tenants/current/passkeys-only', 'put'>), retries: 0,
        }));
    }

    /** Switch it off, with a passkey as proof. POST /v1/admin/tenants/current/passkeys-only/off */
    async switchPasskeysOnlyOff(proof: FreshProof): Promise<PasskeysOnly> {
        return inItsWords(this.request<PasskeysOnly>('/v1/admin/tenants/current/passkeys-only/off', {
            method: 'POST', body: JSON.stringify({ proof } satisfies ApiRequestBody<'/v1/admin/tenants/current/passkeys-only/off', 'post'>), retries: 0,
        }));
    }

    /**
     * What second factors the signed-in administrator has, and must have.
     * GET /v1/admin/users/me/2fa/status
     */
    async getTwoFactorStatus(): Promise<TwoFactorStatus> {
        return this.request<TwoFactorStatus>('/v1/admin/users/me/2fa/status');
    }

    /**
     * Have the Control Plane generate a TOTP secret for the signed-in administrator. Takes a fresh proof.
     * POST /v1/admin/users/me/2fa/setup
     */
    async startTwoFactorSetup(proof: FreshProof): Promise<TwoFactorSetupSecret> {
        return inItsWords(this.request<TwoFactorSetupSecret>('/v1/admin/users/me/2fa/setup', {
            method: 'POST', body: JSON.stringify(proof satisfies ApiRequestBody<'/v1/admin/users/me/2fa/setup', 'post'>), retries: 0,
        }));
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
     * old ones, used or not, stop working). Takes a fresh proof. Answers with
     * the new codes, returned this once.
     * POST /v1/admin/users/me/2fa/recovery-codes
     */
    async regenerateRecoveryCodes(proof: FreshProof): Promise<TwoFactorRecoveryCodes> {
        return inItsWords(this.request<TwoFactorRecoveryCodes>('/v1/admin/users/me/2fa/recovery-codes', {
            method: 'POST', body: JSON.stringify(proof satisfies ApiRequestBody<'/v1/admin/users/me/2fa/recovery-codes', 'post'>), retries: 0,
        }));
    }

    /**
     * Remove the signed-in administrator's authenticator app. Takes a fresh proof.
     * POST /v1/admin/users/me/2fa/disable
     */
    async disableTwoFactor(proof: FreshProof): Promise<unknown> {
        return inItsWords(this.request<unknown>('/v1/admin/users/me/2fa/disable', {
            method: 'POST', body: JSON.stringify(proof satisfies ApiRequestBody<'/v1/admin/users/me/2fa/disable', 'post'>), retries: 0,
        }));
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
