/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Eye, EyeOff, KeyRound, Loader } from 'lucide-react';
import { BrutorLogo } from './BrutorLogo';
import { useAuth } from '../hooks/useAuth';
import { addressIs } from '../app/ownAddress';
import { useSlot, type SignInSlotItem } from '../app/slots';
import { signInRefusalMessage } from '../lib/accountLock';
import { onProofOfWork } from '../lib/proofOfWork';
import { errorKind, errorMessage, getArray, getString, isRecord } from '../lib/narrow';
import { asyncHandler } from '../lib/asyncSafe';
import { whyNoPasskeysHere } from '../lib/passkey';
import { usePasskeySignIn } from '../hooks/usePasskeySignIn';
import type { TwoFactorLoginSession } from '../lib/gatewayApi/auth';
import SecondStep, { type Owed } from './SecondStep';
import TwoFactorEnrollmentStep from './TwoFactorEnrollmentStep';
import { HelpTip } from './ui/HelpTip';
import { productName } from '../app/productName';
import { consoleBasePath } from '../env';

/** The tenant administrator, or the id of a contributed principal. */
type AdminType = string;

/** Whether the console is open at `address` (a path under the console's base). */
function openAt(address: string): boolean {
    return window.location.pathname.replace(/\/+$/, '') === `${consoleBasePath}/${address}`;
}

/** The words of a list a sign-in answered under `key`. */
const words = (value: unknown, key: string): string[] =>
    (getArray(value, key) ?? []).filter((one): one is string => typeof one === 'string');

const LoginForm: React.FC = () => {
    // Who signs in here. A contributed principal (slot `app.principals`)
    // signs in at its own address, and the form there is its own; everywhere
    // else the form is the tenant administrator's and offers no other.
    const principals = useSlot('app.principals');
    // Where every tenant has an address of its own (`app/ownAddress.ts`), it
    // is the address that says who: a tenant's is for its administrators only,
    // and the staff's for the contributed principal only.
    const address = addressIs();
    const principal = address === 'staff'
        ? principals[0]
        : address === 'tenant' ? undefined : principals.find((p) => openAt(p.signInForm.address));
    const adminType: AdminType = principal?.id ?? 'tenant';
    // Which tenant to sign in to is asked only where something contributes
    // the question (slot `app.sign-in`): the console's own form has no
    // tenant field and signs in without naming one. So does every console at
    // a tenant's own address.
    const contributedSignIn: SignInSlotItem | undefined = useSlot('app.sign-in')[0];
    const tenantSignIn = address === 'tenant' ? undefined : contributedSignIn;
    const initialTenant = tenantSignIn?.tenant.initial ?? '';
    const [credentials, setCredentials] = useState({
        username: '',
        password: '',
        tenant_id: initialTenant,
    });
    /** The tenant signed in to: the field's, trimmed, for a tenant administrator where the field is there. */
    const tenantOf = (type: AdminType): string | undefined =>
        type === 'tenant' && tenantSignIn ? credentials.tenant_id.trim() : undefined;
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState('');
    // After too many failed sign-ins of the account the sign-in answers a
    // challenge first (`lib/proofOfWork.ts`): a second or two of work.
    const [checking, setChecking] = useState(false);
    useEffect(() => onProofOfWork(setChecking), []);
    const [showPassword, setShowPassword] = useState(false);

    // A second factor is owed: the password was right, and this person has a
    // passkey, an app or recovery codes. The second step's token is the
    // cookie the password step set, which the page never sees.
    const [owed, setOwed] = useState<Owed | null>(null);

    // Setting one up is owed: administrators must have a second factor and
    // this one has none. No session was issued; the second-step cookie opens
    // the set-up, which ends in one.
    const [enrollment, setEnrollment] = useState<{ tenantName?: string; enrollWith: string[] } | null>(null);

    // Use the AuthProvider's login method
    const { login, complete2FALogin, gatewayClient } = useAuth();

    const handleLogin = async (e: React.FormEvent) => {
        e.preventDefault();
        setLoading(true);
        setError('');

        try {
            // Only pass tenant_id for tenant admins
            const tenantId = tenantOf(adminType);

            await login(
                credentials.username,
                credentials.password,
                adminType,
                tenantId
            );
        } catch (err) {
            // useAuth.login throws Error('2FA_REQUIRED') when a second
            // factor is owed. Go on to it instead of surfacing a login error.
            if (errorMessage(err, '') === '2FA_REQUIRED') {
                setOwed({
                    secondFactors: words(err, 'second_factors'),
                    passkeysAt: words(err, 'passkeys_at'),
                    passkeysOnly: isRecord(err) && err.passkeys_only === true,
                });
                setError('');
            } else if (errorMessage(err, '') === '2FA_ENROLLMENT_REQUIRED') {
                setEnrollment({
                    tenantName: getString(err, 'tenant_display_name'),
                    enrollWith: words(err, 'enroll_with'),
                });
                setError('');
            } else {
                console.error('Login error:', errorKind(err));
                setError(signInRefusalMessage(err) ?? errorMessage(err, 'Login failed'));
            }
        } finally {
            setLoading(false);
        }
    };

    const passkeyAttempt = useCallback(async (signIn: () => Promise<TwoFactorLoginSession>) => {
        setLoading(true);
        setError('');
        try {
            // Sets the state the password-only flow sets, so the session is usable immediately.
            complete2FALogin(await signIn(), adminType);
        } catch (err) {
            setError(signInRefusalMessage(err) ?? errorMessage(err, 'You were not signed in. Try again.'));
        } finally {
            setLoading(false);
        }
    // complete2FALogin is made anew at every render and does the same each time.
    // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [adminType]);
    const passkeysHere = whyNoPasskeysHere() === null;
    const signInWithPasskey = usePasskeySignIn(
        gatewayClient, adminType, loading || owed !== null || enrollment !== null || !passkeysHere, passkeyAttempt,
    );

    const handleInputChange = (field: 'username' | 'password' | 'tenant_id', value: string) => {
        setCredentials(prev => ({ ...prev, [field]: value }));
        if (error) setError(''); // Clear error when user starts typing
    };

    // --- 2FA enrolment view ---
    if (enrollment) {
        return (
            <div className="min-h-screen flex items-center justify-center bg-gradient-to-br bg-surface-alt">
                <div className="max-w-md w-full space-y-6 p-8 rounded-xl shadow-lg bg-surface-raised">
                    <div className="flex justify-center">
                        <BrutorLogo size="large" variant="auto" />
                    </div>
                    <TwoFactorEnrollmentStep
                        tenantName={enrollment.tenantName}
                        enrollWith={enrollment.enrollWith}
                        backLabel="Back to sign in"
                        onSignedIn={(session) => complete2FALogin(session, adminType, tenantOf(adminType))}
                        onBack={() => { setEnrollment(null); setError(''); }}
                    />
                </div>
            </div>
        );
    }

    // --- 2FA challenge view ---
    // After the password, if the administrator has a second factor. Going
    // back re-shows the password form.
    if (owed) {
        return (
            <div className="min-h-screen flex items-center justify-center bg-gradient-to-br bg-surface-alt">
                <div className="max-w-md w-full space-y-6 p-8 rounded-xl shadow-lg bg-surface-raised">
                    <div className="flex justify-center">
                        <BrutorLogo size="large" variant="auto" />
                    </div>
                    <SecondStep
                        owed={owed}
                        onAnswer={(answer) => {
                            if (answer.requires_2fa_enrollment === true) {
                                setEnrollment({ tenantName: getString(answer, 'tenant_display_name'), enrollWith: words(answer, 'enroll_with') });
                                setOwed(null);
                            } else if (typeof answer.csrf_token !== 'string') {
                                throw new Error('2FA verification failed');
                            } else {
                                // Sets the state the password-only flow sets, so the session is usable immediately.
                                complete2FALogin(answer, adminType, tenantOf(adminType));
                            }
                        }}
                        onBack={() => { setOwed(null); setError(''); }}
                    />
                </div>
            </div>
        );
    }

    return (
        <div className="min-h-screen flex items-center justify-center bg-gradient-to-br bg-surface-alt">
            <div className="max-w-md w-full space-y-8 p-8 rounded-xl shadow-lg bg-surface-raised">
                {/* Header with Brutor Logo */}
                <div className="text-center">
                    <div className="flex justify-center mb-6">
                        <BrutorLogo size="large" variant="auto" />
                    </div>
                    <h2 className="text-3xl font-bold text-secondary">
                        {productName()}
                    </h2>
                    <p className="mt-2 text-sm text-secondary">
                        Sign in to manage your AI Systems.
                    </p>
                </div>

                {/* Who this form signs in, where it is a contributed principal's */}
                {principal && (
                    <div className="text-center space-y-1 text-secondary">
                        <div className="flex items-center justify-center gap-2 text-sm font-medium">
                            <principal.signInForm.icon className="h-5 w-5" />
                            <span>{principal.label}</span>
                        </div>
                        <p className="text-xs">{principal.signInForm.hint}</p>
                    </div>
                )}

                {/* A passkey signs in with nothing typed */}
                {passkeysHere && (
                    <div className="space-y-4">
                        <div className="flex items-center gap-2">
                            <button
                                type="button"
                                onClick={asyncHandler(signInWithPasskey, 'sign in with a passkey')}
                                disabled={loading}
                                className="flex-1 flex items-center justify-center gap-2 py-2 px-4 bg-primary-600 hover:bg-primary-700 text-white rounded-md transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:ring-primary-500 disabled:opacity-50"
                            >
                                <KeyRound className="h-4 w-4" aria-hidden="true" /> Sign in with a passkey
                            </button>
                            <HelpTip
                                ariaLabel="Help: sign in with a passkey"
                                text="With your fingerprint, your face or the PIN of your device, and nothing to type. If you have no passkey yet, sign in with your password: you can add one then."
                            />
                        </div>
                        <p className="flex items-center gap-3 text-xs text-muted" aria-hidden="true">
                            <span className="flex-1 border-t border-default" /> or with your password <span className="flex-1 border-t border-default" />
                        </p>
                    </div>
                )}

                {/* Login Form */}
                <div className="mt-8 space-y-6">
                    <form onSubmit={asyncHandler(handleLogin, 'submit')} className="space-y-4">
                        {/* The tenant field, where one is contributed (only for tenant admins) */}
                        {adminType === 'tenant' && tenantSignIn && (
                            <tenantSignIn.tenant.Field
                                value={credentials.tenant_id}
                                onChange={(value) => handleInputChange('tenant_id', value)}
                                disabled={loading}
                            />
                        )}

                        {/* What a contributed principal says about its sign-in */}
                        {principal && <principal.signInForm.Note />}

                        {/* Username Field */}
                        <div>
                            <label htmlFor="username" className="block text-sm font-medium text-secondary mb-1">
                                Username *
                            </label>
                            <input
                                id="username"
                                type="text"
                                value={credentials.username}
                                onChange={(e) => handleInputChange('username', e.target.value)}
                                className="relative block w-full px-3 py-2 border border-strong rounded-md placeholder-gray-500 text-default bg-surface focus:outline-none focus:ring-2 focus:ring-primary-500 focus:border-primary-500 disabled:bg-surface-alt"
                                placeholder="Enter your username"
                                disabled={loading}
                                required
                                autoComplete={passkeysHere ? 'username webauthn' : 'username'}
                            />
                        </div>

                        {/* Password Field */}
                        <div>
                            <label htmlFor="password" className="block text-sm font-medium text-secondary mb-1">
                                Password *
                            </label>
                            <div className="relative">
                                <input
                                    id="password"
                                    type={showPassword ? "text" : "password"}
                                    value={credentials.password}
                                    onChange={(e) => handleInputChange('password', e.target.value)}
                                    className="relative block w-full px-3 py-2 pr-10 border border-strong rounded-md placeholder-gray-500 text-default bg-surface focus:outline-none focus:ring-2 focus:ring-primary-500 focus:border-primary-500 disabled:bg-surface-alt"
                                    placeholder="Enter your password"
                                    disabled={loading}
                                    required
                                    autoComplete="current-password"
                                />
                                <button
                                    type="button"
                                    onClick={() => setShowPassword(!showPassword)}
                                    disabled={loading}
                                    className="absolute inset-y-0 right-0 pr-3 flex items-center"
                                    title={showPassword ? "Hide password" : "Show password"}
                                >
                                    {showPassword ? (
                                        <EyeOff className="h-4 w-4 text-muted hover:text-secondary" />
                                    ) : (
                                        <Eye className="h-4 w-4 text-muted hover:text-secondary" />
                                    )}
                                </button>
                            </div>
                            {/* What somebody does who forgot it, where a way is contributed */}
                            {address === 'tenant' && contributedSignIn?.Forgotten && <contributedSignIn.Forgotten />}
                        </div>

                        {/* Error Message */}
                        {error && (
                            <div role="alert" className="flex items-center space-x-2 p-3 bg-red-50 border border-red-200 rounded-md">
                                <AlertCircle className="h-4 w-4 text-red-600 flex-shrink-0" />
                                <span className="text-sm text-red-700">{error}</span>
                            </div>
                        )}

                        {/* Submit Button */}
                        <button
                            type="submit"
                            disabled={
                                loading ||
                                !credentials.username ||
                                !credentials.password ||
                                (adminType === 'tenant' && tenantSignIn !== undefined && !credentials.tenant_id.trim())
                            }
                            className="w-full flex justify-center py-2 px-4 bg-primary-500 hover:bg-primary-600 text-white rounded-md transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
                        >
                            {loading ? (
                                <div className="flex items-center space-x-2">
                                    <Loader className="h-4 w-4 animate-spin" />
                                    <span>{checking ? 'Checking...' : 'Signing in...'}</span>
                                </div>
                            ) : (
                                <span>
                                    {principal ? principal.signInForm.submit : address === 'tenant' ? 'Sign in' : 'Sign in as Tenant Admin'}
                                    {adminType === 'tenant' && tenantSignIn && credentials.tenant_id && (
                                        <span className="ml-1 text-primary-100">({credentials.tenant_id})</span>
                                    )}
                                </span>
                            )}
                        </button>
                    </form>
                </div>

                {/* Footer */}
                <div className="text-center text-xs text-muted">
                    {/* No version before sign-in: it fingerprints the build. */}
                    <p>{productName()}</p>
                    {tenantSignIn && <p className="mt-1">{tenantSignIn.footer}</p>}
                </div>
            </div>
        </div>
    );
};

export default LoginForm;