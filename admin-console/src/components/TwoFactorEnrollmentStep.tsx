/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Setting up a second factor at sign-in.
 *
 * Administrators must have one and this one has none, so the password was
 * answered with a token for this step (a cookie) instead of a session. A
 * passkey is offered first, and an authenticator app where that does not work
 * or is preferred; either ends in the session and the recovery codes. The same
 * step comes after a code where the organization takes passkeys only: then a
 * passkey is all there is, and the old recovery codes go on.
 *
 * The recovery codes are returned once. They are shown here BEFORE the session
 * is handed to the caller: installing a session unmounts the sign-in form,
 * and the codes would never be seen.
 */

import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Loader, ShieldCheck } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { signInRefusalMessage } from '../lib/accountLock';
import { errorMessage } from '../lib/narrow';
import { asyncHandler, runBackground } from '../lib/asyncSafe';
import { createPasskey, whyNoPasskeysHere } from '../lib/passkey';
import type { TwoFactorEnrollmentSession, TwoFactorEnrollmentSetup } from '../lib/gatewayApi/auth';
import { AboutPasskeys, AddPasskeyForm, Note, PLAIN, Problem } from './users/PasskeyPieces';
import { RecoveryCodesPanel, TwoFactorQrStep } from './users/TwoFactorPieces';

interface TwoFactorEnrollmentStepProps {
    /** Whose rule it is, when the sign-in answer said. */
    tenantName?: string;
    /** What can be set up, best first; none said: an app. */
    enrollWith?: string[];
    /** Label of the way back to the password form. */
    backLabel: string;
    /** The enrolment is complete and the recovery codes were shown. */
    onSignedIn: (session: TwoFactorEnrollmentSession) => void;
    onBack: () => void;
}

const TwoFactorEnrollmentStep: React.FC<TwoFactorEnrollmentStepProps> = ({
    tenantName,
    enrollWith = ['totp'],
    backLabel,
    onSignedIn,
    onBack,
}) => {
    const { gatewayClient } = useAuth();
    const passkeys = enrollWith.includes('passkey');
    const app = enrollWith.includes('totp');
    const notHere = whyNoPasskeysHere();
    const [withApp, setWithApp] = useState(!passkeys || (app && notHere !== null));
    const [setup, setSetup] = useState<TwoFactorEnrollmentSetup | null>(null);
    const [session, setSession] = useState<TwoFactorEnrollmentSession | null>(null);
    const [code, setCode] = useState('');
    const [loading, setLoading] = useState(false);
    const [error, setError] = useState('');
    const heading = useRef<HTMLHeadingElement>(null);
    // One setup per enrolment step (the second step's token is the cookie
    // the sign-in set): every call replaces the pending secret, so a second
    // one (React runs effects twice in development) would invalidate the QR
    // code already on screen.
    const started = useRef(false);

    useEffect(() => { heading.current?.focus(); }, [withApp, session]);

    useEffect(() => {
        if (!withApp || started.current) return;
        started.current = true;
        runBackground(
            gatewayClient
                .startTwoFactorEnrollment()
                .then(setSetup)
                .catch((e: unknown) =>
                    setError(signInRefusalMessage(e) ?? errorMessage(e, 'Could not start two-factor setup. Please sign in again.')),
                ),
            'start 2FA enrolment',
        );
    }, [gatewayClient, withApp]);

    const accept = useCallback((answer: TwoFactorEnrollmentSession) => {
        if (typeof answer?.csrf_token !== 'string') {
            throw new Error('The sign-in did not complete. Please sign in again.');
        }
        if ((answer.recovery_codes ?? []).length === 0) onSignedIn(answer);
        else setSession(answer);
    }, [onSignedIn]);

    const verify = async () => {
        setError('');
        setLoading(true);
        try {
            accept(await gatewayClient.completeTwoFactorEnrollment(code));
        } catch (e) {
            setError(signInRefusalMessage(e) ?? errorMessage(e, 'Invalid code. Try again.'));
        } finally {
            setLoading(false);
        }
    };
    const addPasskey = async (name: string) => {
        const credential = await createPasskey(await gatewayClient.askToEnrollPasskey());
        accept(await gatewayClient.enrollPasskey(name, credential));
    };

    const who = tenantName || 'Your organization';
    const back = (
        <button type="button" onClick={onBack} className="text-sm text-muted hover:text-secondary underline">{backLabel}</button>
    );

    return (
        <div className="space-y-4" data-testid="two-factor-enrollment">
            <div className="text-center">
                <h2 ref={heading} tabIndex={-1} className="flex items-center justify-center gap-2 mb-2 text-lg font-semibold text-secondary focus:outline-none">
                    <ShieldCheck className="w-5 h-5 text-primary-600" aria-hidden="true" />
                    {session ? 'Keep your recovery codes' : withApp ? 'Set up an authenticator app' : 'Add a passkey'}
                </h2>
                {!session && (
                    <p className="text-sm text-secondary">
                        {!app
                            ? `The administrators of ${tenantName || 'your organization'} use passkeys only. Add one now, and from then on you sign in with it.`
                            : `Passwords are stolen every day. So ${who === 'Your organization' ? 'your organization' : who} asks every administrator for more than a password. Set it up once, now.`}
                    </p>
                )}
            </div>

            {error && <Problem>{error}</Problem>}

            {session ? (
                <>
                    <p className="text-sm text-secondary text-center">
                        {withApp ? 'From now on you sign in with your password and a code.' : 'From now on you sign in with your passkey.'}
                    </p>
                    <RecoveryCodesPanel
                        codes={session.recovery_codes ?? []}
                        onDone={() => onSignedIn(session)}
                        doneLabel="Continue to the console"
                    />
                </>
            ) : !withApp ? (
                <>
                    <AboutPasskeys />
                    <AddPasskeyForm onAdd={addPasskey} aside={back} />
                    {app && (
                        <section className="space-y-2 border-t border-default pt-4">
                            <h3 className="text-sm font-semibold text-default">If that does not work for you</h3>
                            <p className="text-sm text-secondary">
                                Use an authenticator app: you type your password and a code from your phone each time. You can add a passkey later.
                            </p>
                            <button type="button" className={PLAIN} onClick={() => { setError(''); setWithApp(true); }}>Use an authenticator app</button>
                        </section>
                    )}
                </>
            ) : (
                <>
                    {passkeys && notHere !== null && <Note>{notHere}</Note>}
                    {setup ? (
                        <TwoFactorQrStep
                            qr={setup}
                            code={code}
                            onCodeChange={(value) => { setCode(value); if (error) setError(''); }}
                            onVerify={asyncHandler(verify, 'verify 2FA enrolment')}
                            onCancel={onBack}
                            loading={loading}
                            cancelLabel={backLabel}
                        />
                    ) : (
                        <div className="space-y-4 text-center">
                            {!error && (
                                <div role="status" className="flex items-center justify-center gap-2 text-muted text-sm">
                                    <Loader className="w-4 h-4 animate-spin" aria-hidden="true" /> Preparing your QR code...
                                </div>
                            )}
                            {back}
                        </div>
                    )}
                    {passkeys && notHere === null && (
                        <button type="button" className="text-sm text-muted hover:text-secondary underline" onClick={() => { setError(''); setWithApp(false); }}>
                            Add a passkey instead
                        </button>
                    )}
                </>
            )}
        </div>
    );
};

export default TwoFactorEnrollmentStep;
