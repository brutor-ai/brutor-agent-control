/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The second step of a sign-in: the password was right, and a passkey or a
 * code is owed. What this person has here is what the password step said
 * (`second_factors`), a passkey first. A passkey that belongs to another
 * address of the console (the organization's name changed) is named, with
 * where it works.
 */

import React, { useEffect, useId, useRef, useState } from 'react';
import { KeyRound, Loader } from 'lucide-react';
import { useAuth } from '../hooks/useAuth';
import { signInRefusalMessage } from '../lib/accountLock';
import { asyncHandler } from '../lib/asyncSafe';
import { errorMessage } from '../lib/narrow';
import { askForPasskey, whyNoPasskeysHere } from '../lib/passkey';
import type { TwoFactorLoginSession } from '../lib/gatewayApi/auth';
import { HelpTip } from './ui/HelpTip';
import { FIELD, MAIN, Note, PLAIN, Problem } from './users/PasskeyPieces';

export interface Owed {
    secondFactors: string[];
    passkeysAt: string[];
    passkeysOnly: boolean;
}

interface SecondStepProps {
    owed: Owed;
    /** What the step was answered with: a session, or that a passkey has to be added first. */
    onAnswer: (answer: TwoFactorLoginSession) => void;
    onBack: () => void;
}

const SecondStep: React.FC<SecondStepProps> = ({ owed, onAnswer, onBack }) => {
    const { gatewayClient } = useAuth();
    const { secondFactors, passkeysAt, passkeysOnly } = owed;
    const passkey = secondFactors.includes('passkey') && whyNoPasskeysHere() === null;
    const app = secondFactors.includes('totp');
    const recovery = secondFactors.includes('recovery_code');
    const [typing, setTyping] = useState(false);
    const [code, setCode] = useState('');
    const [busy, setBusy] = useState(false);
    const [problem, setProblem] = useState('');
    const heading = useRef<HTMLHeadingElement>(null);
    const id = useId();
    useEffect(() => { heading.current?.focus(); }, []);

    const give = async (step: () => Promise<TwoFactorLoginSession>) => {
        setBusy(true);
        setProblem('');
        try {
            onAnswer(await step());
        } catch (error) {
            setProblem(signInRefusalMessage(error) ?? errorMessage(error, 'Invalid 2FA code'));
            setBusy(false);
        }
    };
    const withPasskey = () =>
        give(async () => gatewayClient.completeSignInWithPasskey(await askForPasskey(await gatewayClient.askForSecondStepPasskey())));
    const withCode = (event: React.FormEvent) => {
        event.preventDefault();
        return give(() => gatewayClient.completeTwoFactorLogin(code));
    };
    const label = app ? 'Code' : 'Recovery code';

    return (
        <div className="space-y-5">
            <div className="text-center">
                <h2 ref={heading} tabIndex={-1} className="text-2xl font-bold text-secondary focus:outline-none">Two-Factor Authentication</h2>
                <p className="mt-2 text-sm text-secondary">Your password was right. Now show that it is really you.</p>
            </div>
            {passkeysAt.length > 0 && !passkey && (
                <Note>
                    Your passkey belongs to another address of this console: {passkeysAt.map((host, i) => (
                        <React.Fragment key={host}>{i > 0 && ', '}<a className="underline break-all" href={`https://${host}`}>{host}</a></React.Fragment>
                    ))}. It works there as before. To use this address, sign in here with
                    {app ? ' a code' : ' a recovery code'}, and add a passkey in your own profile, under Security.
                </Note>
            )}
            {passkeysOnly && !passkey && (
                <Note>Your organization takes passkeys only. {app || recovery ? 'A code lets you in once more, to add one.' : ''}</Note>
            )}
            {secondFactors.length === 0 && (
                <Note>There is nothing left that signs you in here. Ask another administrator to reset your second factor, under Admin Users. If there is none, whoever runs this installation can.</Note>
            )}
            {problem && <Problem>{problem}</Problem>}
            {passkey && (
                <div className="space-y-2">
                    <button type="button" autoFocus className={`${MAIN} w-full`} disabled={busy} onClick={asyncHandler(withPasskey, 'second step with a passkey')}>
                        {busy && !typing ? <Loader className="h-4 w-4 animate-spin" aria-hidden="true" /> : <KeyRound className="h-4 w-4" aria-hidden="true" />}
                        {busy && !typing ? 'Look at the window of your browser' : 'Use your passkey'}
                    </button>
                    {!typing && (app || recovery) && (
                        <button type="button" className={`${PLAIN} w-full`} disabled={busy} onClick={() => setTyping(true)}>
                            {app ? 'Type a code instead' : 'Use a recovery code instead'}
                        </button>
                    )}
                </div>
            )}
            {(app || recovery) && (!passkey || typing) && (
                <form onSubmit={asyncHandler(withCode, 'submit')} className="space-y-4">
                    <div>
                        <div className="flex items-center gap-1 mb-1">
                            <label htmlFor={id} className="text-sm font-medium text-secondary">{label}</label>
                            <HelpTip
                                ariaLabel={`Help: ${label}`}
                                text={app
                                    ? 'The six digits your authenticator app shows now, or one of your recovery codes. A code works once: if you just used it, wait for the next.'
                                    : 'One of the codes you kept when you set up your sign-in. Each works once.'}
                            />
                        </div>
                        <input
                            id={id}
                            type="text"
                            value={code}
                            onChange={(e) => setCode(e.target.value.replace(/\s/g, '').slice(0, 20))}
                            className={`${FIELD} text-center text-lg tracking-widest font-mono`}
                            placeholder={app ? '000000' : 'XXXX-XXXX-XXXX'}
                            autoFocus
                            disabled={busy}
                            autoComplete="one-time-code"
                            inputMode="text"
                        />
                        <p className="mt-1 text-xs text-muted">{app ? 'From your authenticator app, or a recovery code.' : 'Letters and digits; dashes do not matter.'}</p>
                    </div>
                    <button type="submit" disabled={busy || code.length < 6} className={`${passkey ? PLAIN : MAIN} w-full`}>
                        {busy && <Loader className="h-4 w-4 animate-spin" aria-hidden="true" />}
                        {busy ? 'Verifying...' : 'Verify and sign in'}
                    </button>
                </form>
            )}
            <button type="button" onClick={onBack} className="w-full text-sm text-muted hover:text-secondary">Back to sign in</button>
        </div>
    );
};

export default SecondStep;
