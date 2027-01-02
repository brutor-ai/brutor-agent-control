/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "Show that it is you": the proof of now that a change of how somebody signs
 * in, or of what the organization asks of its administrators, takes. An open
 * session is not enough for it (the Control Plane refuses without:
 * `428 fresh_proof_required`).
 *
 * Offers what the person has, a passkey first. `onProved` does the act with
 * the proof; what it throws is shown here, and the person tries again.
 */

import React, { useEffect, useId, useRef, useState } from 'react';
import { KeyRound, Loader, ShieldAlert } from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import { asyncHandler, runBackground } from '../../lib/asyncSafe';
import { errorMessage } from '../../lib/narrow';
import { askForPasskey, whyNoPasskeysHere } from '../../lib/passkey';
import type { FreshProof, ProvedAct } from '../../lib/freshProof';
import { HelpTip } from '../ui/HelpTip';
import { DANGER, FIELD, MAIN, Note, PLAIN, Problem } from './PasskeyPieces';

/** Acts that decide for others, take everything there is or open the network: a recovery code does not do for them. */
const NOT_WITH_A_RECOVERY_CODE: readonly ProvedAct[] = ['change_policy', 'approve_recovery', 'download_export', 'private_networks', 'allow_address'];
/** Nor a password alone: a second factor comes first. */
const NOT_WITH_A_PASSWORD: readonly ProvedAct[] = ['download_export', 'private_networks'];

interface ProveItIsYouProps {
    act: ProvedAct;
    /** The id of the one thing it is about, where the act names one. */
    about?: string;
    /** Why it is asked again, behind the information mark. */
    why?: string;
    /** What is about to happen, said above the ways to prove. */
    children?: React.ReactNode;
    /** The words of the button that does it. */
    button: string;
    danger?: boolean;
    /** Only a passkey will do. */
    passkeyOnly?: boolean;
    onProved: (proof: FreshProof) => Promise<void>;
    onCancel: () => void;
}

export const ProveItIsYou: React.FC<ProveItIsYouProps> = ({
    act, about, children, button, danger = false, passkeyOnly = false, onProved, onCancel,
    why = 'Somebody who finds your computer unlocked, or steals your session, must not be able to change how you sign in. So this asks again, every time.',
}) => {
    const { gatewayClient } = useAuth();
    const [methods, setMethods] = useState<string[] | null>(null);
    const [typing, setTyping] = useState(false);
    const [typed, setTyped] = useState('');
    const [busy, setBusy] = useState(false);
    const [problem, setProblem] = useState('');
    const id = useId();
    const heading = useRef<HTMLHeadingElement>(null);

    useEffect(() => { heading.current?.focus(); }, []);
    useEffect(() => {
        runBackground(
            gatewayClient.getTwoFactorStatus().then(
                ({ prove_with }) => setMethods(prove_with.filter((way) => !(way === 'recovery_code' && NOT_WITH_A_RECOVERY_CODE.includes(act)))),
                (error: unknown) => setProblem(errorMessage(error, 'How you can prove it could not be read. Try again.')),
            ),
            'read the ways to prove',
        );
    }, [gatewayClient, act]);

    const give = async (proof: () => Promise<FreshProof>) => {
        setBusy(true);
        setProblem('');
        try {
            await onProved(await proof());
        } catch (error) {
            setProblem(errorMessage(error, 'It was not done. Try again.'));
            setTyped('');
        } finally {
            setBusy(false);
        }
    };
    const withPasskey = () => give(async () => ({ passkey: await askForPasskey(await gatewayClient.askForProof(act, about)) }));

    const has = (way: string) => methods?.includes(way) === true;
    const usesPasskey = has('passkey') && whyNoPasskeysHere() === null;
    const byPassword = has('password') && !NOT_WITH_A_PASSWORD.includes(act);
    const needsFactor = has('password') && !byPassword;
    const byCode = !passkeyOnly && (has('totp') || has('recovery_code'));
    const send = (event: React.FormEvent) => {
        event.preventDefault();
        return give(() => Promise.resolve(byPassword ? { current_password: typed } : { code: typed.trim() }));
    };
    const label = byPassword ? 'Your current password' : has('totp') ? 'Code of your authenticator app' : 'Recovery code';
    const act_ = danger ? DANGER : MAIN;

    return (
        <section aria-labelledby={`${id}-title`} className="p-4 space-y-4 border border-default rounded-lg bg-surface-alt">
            <h4 id={`${id}-title`} ref={heading} tabIndex={-1} className="flex items-center gap-2 text-sm font-semibold text-default focus:outline-none">
                <ShieldAlert className="w-4 h-4 text-primary-600" aria-hidden="true" /> Show that it is you
                <HelpTip
                    text={why}
                    ariaLabel="Help: why you are asked again"
                />
            </h4>
            {children && <div className="text-sm text-secondary space-y-2">{children}</div>}
            {problem && <Problem>{problem}</Problem>}
            {methods === null ? (
                !problem && <p role="status" className="text-sm text-muted">One moment</p>
            ) : (
                <>
                    {usesPasskey && (
                        <button type="button" className={act_} disabled={busy} onClick={asyncHandler(withPasskey, 'prove with a passkey')}>
                            {busy && !typing ? <Loader className="w-4 h-4 animate-spin" aria-hidden="true" /> : <KeyRound className="w-4 h-4" aria-hidden="true" />}
                            {busy && !typing ? 'Look at the window of your browser' : `${button} with your passkey`}
                        </button>
                    )}
                    {passkeyOnly && !usesPasskey && <Note>{whyNoPasskeysHere() ?? 'This takes a passkey, and you have none for this address yet. Add one first, in your own profile, under Security.'}</Note>}
                    {needsFactor && <Note>This takes a second factor, and you have none yet. Set up a passkey or an authenticator app in your own profile, under Security, and come back.</Note>}
                    {!needsFactor && !passkeyOnly && !usesPasskey && !byPassword && !byCode && (
                        <Note>You have nothing here to prove it with. If your passkey belongs to another address of the console, do this there. Another administrator can also reset your second factor.</Note>
                    )}
                    {usesPasskey && byCode && !typing && (
                        <button type="button" className={`${PLAIN} ml-2`} disabled={busy} onClick={() => setTyping(true)}>Type a code instead</button>
                    )}
                    {(byPassword || (byCode && (!usesPasskey || typing))) && (
                        <form onSubmit={asyncHandler(send, 'prove with a code')} className="space-y-3">
                            <div>
                                <div className="flex items-center gap-1 mb-1">
                                    <label htmlFor={id} className="text-sm font-medium text-default">{label}</label>
                                    <HelpTip
                                        text={byPassword
                                            ? 'You have no second factor yet, so your password is what shows that it is you.'
                                            : 'The six digits the app shows now' + (has('recovery_code') ? ', or one of your recovery codes, which is then used up' : '') + '. A code works once: if you just used it, wait for the next.'}
                                        ariaLabel={`Help: ${label}`}
                                    />
                                </div>
                                <input
                                    id={id} className={FIELD} value={typed} required autoFocus={typing} disabled={busy} maxLength={byPassword ? 1024 : 20}
                                    type={byPassword ? 'password' : 'text'} autoComplete={byPassword ? 'current-password' : 'one-time-code'}
                                    onChange={(e) => setTyped(e.target.value)}
                                />
                            </div>
                            <button type="submit" className={act_} disabled={busy || typed.trim().length < (byPassword ? 1 : 6)}>
                                {busy && <Loader className="w-4 h-4 animate-spin" aria-hidden="true" />} {button}
                            </button>
                        </form>
                    )}
                </>
            )}
            <button type="button" className="block text-sm text-muted hover:text-default underline" onClick={onCancel}>Cancel</button>
        </section>
    );
};
