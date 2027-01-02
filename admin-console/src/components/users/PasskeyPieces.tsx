/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The pieces a passkey is made with, shared by everywhere that does it: the
 * signed-in administrator's own page, the sign-in that requires one, and an
 * invitation.
 */

import React, { useId, useState } from 'react';
import { AlertTriangle, Info, KeyRound, Loader } from 'lucide-react';
import { asyncHandler } from '../../lib/asyncSafe';
import { nameOfThisDevice, whyNoPasskeysHere } from '../../lib/passkey';
import { HelpTip } from '../ui/HelpTip';

export const BUTTON =
    'inline-flex items-center justify-center gap-2 px-4 py-2 rounded-md text-sm transition-colors focus:outline-none ' +
    'focus-visible:ring-2 focus-visible:ring-offset-2 focus-visible:ring-primary-500 disabled:opacity-50';
export const MAIN = `${BUTTON} bg-primary-600 hover:bg-primary-700 text-white`;
export const PLAIN = `${BUTTON} border border-strong text-secondary hover:bg-surface-alt`;
export const DANGER = `${BUTTON} bg-red-600 hover:bg-red-700 text-white`;
export const FIELD =
    'w-full min-w-0 px-3 py-2 bg-surface border border-strong rounded-md text-default focus:outline-none focus:ring-2 focus:ring-primary-500';

/** What went wrong; read out when it appears. */
export const Problem: React.FC<{ children: React.ReactNode }> = ({ children }) => (
    <p role="alert" className="flex items-start gap-2 p-3 text-sm rounded-lg border border-red-200 dark:border-red-800 bg-red-50 dark:bg-red-900/20 text-red-700 dark:text-red-400">
        <AlertTriangle className="w-4 h-4 mt-0.5 flex-shrink-0" aria-hidden="true" /> <span>{children}</span>
    </p>
);

export const Note: React.FC<{ children: React.ReactNode }> = ({ children }) => (
    <p className="flex items-start gap-2 p-3 text-sm rounded-lg border border-default bg-surface-alt text-secondary">
        <Info className="w-4 h-4 mt-0.5 flex-shrink-0" aria-hidden="true" /> <span>{children}</span>
    </p>
);

/** What a passkey is, for somebody who has never heard of one. */
export const AboutPasskeys: React.FC = () => (
    <div className="space-y-2 text-sm text-secondary">
        <p>
            A passkey is a key that your device keeps for you. To use it, you touch the fingerprint reader, look into the
            camera or type the PIN of your device, as when you unlock it. There is nothing to remember, and a false page
            cannot trick you out of it.
        </p>
        <details>
            <summary className="cursor-pointer py-1">No fingerprint reader on this computer?</summary>
            <p className="mt-1">
                In the window your browser opens, choose your phone or tablet and scan the picture with it: then you
                confirm with the phone. The PIN of the computer works too, and so does a security key that has a PIN.
                Your fingerprint, face and PIN stay on your device. We never get them.
            </p>
        </details>
    </div>
);

interface AddPasskeyFormProps {
    /** Makes and stores it: opens the browser's window. Throws what the person has to read. */
    onAdd: (name: string) => Promise<void>;
    /** Beside the button. */
    aside?: React.ReactNode;
}

/** Name it, then make it. Where browsers have none, it says why instead. */
export const AddPasskeyForm: React.FC<AddPasskeyFormProps> = ({ onAdd, aside }) => {
    const [name, setName] = useState(nameOfThisDevice);
    const [busy, setBusy] = useState(false);
    const [problem, setProblem] = useState('');
    const id = useId();

    const notHere = whyNoPasskeysHere();
    if (notHere !== null) {
        return (
            <div className="space-y-3">
                <Note>{notHere}</Note>
                {aside}
            </div>
        );
    }
    const add = async (event: React.FormEvent) => {
        event.preventDefault();
        setProblem('');
        setBusy(true);
        try {
            await onAdd(name.trim());
        } catch (error) {
            setProblem(error instanceof Error ? error.message : 'The passkey was not added. Try again.');
        } finally {
            setBusy(false);
        }
    };
    return (
        <form onSubmit={asyncHandler(add, 'add a passkey')} className="space-y-3">
            <div>
                <div className="flex items-center gap-1 mb-1">
                    <label htmlFor={id} className="text-sm font-medium text-default">Name</label>
                    <HelpTip
                        text="To tell your passkeys apart later: the device or the security key that holds it. Only you see it, and you can change it."
                        ariaLabel="Help: the name of a passkey"
                    />
                </div>
                <input id={id} type="text" className={FIELD} value={name} maxLength={60} autoComplete="off" required
                    disabled={busy} onChange={(e) => setName(e.target.value)} />
            </div>
            {problem && <Problem>{problem}</Problem>}
            <div className="flex flex-wrap items-center gap-3">
                <button type="submit" className={MAIN} disabled={busy || name.trim() === ''}>
                    {busy ? <Loader className="w-4 h-4 animate-spin" aria-hidden="true" /> : <KeyRound className="w-4 h-4" aria-hidden="true" />}
                    {busy ? 'Look at the window of your browser' : 'Add a passkey'}
                </button>
                {aside}
            </div>
        </form>
    );
};
