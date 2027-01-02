/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * How the signed-in administrator signs in: their passkeys, an authenticator
 * app, and the recovery codes. Every change asks for a proof of now first
 * (./ProveItIsYou.tsx), and one thing is open at a time.
 */

import React, { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, KeyRound, Loader, Pencil, ShieldCheck, Smartphone, Trash2 } from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import { errorMessage } from '../../lib/narrow';
import { asyncHandler, runBackground } from '../../lib/asyncSafe';
import { createPasskey, whyNoPasskeysHere } from '../../lib/passkey';
import type { FreshProof } from '../../lib/freshProof';
import type { Passkey, PasskeyList, TwoFactorSetupSecret, TwoFactorStatus } from '../../lib/gatewayApi/auth';
import { HelpTip } from '../ui/HelpTip';
import { AboutPasskeys, AddPasskeyForm, FIELD, MAIN, Note, PLAIN, Problem } from './PasskeyPieces';
import { ProveItIsYou } from './ProveItIsYou';
import { RecoveryCodesPanel, TwoFactorQrStep } from './TwoFactorPieces';

interface TwoFactorSetupProps {
    onStatusChange?: (enabled: boolean) => void;
}

/** What is open. A question the browser was asked for a new passkey waits in `make`. */
type Open =
    | { is: 'nothing' }
    | { is: 'prove-add' }
    | { is: 'make'; options: unknown }
    | { is: 'remove'; passkey: Passkey }
    | { is: 'rename'; passkey: Passkey }
    | { is: 'prove-app' }
    | { is: 'scan'; qr: TwoFactorSetupSecret }
    | { is: 'remove-app' }
    | { is: 'new-codes' }
    | { is: 'codes'; codes: string[] };

const NOTHING: Open = { is: 'nothing' };
const day = (iso: string | null | undefined) => (iso ? new Date(iso).toLocaleDateString(undefined, { dateStyle: 'medium' }) : null);

const Group: React.FC<{ icon: React.ReactNode; title: string; help: string; state: string; children: React.ReactNode }> = ({
    icon, title, help, state, children,
}) => (
    <section aria-label={title} className="bg-surface border border-default rounded-lg p-5 space-y-4">
        <div className="flex items-start gap-3">
            {icon}
            <div>
                <div className="flex items-center gap-1">
                    <h3 className="text-base font-semibold text-default">{title}</h3>
                    <HelpTip text={help} ariaLabel={`Help: ${title}`} />
                </div>
                <p className="text-sm text-muted">{state}</p>
            </div>
        </div>
        {children}
    </section>
);

export function TwoFactorSetup({ onStatusChange }: TwoFactorSetupProps) {
    const { gatewayClient } = useAuth();
    const [status, setStatus] = useState<TwoFactorStatus | null>(null);
    const [list, setList] = useState<PasskeyList | null>(null);
    const [failed, setFailed] = useState('');
    const [open, setOpen] = useState<Open>(NOTHING);
    const [done, setDone] = useState('');
    const [code, setCode] = useState('');
    const [name, setName] = useState('');
    const [busy, setBusy] = useState(false);
    const [problem, setProblem] = useState('');

    const load = useCallback(
        () => Promise.all([gatewayClient.getTwoFactorStatus(), gatewayClient.listPasskeys()]).then(
            ([now, mine]) => {
                setStatus(now);
                setList(mine);
                setFailed('');
                return now;
            },
            // Unknown is not "off": nothing is offered that would misreport
            // an account that may already be protected.
            (error: unknown) => {
                setFailed(errorMessage(error, 'How you sign in could not be read.'));
                return null;
            },
        ),
        [gatewayClient],
    );
    useEffect(() => runBackground(load(), 'read the second factors'), [load]);

    const show = (next: Open) => {
        setOpen(next);
        setCode('');
        setProblem('');
        setDone('');
    };
    /** Something changed: read it all again, and say what happened. */
    const changed = async (words: string, codes: string[] = []) => {
        const now = await load();
        if (now) onStatusChange?.(now.enabled || now.passkeys > 0);
        show(codes.length > 0 ? { is: 'codes', codes } : NOTHING);
        setDone(words);
    };

    const verify = async () => {
        setBusy(true);
        setProblem('');
        try {
            const answer = await gatewayClient.verifyTwoFactorSetup(code);
            await changed('Your authenticator app is set up.', answer.recovery_codes ?? []);
        } catch (error) {
            setProblem(errorMessage(error, 'Invalid code. Try again.'));
        } finally {
            setBusy(false);
        }
    };
    const rename = async (event: React.FormEvent, passkey: Passkey) => {
        event.preventDefault();
        setBusy(true);
        try {
            await gatewayClient.renamePasskey(passkey.id, name.trim());
            await changed('The passkey has its new name.');
        } catch (error) {
            setProblem(errorMessage(error, 'The name was not changed.'));
        } finally {
            setBusy(false);
        }
    };

    if (failed) {
        return (
            <div className="bg-surface border border-default rounded-lg p-5 space-y-3">
                <Problem>{failed}</Problem>
                <button type="button" onClick={asyncHandler(load, 'read the second factors')} className={PLAIN}>Retry</button>
            </div>
        );
    }
    if (status === null || list === null) {
        return (
            <div role="status" className="flex items-center gap-2 text-muted">
                <Loader className="w-4 h-4 animate-spin" aria-hidden="true" /> Loading how you sign in...
            </div>
        );
    }

    const here = window.location.hostname;
    const idle = open.is === 'nothing';
    const codesLeft = status.recovery_codes_remaining;
    const main = list.console_address;
    const moved = main && main !== here && !list.passkeys.some((one) => one.address === main);
    const cancel = () => show(NOTHING);

    return (
        <div className="space-y-6">
            <p role="status" className={done ? 'text-sm text-green-700 dark:text-green-400' : 'sr-only'}>{done}</p>

            {!status.enabled && status.passkeys === 0 && (
                <Note>Your password alone signs you in. Add a passkey: a stolen password is then worth nothing.</Note>
            )}

            {open.is === 'codes' && (
                <section aria-label="New recovery codes" className="bg-surface border border-default rounded-lg p-5">
                    <RecoveryCodesPanel codes={open.codes} onDone={cancel} />
                </section>
            )}

            <Group
                icon={<KeyRound className="w-6 h-6 text-primary-600" aria-hidden="true" />}
                title="Passkeys"
                help="A passkey signs you in by itself, with your fingerprint, your face or the PIN of your device. Nothing can be copied or typed into a false page. Add one on every device you use."
                state={list.passkeys.length === 0 ? 'You have none yet.' : `You have ${list.passkeys.length} of at most ${list.most}.`}
            >
                {moved && (
                    <Note>
                        Your organization&rsquo;s console has a new address: <strong className="break-all">{main}</strong>. Your passkeys work
                        here, at the old one, and not there. While you can, set up an authenticator app or make new recovery codes below:
                        with one of them you sign in at the new address, and add a passkey there.
                    </Note>
                )}
                {list.passkeys.length > 0 && (
                    <ul className="divide-y divide-default border border-default rounded-md">
                        {list.passkeys.map((one) => (
                            <li key={one.id} className="p-3 space-y-3">
                                <div className="flex flex-wrap items-center justify-between gap-2">
                                    <div className="min-w-0">
                                        <p className="text-sm font-medium text-default break-words">{one.name}</p>
                                        <p className="text-xs text-muted">
                                            Added {day(one.created_at)}{one.last_used_at ? `, last used ${day(one.last_used_at)}` : ', not used yet'}
                                            {one.synced && ', kept by your device’s maker for your other devices too'}
                                        </p>
                                        {one.address !== here && (
                                            <p className="mt-1 flex items-center gap-1 text-xs text-amber-700 dark:text-amber-400">
                                                <AlertTriangle className="w-3.5 h-3.5 flex-shrink-0" aria-hidden="true" /> Works at {one.address} only, not here.
                                            </p>
                                        )}
                                    </div>
                                    {idle && (
                                        <div className="flex gap-2">
                                            <button type="button" className={PLAIN} aria-label={`Rename the passkey ${one.name}`}
                                                onClick={() => { show({ is: 'rename', passkey: one }); setName(one.name); }}>
                                                <Pencil className="w-4 h-4" aria-hidden="true" /> Rename
                                            </button>
                                            <button type="button" className={PLAIN} aria-label={`Remove the passkey ${one.name}`} onClick={() => show({ is: 'remove', passkey: one })}>
                                                <Trash2 className="w-4 h-4" aria-hidden="true" /> Remove
                                            </button>
                                        </div>
                                    )}
                                </div>
                                {open.is === 'rename' && open.passkey.id === one.id && (
                                    <form className="flex flex-wrap items-center gap-2" onSubmit={asyncHandler((e: React.FormEvent) => rename(e, one), 'rename a passkey')}>
                                        <input aria-label="New name" className={`${FIELD} sm:w-64`} value={name} maxLength={60} autoFocus required onChange={(e) => setName(e.target.value)} />
                                        <button type="submit" className={MAIN} disabled={busy || name.trim() === ''}>Save</button>
                                        <button type="button" className={PLAIN} onClick={cancel}>Cancel</button>
                                        {problem && <Problem>{problem}</Problem>}
                                    </form>
                                )}
                                {open.is === 'remove' && open.passkey.id === one.id && (
                                    <ProveItIsYou act="remove_passkey" button="Remove" danger onCancel={cancel}
                                        onProved={async (proof: FreshProof) => {
                                            await gatewayClient.removePasskey(one.id, proof);
                                            await changed(`The passkey ${one.name} is removed. Your other sessions were signed out.`);
                                        }}>
                                        <p>
                                            It stops working at once, and every other session of yours is signed out. Delete it on the device as
                                            well, or the device goes on offering it.
                                        </p>
                                    </ProveItIsYou>
                                )}
                            </li>
                        ))}
                    </ul>
                )}
                {idle && (list.passkeys.length === 0 && <AboutPasskeys />)}
                {idle && (whyNoPasskeysHere() !== null
                    ? <Note>{whyNoPasskeysHere()}</Note>
                    : list.passkeys.length < list.most && (
                        <button type="button" className={MAIN} onClick={() => show({ is: 'prove-add' })}>
                            <KeyRound className="w-4 h-4" aria-hidden="true" /> Add a passkey
                        </button>
                    ))}
                {open.is === 'prove-add' && (
                    <ProveItIsYou act="add_passkey" button="Go on" onCancel={cancel}
                        onProved={async (proof) => show({ is: 'make', options: await gatewayClient.askToAddPasskey(proof) })} />
                )}
                {open.is === 'make' && (
                    <AddPasskeyForm
                        aside={<button type="button" className={PLAIN} onClick={cancel}>Cancel</button>}
                        onAdd={async (called) => {
                            const answer = await gatewayClient.addPasskey(called, await createPasskey(open.options));
                            await changed(`The passkey ${called} is added. It signs you in from now on.`, answer.recovery_codes);
                        }}
                    />
                )}
            </Group>

            <Group
                icon={<Smartphone className={`w-6 h-6 ${status.enabled ? 'text-green-500' : 'text-muted'}`} aria-hidden="true" />}
                title="Authenticator app"
                help="An app on your phone that shows a new code of six digits every half minute, such as Google Authenticator, Microsoft Authenticator or 1Password. You type the code after your password."
                state={status.enabled ? 'On: after your password you can type a code of your app.' : status.passkeys_only ? 'Not used: your organization takes passkeys only.' : 'Off'}
            >
                {idle && !status.enabled && !status.passkeys_only && (
                    <button type="button" className={status.passkeys > 0 ? PLAIN : MAIN} onClick={() => show({ is: 'prove-app' })}>Set up an app</button>
                )}
                {idle && status.enabled && (
                    <button type="button" className={PLAIN} onClick={() => show({ is: 'remove-app' })}>
                        <Trash2 className="w-4 h-4" aria-hidden="true" /> Remove the app
                    </button>
                )}
                {open.is === 'prove-app' && (
                    <ProveItIsYou act="set_up_app" button="Go on" onCancel={cancel}
                        onProved={async (proof) => show({ is: 'scan', qr: await gatewayClient.startTwoFactorSetup(proof) })} />
                )}
                {open.is === 'scan' && (
                    <>
                        {problem && <Problem>{problem}</Problem>}
                        <TwoFactorQrStep qr={open.qr} code={code} onCodeChange={setCode} onVerify={asyncHandler(verify, 'verify the app')} onCancel={cancel} loading={busy} />
                    </>
                )}
                {open.is === 'remove-app' && (
                    <ProveItIsYou act="remove_app" button="Remove the app" danger onCancel={cancel}
                        onProved={async (proof) => {
                            await gatewayClient.disableTwoFactor(proof);
                            await changed('The authenticator app is removed. Your other sessions were signed out.');
                        }}>
                        <p>Its codes stop working at once, and every other session of yours is signed out.</p>
                    </ProveItIsYou>
                )}
            </Group>

            {(status.enabled || status.passkeys > 0) && (
                <Group
                    icon={<ShieldCheck className="w-6 h-6 text-primary-600" aria-hidden="true" />}
                    title="Recovery codes"
                    help="For the day you lose your phone or computer. Each code signs you in once, after your password. Keep them where you do not keep the password."
                    state={codesLeft === 1 ? '1 recovery code left' : `${codesLeft} recovery codes left`}
                >
                    {codesLeft <= 2 && idle && <Note>You have few left. Make new ones now.</Note>}
                    {idle && <button type="button" className={PLAIN} onClick={() => show({ is: 'new-codes' })}>Make new recovery codes</button>}
                    {open.is === 'new-codes' && (
                        <ProveItIsYou act="new_recovery_codes" button="Make new codes" onCancel={cancel}
                            onProved={async (proof) => {
                                const answer = await gatewayClient.regenerateRecoveryCodes(proof);
                                await changed('You have new recovery codes. The old ones do not work any more.', answer.recovery_codes ?? []);
                            }}>
                            <p>Your old recovery codes, used or not, stop working.</p>
                        </ProveItIsYou>
                    )}
                </Group>
            )}
        </div>
    );
}
