/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A tenant whose administrators use passkeys only. What it does to whom is
 * said before it is switched on, and it is switched with a passkey.
 */

import React, { useCallback, useEffect, useState } from 'react';
import { useAuth } from '../../hooks/useAuth';
import { asyncHandler, runBackground } from '../../lib/asyncSafe';
import { errorMessage } from '../../lib/narrow';
import type { PasskeysOnly } from '../../lib/gatewayApi/auth';
import { HelpTip } from '../ui/HelpTip';
import { Note, PLAIN, Problem } from '../users/PasskeyPieces';
import { ProveItIsYou } from '../users/ProveItIsYou';

const names = (list: string[]) => (list.length < 2 ? list.join('') : `${list.slice(0, -1).join(', ')} and ${list[list.length - 1]}`);
const day = (iso: string) => new Date(iso).toLocaleDateString(undefined, { dateStyle: 'long' });

export const PasskeysOnlyCard: React.FC = () => {
    const { gatewayClient } = useAuth();
    const [rule, setRule] = useState<PasskeysOnly | null>(null);
    const [asking, setAsking] = useState(false);
    const [problem, setProblem] = useState('');

    const load = useCallback(
        () => gatewayClient.getPasskeysOnly().then(
            (answer) => { setRule(answer); setProblem(''); },
            (error: unknown) => setProblem(errorMessage(error, 'Whether administrators use passkeys only could not be read.')),
        ),
        [gatewayClient],
    );
    useEffect(() => runBackground(load(), 'read passkeys only'), [load]);

    const over = rule?.app_until ? new Date(rule.app_until) <= new Date() : false;
    return (
        <section aria-label="Passkeys only" className="space-y-3 border-t border-default pt-6 mt-6 text-sm text-secondary">
            <div className="flex items-center gap-1">
                <h3 className="text-sm font-medium text-default">Passkeys only, for administrators</h3>
                <HelpTip
                    title="Passkeys only"
                    text="A code of an authenticator app can be asked for on a false page, and typed there. A passkey cannot. Switch this on when every administrator who can help others has one."
                    ariaLabel="Help: passkeys only"
                />
            </div>
            {problem && (
                <>
                    <Problem>{problem}</Problem>
                    <button type="button" className={PLAIN} onClick={asyncHandler(load, 'read passkeys only')}>Retry</button>
                </>
            )}
            {rule && (
                <>
                    <p>
                        <strong className="text-default">{rule.on ? 'On.' : 'Off.'}</strong>{' '}
                        {rule.on
                            ? 'Administrators sign in with passkeys only. Codes of an authenticator app are not accepted.'
                            : 'Administrators use a passkey, or their password with a code of an authenticator app.'}
                    </p>
                    {rule.on && rule.others_without.length > 0 && rule.app_until && (
                        <Note>
                            Without a passkey: {names(rule.others_without)}.{' '}
                            {over
                                ? 'Their time to add one has ended. Reset their second factor under Admin Users, or switch this off and on again to give them the time anew.'
                                : `They can sign in with password and app until ${day(rule.app_until)}, only to add one.`}
                        </Note>
                    )}
                    {!rule.on && rule.must_first.length > 0 ? (
                        <p>
                            You can switch it on when every administrator who can reset another&rsquo;s second factor has a passkey.
                            Without one: <strong className="text-default">{names(rule.must_first)}</strong>.
                        </p>
                    ) : !asking ? (
                        <button type="button" className={PLAIN} onClick={() => setAsking(true)}>{rule.on ? 'Switch off' : 'Switch on'}</button>
                    ) : (
                        <ProveItIsYou
                            act="change_policy"
                            passkeyOnly
                            danger={rule.on}
                            button={rule.on ? 'Switch off' : 'Switch on'}
                            onCancel={() => setAsking(false)}
                            onProved={async (proof) => {
                                setRule(rule.on ? await gatewayClient.switchPasskeysOnlyOff(proof) : await gatewayClient.switchPasskeysOnlyOn(proof));
                                setAsking(false);
                            }}
                        >
                            {rule.on ? (
                                <p>Your administrators may use authenticator apps again. Each of them is told by e-mail, where e-mail is set up.</p>
                            ) : (
                                <ul className="list-disc pl-5 space-y-1">
                                    <li>Every administrator who signed in without a passkey is signed out, and so is every CLI session.</li>
                                    <li>
                                        {rule.others_without.length === 0
                                            ? 'Everybody has a passkey, so nobody has to do anything.'
                                            : `${names(rule.others_without)}: no passkey yet. For ${rule.days} days they can still sign in with password and app, only to add one. After that they need your help.`}
                                    </li>
                                    <li>Whoever joins later adds a passkey first.</li>
                                    <li>A recovery code still works, together with the password, but only to add a new passkey.</li>
                                </ul>
                            )}
                        </ProveItIsYou>
                    )}
                </>
            )}
        </section>
    );
};
