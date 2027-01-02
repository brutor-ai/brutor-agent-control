/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Signing in with a passkey alone. While the sign-in form is open the browser
 * offers the passkeys it has below the user name; a button asks for one
 * openly. The browser takes one question at a time, so the quiet one rests
 * while anything else is going on.
 */

import { useCallback, useEffect } from 'react';
import type { GatewayApiClient } from '../lib/gatewayApiClient';
import type { TwoFactorLoginSession } from '../lib/gatewayApi/auth';
import { errorKind } from '../lib/narrow';
import { runBackground } from '../lib/asyncSafe';
import { askForPasskey, canOfferQuietly, PasskeyNotUsed, type PasskeyAnswer } from '../lib/passkey';

/** The Control Plane takes an answer for five minutes; an open page asks anew before that. */
const ASK_AGAIN_MS = 4 * 60_000;

export function usePasskeySignIn(
    client: GatewayApiClient,
    adminType: string,
    resting: boolean,
    /** Runs a sign-in: shows that it is going on, and what it was refused with. */
    attempt: (signIn: () => Promise<TwoFactorLoginSession>) => Promise<void>,
): () => Promise<void> {
    const signInWith = useCallback(
        (credential: () => Promise<PasskeyAnswer>) => attempt(async () => client.signInWithPasskey(await credential(), adminType)),
        [attempt, client, adminType],
    );

    useEffect(() => {
        if (resting) return;
        const ended = new AbortController();
        const offer = async () => {
            if (!(await canOfferQuietly())) return;
            while (!ended.signal.aborted) {
                const round = new AbortController();
                const stop = () => round.abort();
                ended.signal.addEventListener('abort', stop, { once: true });
                const timer = setTimeout(stop, ASK_AGAIN_MS);
                try {
                    const credential = await askForPasskey(await client.askForSignInPasskey(), round.signal);
                    // Refused: offered again. Signed in: this page is gone, which ends the loop.
                    if (!ended.signal.aborted) await signInWith(() => Promise.resolve(credential));
                } catch (error) {
                    // The round is over: the next one. Otherwise the browser or the Control Plane does
                    // not want to; the button is still there.
                    if (!round.signal.aborted) {
                        if (!(error instanceof PasskeyNotUsed)) console.warn('Passkeys are not offered below the fields:', errorKind(error));
                        return;
                    }
                } finally {
                    clearTimeout(timer);
                    ended.signal.removeEventListener('abort', stop);
                }
            }
        };
        runBackground(offer(), 'offer passkeys');
        return () => ended.abort();
    }, [client, resting, signInWith]);

    return useCallback(() => signInWith(async () => askForPasskey(await client.askForSignInPasskey())), [client, signInWith]);
}
