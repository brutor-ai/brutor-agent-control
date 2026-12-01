/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The proof of work a sign-in carries after too many failed sign-ins of the
 * account.
 *
 * Wrong answers never lock an administrator's account. After too many, the
 * Control Plane answers a password sign-in of that account with 428:
 *
 *     {"detail": {"code": "proof_of_work_required", "message": <text>,
 *                 "challenge": <string>, "difficulty_bits": <n>,
 *                 "algorithm": "sha256-leading-zero-bits", "expires_at": <unix seconds>}}
 *
 * and the sign-in is sent again with `proof_of_work: {challenge, nonce}`,
 * where SHA-256(`challenge` + ":" + `nonce`) begins with `difficulty_bits`
 * zero bits. The nonce is a hexadecimal counter. Finding one costs the
 * browser a second or two; it costs a script that guesses passwords the
 * same for every guess.
 *
 * `withProofOfWork` wraps a sign-in: it sends it, and when the answer is that
 * 428 it solves the challenge and sends it again. Whoever shows the sign-in
 * listens with `onProofOfWork` to say that it is working.
 */

import { getNumber, getString } from './narrow';
import { serverRefusal } from './serverRefusal';

export const PROOF_OF_WORK_REQUIRED = 'proof_of_work_required';
export const PROOF_OF_WORK_ALGORITHM = 'sha256-leading-zero-bits';

/** What a sign-in carries to answer a challenge. */
export interface ProofOfWork {
    challenge: string;
    nonce: string;
}

export interface ProofOfWorkChallenge {
    challenge: string;
    difficultyBits: number;
}

/** The challenge a caught refusal asks to be answered, or `null`. */
export function proofOfWorkChallenge(error: unknown): ProofOfWorkChallenge | null {
    if (getNumber(error, 'status') !== 428) return null;
    const refusal = serverRefusal(error);
    if (refusal?.code !== PROOF_OF_WORK_REQUIRED) return null;
    const challenge = getString(refusal.context, 'challenge');
    const difficultyBits = getNumber(refusal.context, 'difficulty_bits');
    const algorithm = getString(refusal.context, 'algorithm');
    if (!challenge || difficultyBits === undefined || algorithm !== PROOF_OF_WORK_ALGORITHM) return null;
    // A difficulty no browser can answer is not attempted.
    if (difficultyBits < 0 || difficultyBits > 32) return null;
    return { challenge, difficultyBits };
}

/** How many zero bits `digest` begins with. */
export function leadingZeroBits(digest: Uint8Array): number {
    let bits = 0;
    for (const byte of digest) {
        if (byte === 0) {
            bits += 8;
            continue;
        }
        return bits + Math.clz32(byte) - 24;
    }
    return bits;
}

const encoder = new TextEncoder();

async function digestOf(text: string): Promise<Uint8Array> {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text)));
}

/**
 * A nonce that answers `challenge` at `bits`. Hashes in batches, giving the
 * page its turn between them.
 */
export async function solveProofOfWork(
    challenge: string,
    bits: number,
    options: { batch?: number; signal?: AbortSignal } = {},
): Promise<string> {
    const batch = options.batch ?? 512;
    for (let start = 0; ; start += batch) {
        if (options.signal?.aborted) throw new Error('The sign-in was cancelled.');
        const nonces = Array.from({ length: batch }, (_, i) => (start + i).toString(16));
        const digests = await Promise.all(nonces.map((nonce) => digestOf(`${challenge}:${nonce}`)));
        const found = digests.findIndex((digest) => leadingZeroBits(digest) >= bits);
        if (found >= 0) return nonces[found];
        await new Promise((resolve) => setTimeout(resolve, 0));
    }
}

type Listener = (solving: boolean) => void;
const listeners = new Set<Listener>();

/** Be told when a sign-in starts and stops working on a proof of work. */
export function onProofOfWork(listener: Listener): () => void {
    listeners.add(listener);
    return () => {
        listeners.delete(listener);
    };
}

function announce(solving: boolean): void {
    listeners.forEach((listener) => listener(solving));
}

/**
 * Send a sign-in; when it is answered with a challenge, answer the challenge
 * and send it again (a few times at most: a new failure can raise the
 * difficulty in between). Any other refusal is thrown as it came.
 */
export async function withProofOfWork<T>(send: (proof?: ProofOfWork) => Promise<T>, attempts = 3): Promise<T> {
    let proof: ProofOfWork | undefined;
    for (let attempt = 0; ; attempt += 1) {
        try {
            return await send(proof);
        } catch (error) {
            const asked = proofOfWorkChallenge(error);
            if (!asked || attempt >= attempts) throw error;
            announce(true);
            try {
                proof = { challenge: asked.challenge, nonce: await solveProofOfWork(asked.challenge, asked.difficultyBits) };
            } finally {
                announce(false);
            }
        }
    }
}
