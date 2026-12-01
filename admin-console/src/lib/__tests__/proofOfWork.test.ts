/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The proof of work of a sign-in after too many failed ones: the console
 * answers the Control Plane's 428 challenge and sends the sign-in again,
 * for the tenant administrator and for a contributed principal alike.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';

import { GatewayApiClient } from '../gatewayApiClient';
import { GatewayAPIError } from '../gatewayApi/base';
import {
    leadingZeroBits,
    onProofOfWork,
    proofOfWorkChallenge,
    solveProofOfWork,
    withProofOfWork,
} from '../proofOfWork';

async function sha256(text: string): Promise<Uint8Array> {
    return new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text)));
}

function challenged(bits = 6, challenge = 'body.mac'): GatewayAPIError {
    const detail = {
        code: 'proof_of_work_required',
        message: 'Too many failed sign-ins.',
        challenge,
        difficulty_bits: bits,
        algorithm: 'sha256-leading-zero-bits',
        expires_at: 4102444800,
    };
    return new GatewayAPIError(detail.message, 428, undefined, { detail });
}

afterEach(() => {
    vi.restoreAllMocks();
});

describe('leadingZeroBits', () => {
    it('counts the zero bits a digest begins with', () => {
        expect(leadingZeroBits(new Uint8Array([0x80]))).toBe(0);
        expect(leadingZeroBits(new Uint8Array([0x01]))).toBe(7);
        expect(leadingZeroBits(new Uint8Array([0x00, 0x10]))).toBe(11);
        expect(leadingZeroBits(new Uint8Array([0, 0]))).toBe(16);
    });
});

describe('solveProofOfWork', () => {
    it('finds a hexadecimal nonce whose SHA-256 with the challenge begins with the zero bits asked', async () => {
        const nonce = await solveProofOfWork('a-challenge', 10, { batch: 64 });
        expect(nonce).toMatch(/^[0-9a-f]+$/);
        expect(leadingZeroBits(await sha256(`a-challenge:${nonce}`))).toBeGreaterThanOrEqual(10);
    });
});

describe('proofOfWorkChallenge', () => {
    it('reads the 428 proof_of_work_required', () => {
        expect(proofOfWorkChallenge(challenged(7, 'c'))).toEqual({ challenge: 'c', difficultyBits: 7 });
    });

    it('is nothing for another refusal, another algorithm or an absurd difficulty', () => {
        expect(proofOfWorkChallenge(new GatewayAPIError('x', 401))).toBeNull();
        const other = challenged();
        (other.details as { detail: Record<string, unknown> }).detail.algorithm = 'md5';
        expect(proofOfWorkChallenge(other)).toBeNull();
        expect(proofOfWorkChallenge(challenged(64))).toBeNull();
    });
});

describe('withProofOfWork', () => {
    it('answers the challenge and sends again, saying it is working meanwhile', async () => {
        const said: boolean[] = [];
        const stop = onProofOfWork((solving) => said.push(solving));
        const send = vi.fn()
            .mockRejectedValueOnce(challenged(6, 'c1'))
            .mockResolvedValueOnce('signed in');
        await expect(withProofOfWork(send)).resolves.toBe('signed in');
        stop();
        expect(send).toHaveBeenCalledTimes(2);
        expect(send.mock.calls[0][0]).toBeUndefined();
        const proof = send.mock.calls[1][0] as { challenge: string; nonce: string };
        expect(proof.challenge).toBe('c1');
        expect(leadingZeroBits(await sha256(`c1:${proof.nonce}`))).toBeGreaterThanOrEqual(6);
        expect(said).toEqual([true, false]);
    });

    it('throws any other refusal as it came, and gives up after a few challenges', async () => {
        const refused = new GatewayAPIError('Invalid credentials', 401);
        await expect(withProofOfWork(vi.fn().mockRejectedValue(refused))).rejects.toBe(refused);
        const always = vi.fn().mockRejectedValue(challenged(1));
        await expect(withProofOfWork(always, 2)).rejects.toBeInstanceOf(GatewayAPIError);
        expect(always).toHaveBeenCalledTimes(3);
    });
});

describe('the tenant administrator\'s sign-in', () => {
    it('sends the proof the 428 asked for', async () => {
        const bodies: Array<Record<string, unknown>> = [];
        vi.spyOn(globalThis, 'fetch').mockImplementation((_input, init) => {
            const body = JSON.parse(typeof init?.body === 'string' ? init.body : '{}') as Record<string, unknown>;
            bodies.push(body);
            if (!body.proof_of_work) {
                const detail = challenged(5, 'chal').details as object;
                return Promise.resolve(new Response(JSON.stringify(detail), { status: 428, headers: { 'Content-Type': 'application/json' } }));
            }
            return Promise.resolve(new Response(JSON.stringify({ access_token: 'a.b.c', admin: { id: 'x' } }), {
                status: 200, headers: { 'Content-Type': 'application/json' },
            }));
        });
        for (const method of ['log', 'warn', 'error'] as const) vi.spyOn(console, method).mockImplementation(() => {});
        const client = new GatewayApiClient('http://cp.test', () => {});
        await client.login({ username: 'admin', password: 'pw' });
        expect(bodies).toHaveLength(2);
        expect(bodies[0].proof_of_work).toBeUndefined();
        const proof = bodies[1].proof_of_work as { challenge: string; nonce: string };
        expect(proof.challenge).toBe('chal');
        expect(bodies[1].username).toBe('admin');
        expect(leadingZeroBits(await sha256(`chal:${proof.nonce}`))).toBeGreaterThanOrEqual(5);
    });
});
