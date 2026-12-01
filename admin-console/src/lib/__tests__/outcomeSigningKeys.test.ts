/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The outcome-signing keys of an agent card, checked on the form the way the
 * Control Plane checks them (`outcome_signing_keys.normalise`): public keys
 * only, 1 to 8, Ed25519 or P-256, a kid of `[A-Za-z0-9._-]{1,64}` that is
 * unique, canonical unpadded base64url coordinates, an EC point on the curve.
 */

import { describe, expect, it } from 'vitest';

import {
    MAX_OUTCOME_SIGNING_KEYS,
    addSigningKeys,
    parseSigningKeyInput,
    readSigningKeys,
    removeSigningKey,
    signingKeyRows,
    signingKeysRowOfRefusal,
    validateSigningKeySet,
} from '../outcomeSigningKeys';

const ED = { kty: 'OKP', crv: 'Ed25519', kid: 'ed-1', x: '5A1s77yXXkb1IaKXnuIqAvMSEAEFN53I-AOkWZ0ObuI' } as const;
const EC = {
    kty: 'EC',
    crv: 'P-256',
    kid: 'ec-1',
    x: 'ZU34uP0EbuExdu0vOatTlrGg6wqUirkNyQZO_1ZzTYU',
    y: 'r6zl23UMYkkGys6jPIPm3nSh5I70mZIFLW0Td3KbkBk',
} as const;

const parsed = (v: unknown) => parseSigningKeyInput(typeof v === 'string' ? v : JSON.stringify(v));
const refused = (v: unknown) => {
    const r = parsed(v);
    if (r.ok) throw new Error('the key was accepted');
    return r;
};
const problemOf = (v: unknown) => {
    const r = parsed(v);
    return r.ok ? null : r.problem;
};

describe('parseSigningKeyInput', () => {
    it('takes one JWK of either type', () => {
        expect(parsed(ED)).toEqual({ ok: true, keys: [ED] });
        expect(parsed(EC)).toEqual({ ok: true, keys: [EC] });
    });

    it('takes a JWK Set and keeps alg and use', () => {
        const a = { ...ED, alg: 'EdDSA', use: 'sig' };
        const b = { ...EC, alg: 'ES256' };
        expect(parsed({ keys: [a, b] })).toEqual({ ok: true, keys: [a, b] });
    });

    it('refuses what is not JSON, or not an object', () => {
        expect(problemOf('{nope')).toBe('not_json');
        expect(problemOf('')).toBe('empty');
        expect(problemOf('   ')).toBe('empty');
        expect(problemOf('[1]')).toBe('not_a_jwk_set');
        expect(problemOf('"x"')).toBe('not_a_jwk_set');
        expect(problemOf('null')).toBe('not_a_jwk_set');
    });

    it.each(['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'])('refuses private member %s before anything is sent', (m) => {
        const r = refused({ ...ED, [m]: 'AAAA' });
        expect(r.problem).toBe('private_key_material');
        expect(r.field).toBe(`outcome_signing_jwks.keys[0].${m}`);
        expect(r.message).toMatch(/private key material/);
        // the secret is never echoed back
        expect(JSON.stringify(r)).not.toContain('AAAA');
    });

    it('refuses a private member inside a set, naming the row', () => {
        expect(refused({ keys: [ED, { ...EC, d: 'zz' }] }).field).toBe('outcome_signing_jwks.keys[1].d');
    });

    it('refuses an unsupported key type, an unknown member, a bad kid', () => {
        expect(problemOf({ ...ED, kty: 'RSA' })).toBe('unsupported_key_type');
        expect(problemOf({ ...ED, crv: 'Ed448' })).toBe('unsupported_key_type');
        expect(problemOf({ ...EC, crv: 'P-384' })).toBe('unsupported_key_type');
        expect(problemOf({ ...ED, y: ED.x })).toBe('unknown_member');
        expect(problemOf({ ...ED, kid_extra: 1 })).toBe('unknown_member');
        expect(problemOf({ ...ED, kid: '' })).toBe('bad_kid');
        expect(problemOf({ ...ED, kid: 'a b' })).toBe('bad_kid');
        expect(problemOf({ ...ED, kid: 'k'.repeat(65) })).toBe('bad_kid');
        expect(problemOf({ ...ED, kid: undefined })).toBe('bad_kid');
        expect(problemOf({ ...ED, kid: 7 })).toBe('bad_kid');
        expect(parsed({ ...ED, kid: 'k'.repeat(64) }).ok).toBe(true);
        expect(parsed({ ...ED, kid: 'A.b_c-9' }).ok).toBe(true);
    });

    it('refuses an alg that does not fit the key, a use that is not sig', () => {
        expect(problemOf({ ...ED, alg: 'ES256' })).toBe('alg_does_not_fit_the_key');
        expect(problemOf({ ...EC, alg: 'EdDSA' })).toBe('alg_does_not_fit_the_key');
        expect(problemOf({ ...ED, alg: 'none' })).toBe('alg_does_not_fit_the_key');
        expect(problemOf({ ...ED, use: 'enc' })).toBe('bad_use');
        expect(parsed({ ...ED, use: 'sig', alg: 'EdDSA' }).ok).toBe(true);
    });

    it('refuses coordinates that are not canonical unpadded base64url of 32 bytes', () => {
        expect(problemOf({ ...ED, x: ED.x + '=' })).toBe('bad_coordinate');
        expect(problemOf({ ...ED, x: ED.x.slice(0, 40) })).toBe('bad_coordinate');
        expect(problemOf({ ...ED, x: ED.x.replace('-', '+') })).toBe('bad_coordinate');
        expect(problemOf({ ...ED, x: '' })).toBe('bad_coordinate');
        expect(problemOf({ ...ED, x: undefined })).toBe('bad_coordinate');
        expect(problemOf({ ...EC, y: undefined })).toBe('bad_coordinate');
        // a last character whose spare bits are not zero is not canonical
        expect(problemOf({ ...ED, x: ED.x.slice(0, 42) + 'J' })).toBe('bad_coordinate');
        expect(refused({ ...EC, y: 'short' }).field).toBe('outcome_signing_jwks.keys[0].y');
    });

    it('refuses a P-256 point that is not on the curve', () => {
        expect(problemOf({ ...EC, y: EC.x })).toBe('not_a_public_key');
        expect(refused({ ...EC, y: EC.x }).field).toBe('outcome_signing_jwks.keys[0]');
    });

    it('refuses an empty set, more than eight keys, and a set with another member', () => {
        expect(problemOf({ keys: [] })).toBe('key_count');
        const nine = Array.from({ length: MAX_OUTCOME_SIGNING_KEYS + 1 }, (_, i) => ({ ...ED, kid: `k${i}` }));
        expect(problemOf({ keys: nine })).toBe('key_count');
        expect(parsed({ keys: nine.slice(0, 8) }).ok).toBe(true);
        expect(problemOf({ keys: [ED], extra: 1 })).toBe('not_a_jwk_set');
        expect(problemOf({ keys: 'x' })).toBe('not_a_jwk_set');
        expect(problemOf({ keys: [ED, 3] })).toBe('not_an_object');
    });

    it('refuses a kid used twice in the pasted set, naming the second row', () => {
        const r = refused({ keys: [ED, { ...EC, kid: ED.kid }] });
        expect(r.problem).toBe('duplicate_kid');
        expect(r.field).toBe('outcome_signing_jwks.keys[1].kid');
    });

    it('is not fooled by __proto__ or inherited members', () => {
        expect(problemOf('{"kty":"OKP","crv":"Ed25519","kid":"a","x":"' + ED.x + '","__proto__":{"d":"1"}}')).toBe('unknown_member');
    });
});

describe('addSigningKeys, removeSigningKey, validateSigningKeySet', () => {
    it('adds to the set, refuses a kid already there, and refuses past eight', () => {
        const one = addSigningKeys(null, [ED]);
        expect(one).toEqual({ ok: true, jwks: { keys: [ED] } });
        const two = addSigningKeys({ keys: [ED] }, [EC]);
        expect(two).toEqual({ ok: true, jwks: { keys: [ED, EC] } });
        expect(addSigningKeys({ keys: [ED] }, [{ ...EC, kid: 'ed-1' }])).toMatchObject({ ok: false, problem: 'duplicate_kid' });
        const full = { keys: Array.from({ length: 8 }, (_, i) => ({ ...ED, kid: `k${i}` })) };
        expect(addSigningKeys(full, [EC])).toMatchObject({ ok: false, problem: 'key_count' });
    });

    it('removes by kid; the last removal clears the field (null)', () => {
        expect(removeSigningKey({ keys: [ED, EC] }, 'ed-1')).toEqual({ keys: [EC] });
        expect(removeSigningKey({ keys: [ED] }, 'ed-1')).toBeNull();
        expect(removeSigningKey({ keys: [ED] }, 'nope')).toEqual({ keys: [ED] });
        expect(removeSigningKey(null, 'x')).toBeNull();
    });

    it('validates a whole set the way the server does', () => {
        expect(validateSigningKeySet({ keys: [ED, EC] })).toBeNull();
        expect(validateSigningKeySet(null)).toBeNull();
        expect(validateSigningKeySet({ keys: [] })?.problem).toBe('key_count');
    });
});

describe('readSigningKeys and signingKeyRows', () => {
    it('reads the stored set from a card; null for none or anything malformed', () => {
        expect(readSigningKeys({ outcome_signing_jwks: { keys: [ED, EC] } })).toEqual({ keys: [ED, EC] });
        expect(readSigningKeys({ outcome_signing_jwks: null })).toBeNull();
        expect(readSigningKeys({})).toBeNull();
        expect(readSigningKeys({ outcome_signing_jwks: { keys: 'x' } })).toBeNull();
        expect(readSigningKeys({ outcome_signing_jwks: { keys: [ED, { kid: 'x' }] } })).toEqual({ keys: [ED] });
    });

    it('lists keys by kid and type', () => {
        expect(signingKeyRows({ keys: [ED, { ...EC, alg: 'ES256', use: 'sig' }] })).toEqual([
            { kid: 'ed-1', type: 'Ed25519', alg: 'EdDSA' },
            { kid: 'ec-1', type: 'P-256', alg: 'ES256' },
        ]);
        expect(signingKeyRows(null)).toEqual([]);
    });
});

describe('signingKeysRowOfRefusal', () => {
    it('finds the row of a 422 field', () => {
        expect(signingKeysRowOfRefusal('outcome_signing_jwks.keys[2].x')).toBe(2);
        expect(signingKeysRowOfRefusal('outcome_signing_jwks.keys[0]')).toBe(0);
        expect(signingKeysRowOfRefusal('outcome_signing_jwks.keys')).toBeNull();
        expect(signingKeysRowOfRefusal('outcome_signing_jwks')).toBeNull();
        expect(signingKeysRowOfRefusal('name')).toBeNull();
    });
});
