/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The keys an agent signs its outcome basis with (`outcome_signing_jwks` on
 * an agent card): a JWK Set of 1 to 8 public keys, Ed25519 (EdDSA) or P-256
 * (ES256). The gateway verifies a delegate's detached JWS over its basis
 * against them and seals only the verdict.
 *
 * `validateSigningKeySet` and `parseSigningKeyInput` are the Control Plane's
 * own rules (`services/a2a/outcome_signing_keys.normalise`) on the form, so a
 * set it would refuse is not sent: a private member (`d`, `p`, `q`, `dp`,
 * `dq`, `qi`, `oth`, `k`) or any member the gateway does not read, a kid
 * outside `[A-Za-z0-9._-]{1,64}` or used twice, an `alg` that does not fit
 * the key, a `use` other than `sig`, a coordinate that is not canonical
 * unpadded base64url of 32 bytes, an EC point that is not on P-256. A
 * refusal never carries the value of a member, so a pasted secret is not
 * echoed.
 */

import type { components } from './generated/control-plane-api';
import { getArray, getString, isRecord, parseJson } from './narrow';

export const MAX_OUTCOME_SIGNING_KEYS = 8;

/** The stored set, as the Control Plane's contract states it. */
export type OutcomeSigningJwks = NonNullable<components['schemas']['AgentCardCreateRequest']['outcome_signing_jwks']>;

/** One public key of the set: an Ed25519 key or a P-256 key. */
export type SigningKey = OutcomeSigningJwks['keys'][number];

/** What the form refuses, in the Control Plane's words: `field` and `problem` as its 422 carries them. */
export interface SigningKeysProblem {
    ok: false;
    field: string;
    problem: string;
    message: string;
}

const FIELD = 'outcome_signing_jwks';
const KID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const PRIVATE_MEMBERS = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k'] as const;
const KEY_TYPES: Record<string, { kty: 'OKP' | 'EC'; crv: 'Ed25519' | 'P-256'; alg: 'EdDSA' | 'ES256' }> = {
    'OKP/Ed25519': { kty: 'OKP', crv: 'Ed25519', alg: 'EdDSA' },
    'EC/P-256': { kty: 'EC', crv: 'P-256', alg: 'ES256' },
};

// P-256: y^2 = x^3 - 3x + b (mod p).
const P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffffn;
const B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604bn;

function problem(field: string, code: string, message: string): SigningKeysProblem {
    return { ok: false, field, problem: code, message };
}

/** The 32 bytes of a canonical unpadded base64url string, or null. */
function coordinate(text: unknown): Uint8Array | null {
    if (typeof text !== 'string' || text.length !== 43 || !/^[A-Za-z0-9_-]+$/.test(text)) return null;
    // 43 characters carry 258 bits: the last character's two spare bits must be zero.
    const last = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'.indexOf(text.charAt(42));
    if ((last & 3) !== 0) return null;
    const bin = atob(text.replace(/-/g, '+').replace(/_/g, '/') + '=');
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
}

function toBig(bytes: Uint8Array): bigint {
    let n = 0n;
    for (const b of bytes) n = (n << 8n) | BigInt(b);
    return n;
}

function onP256(x: bigint, y: bigint): boolean {
    if (x >= P || y >= P) return false;
    const lhs = (y * y) % P;
    const rhs = (((x * x) % P) * x - 3n * x + B) % P;
    return lhs === ((rhs % P) + P) % P;
}

/** One key, checked as the server checks it; the kept members only. */
function checkKey(raw: unknown, index: number): SigningKey | SigningKeysProblem {
    const field = `${FIELD}.keys[${index}]`;
    if (!isRecord(raw)) return problem(field, 'not_an_object', `${field} must be a JWK object`);
    const members = Object.keys(raw);
    const priv = PRIVATE_MEMBERS.filter((m) => members.includes(m));
    if (priv.length > 0) {
        return problem(
            `${field}.${priv[0]}`,
            'private_key_material',
            `${field} carries private key material (${priv.join(', ')}); register public keys only`,
        );
    }
    const type = KEY_TYPES[`${String(raw.kty)}/${String(raw.crv)}`];
    if (!type) {
        return problem(`${field}.kty`, 'unsupported_key_type', `${field} must be an Ed25519 (kty OKP) or P-256 (kty EC) public key`);
    }
    const allowed = ['kty', 'crv', 'kid', 'x', ...(type.kty === 'EC' ? ['y'] : []), 'alg', 'use'];
    const extra = members.filter((m) => !allowed.includes(m));
    if (extra.length > 0) return problem(`${field}.${extra[0]}`, 'unknown_member', `${field} has an unknown member '${extra[0]}'`);
    const kid = raw.kid;
    if (typeof kid !== 'string' || !KID_RE.test(kid)) {
        return problem(`${field}.kid`, 'bad_kid', `${field}.kid must be 1 to 64 characters of A-Z a-z 0-9 . _ -`);
    }
    if ('alg' in raw && raw.alg !== type.alg) return problem(`${field}.alg`, 'alg_does_not_fit_the_key', `${field}.alg must be ${type.alg} for this key`);
    if ('use' in raw && raw.use !== 'sig') return problem(`${field}.use`, 'bad_use', `${field}.use must be "sig"`);
    const bad = (m: string) => problem(`${field}.${m}`, 'bad_coordinate', `${field}.${m} must be unpadded base64url of 32 bytes`);
    const x = coordinate(raw.x);
    if (!x) return bad('x');
    if (type.kty === 'EC') {
        const y = coordinate(raw.y);
        if (!y) return bad('y');
        if (!onP256(toBig(x), toBig(y))) return problem(field, 'not_a_public_key', `${field} is not a public key of its curve`);
    }
    const use = 'use' in raw ? { use: 'sig' as const } : {};
    if (type.kty === 'EC') {
        return { kty: 'EC', crv: 'P-256', kid, x: raw.x as string, y: raw.y as string, ...('alg' in raw ? { alg: 'ES256' as const } : {}), ...use };
    }
    return { kty: 'OKP', crv: 'Ed25519', kid, x: raw.x as string, ...('alg' in raw ? { alg: 'EdDSA' as const } : {}), ...use };
}

function isProblem(v: SigningKey | SigningKeysProblem): v is SigningKeysProblem {
    return 'ok' in v;
}

/** Keys whose kid is used twice: the problem at the second one. */
function duplicateKid(keys: readonly SigningKey[]): SigningKeysProblem | null {
    for (let i = 0; i < keys.length; i += 1) {
        if (keys.slice(0, i).some((k) => k.kid === keys[i].kid)) {
            return problem(`${FIELD}.keys[${i}].kid`, 'duplicate_kid', `the key id '${keys[i].kid}' is registered twice`);
        }
    }
    return null;
}

function countProblem(): SigningKeysProblem {
    return problem(`${FIELD}.keys`, 'key_count', `${FIELD}.keys must hold 1 to ${MAX_OUTCOME_SIGNING_KEYS} keys`);
}

function checkKeys(list: unknown[]): SigningKey[] | SigningKeysProblem {
    if (list.length < 1 || list.length > MAX_OUTCOME_SIGNING_KEYS) return countProblem();
    const out: SigningKey[] = [];
    for (let i = 0; i < list.length; i += 1) {
        const k = checkKey(list[i], i);
        if (isProblem(k)) return k;
        out.push(k);
    }
    return duplicateKid(out) ?? out;
}

/** A whole set, as the server would judge it; null when it is acceptable (or none). */
export function validateSigningKeySet(jwks: unknown): SigningKeysProblem | null {
    if (jwks === null || jwks === undefined) return null;
    if (!isRecord(jwks) || Object.keys(jwks).length !== 1 || !Array.isArray(jwks.keys)) {
        return problem(FIELD, 'not_a_jwk_set', `${FIELD} must be a JWK Set: {"keys": [...]}`);
    }
    const r = checkKeys(jwks.keys);
    return Array.isArray(r) ? null : r;
}

export type ParsedSigningKeys = { ok: true; keys: SigningKey[] } | SigningKeysProblem;

/** What an admin pasted: one JWK or a JWK Set, as text. */
export function parseSigningKeyInput(text: string): ParsedSigningKeys {
    if (text.trim() === '') return problem(FIELD, 'empty', 'Paste a public JWK or a JWK Set.');
    const doc = parseJson(text);
    if (doc === undefined) return problem(FIELD, 'not_json', 'The pasted text is not JSON.');
    if (!isRecord(doc)) return problem(FIELD, 'not_a_jwk_set', 'Paste one JWK (an object) or a JWK Set ({"keys": [...]}).');
    if ('keys' in doc) {
        if (Object.keys(doc).length !== 1 || !Array.isArray(doc.keys)) {
            return problem(FIELD, 'not_a_jwk_set', `${FIELD} must be a JWK Set: {"keys": [...]}`);
        }
        const r = checkKeys(doc.keys);
        return Array.isArray(r) ? { ok: true, keys: r } : r;
    }
    const k = checkKey(doc, 0);
    return isProblem(k) ? k : { ok: true, keys: [k] };
}

export type AddedSigningKeys = { ok: true; jwks: OutcomeSigningJwks } | SigningKeysProblem;

/** The set with keys added; a kid already there or more than eight keys is refused. */
export function addSigningKeys(current: OutcomeSigningJwks | null, added: readonly SigningKey[]): AddedSigningKeys {
    const keys = [...(current?.keys ?? []), ...added];
    if (keys.length > MAX_OUTCOME_SIGNING_KEYS) return countProblem();
    const dup = duplicateKid(keys);
    return dup ?? { ok: true, jwks: { keys } };
}

/** The set without one kid; the last removal gives null (the field is cleared). */
export function removeSigningKey(current: OutcomeSigningJwks | null, kid: string): OutcomeSigningJwks | null {
    if (!current) return null;
    const keys = current.keys.filter((k) => k.kid !== kid);
    return keys.length === 0 ? null : { keys };
}

/** The stored set of a card answer; keys it cannot read are left out, null for none. */
export function readSigningKeys(card: unknown): OutcomeSigningJwks | null {
    const set = isRecord(card) ? card.outcome_signing_jwks : undefined;
    const list = getArray(set, 'keys');
    if (!list) return null;
    const keys = list.flatMap((k) => {
        const kid = getString(k, 'kid');
        const r = checkKey(k, 0);
        return kid !== undefined && !isProblem(r) ? [r] : [];
    });
    return keys.length > 0 ? { keys } : null;
}

export interface SigningKeyRow {
    kid: string;
    type: 'Ed25519' | 'P-256';
    alg: 'EdDSA' | 'ES256';
}

/** The keys by kid and type. */
export function signingKeyRows(jwks: OutcomeSigningJwks | null): SigningKeyRow[] {
    return (jwks?.keys ?? []).map((k) => ({ kid: k.kid, type: k.crv, alg: k.crv === 'Ed25519' ? 'EdDSA' : 'ES256' }));
}

/** The row a 422's `field` names (`outcome_signing_jwks.keys[2].x` is 2); null when it names none. */
export function signingKeysRowOfRefusal(field: string): number | null {
    const m = /^outcome_signing_jwks\.keys\[(\d+)\]/.exec(field);
    return m ? Number(m[1]) : null;
}
