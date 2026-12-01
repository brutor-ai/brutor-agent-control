/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Certificate denials of an agent identity: an administrator's deny list of
 * X.509-SVIDs by their leaf's `x5t#S256` (base64url, no padding,
 * of the SHA-256 of the DER). A denied certificate is refused on its next
 * request on every gateway replica (30 seconds at most), on an open
 * connection too. It is per certificate, not per agent: the agent's next
 * SVID has another thumbprint, so to stop the agent itself, revoke or
 * suspend the identity.
 */

import { getArray, getNumber, getString } from './narrow';
import type { ServerRefusal } from './serverRefusal';

export const AGENT_IDENTITY_READ = 'agent_identity:read';
export const AGENT_IDENTITY_WRITE = 'agent_identity:write';

export const REASON_MAX = 500;

/** An `x5t#S256`: 43 base64url characters. */
export const X5T_PATTERN = /^[A-Za-z0-9_-]{43}$/;

export interface CertificateDenial {
    id: string;
    x5t_s256: string;
    spiffe_id: string | null;
    not_after: string | null;
    reason: string;
    created_by: string | null;
    created_at: string | null;
}

export interface CertificateDenialList {
    denials: CertificateDenial[];
    total: number;
}

/** One denial as the Control Plane answers it, or null when it cannot be read. */
export function parseCertificateDenial(value: unknown): CertificateDenial | null {
    const id = getString(value, 'id');
    const x5t = getString(value, 'x5t_s256');
    if (!id || !x5t) return null;
    return {
        id,
        x5t_s256: x5t,
        spiffe_id: getString(value, 'spiffe_id') ?? null,
        not_after: getString(value, 'not_after') ?? null,
        reason: getString(value, 'reason') ?? '',
        created_by: getString(value, 'created_by') ?? null,
        created_at: getString(value, 'created_at') ?? null,
    };
}

/** The answer of the denials route; throws when it has no list or an entry cannot be read. */
export function parseCertificateDenials(value: unknown): CertificateDenialList {
    const items = getArray(value, 'denials');
    if (!items) throw new Error('The certificate denials of this agent could not be read.');
    const denials = items.map(parseCertificateDenial);
    if (denials.some((d) => d === null)) throw new Error('A certificate denial of this agent could not be read.');
    const list = denials as CertificateDenial[];
    return { denials: list, total: getNumber(value, 'total') ?? list.length };
}

/** What is wrong with a denial before it is sent, or null. Exactly one of PEM and thumbprint, and a reason. */
export function denialDraftProblem(draft: { by: 'pem' | 'x5t'; pem: string; x5t: string; reason: string }): string | null {
    if (draft.by === 'pem') {
        if (!draft.pem.includes('-----BEGIN CERTIFICATE-----')) return 'Paste the certificate (one leaf, PEM).';
        if (draft.pem.includes('PRIVATE KEY')) return 'This holds a private key. Paste only the certificate.';
    } else if (!X5T_PATTERN.test(draft.x5t.trim())) {
        return 'An x5t#S256 is 43 base64url characters (letters, digits, - and _), without padding.';
    }
    const reason = draft.reason.trim();
    if (reason.length === 0) return 'Say why the certificate is denied: the reason is recorded.';
    if (reason.length > REASON_MAX) return `The reason is at most ${REASON_MAX} characters.`;
    return null;
}

/** The problems of `certificate_denial_invalid`, as sentences. */
export const DENIAL_PROBLEMS: Record<string, string> = {
    both_set: 'Give the certificate or its thumbprint, not both.',
    none_set: 'Give the certificate or its thumbprint.',
    x5t_invalid: 'The thumbprint is not an x5t#S256 (43 base64url characters).',
    pem_unreadable: 'The certificate could not be read as PEM.',
    pem_not_leaf: 'Paste one leaf certificate: not a CA certificate, and not a chain.',
    wrong_agent: 'The certificate’s SPIFFE ID is not this agent’s subject: it was issued to another workload.',
    reason_length: `The reason must be 1 to ${REASON_MAX} characters.`,
};

/** A sentence for every refusal of the denial routes. */
export function denialRefusalSentence(refusal: ServerRefusal): string {
    switch (refusal.code) {
        case 'certificate_denial_invalid': {
            const problem = getString(refusal.context, 'problem');
            return (problem && DENIAL_PROBLEMS[problem]) ?? refusal.message ?? 'The denial is not valid.';
        }
        case 'certificate_denial_exists':
            return 'This certificate is already denied in this tenant.';
        case 'certificate_denial_limit':
            return 'This tenant holds the most denials it may (10,000). Remove denials of certificates that have expired.';
        default:
            return refusal.message ?? refusal.code;
    }
}
