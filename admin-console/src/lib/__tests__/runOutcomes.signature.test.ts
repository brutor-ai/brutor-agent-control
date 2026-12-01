/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The delegate's signature over its basis: the catalogue's `require_signature`
 * (spec, draft, payload, summary) and the sealed verdict `basis_signature`
 * (`verified` | `invalid` | `absent`, a key id only on the first two).
 */

import { describe, expect, it } from 'vitest';

import {
    basisSpecSummary,
    catalogueToDrafts,
    draftsToCatalogue,
    emptyBasisDraft,
    readBasisSpec,
    readServedBasis,
    readSealedBasis,
    signatureVerdictText,
} from '../runOutcomes';

const SPEC = { require: ['record'], max_validity_seconds: 60 };

describe('require_signature in the catalogue', () => {
    it('is read when true, absent otherwise', () => {
        expect(readBasisSpec({ ...SPEC, require_signature: true })).toEqual({ ...SPEC, requireSignature: true });
        expect(readBasisSpec({ ...SPEC, require_signature: false })).toEqual(SPEC);
        expect(readBasisSpec(SPEC)).toEqual(SPEC);
        expect(readBasisSpec({ ...SPEC, require_signature: 'yes' })).toBeNull();
    });

    it('is in the summary', () => {
        expect(basisSpecSummary({ require: ['record'], max_validity_seconds: 60, requireSignature: true })).toBe(
            'Basis: record · valid ≤ 60 s · signed',
        );
    });

    it('goes into the draft and back out of it, only when on', () => {
        const [d] = catalogueToDrafts([
            { id: 'a', label: 'A', counts_toward_baseline: true, basis: { ...SPEC, require_signature: true } } as never,
        ]);
        expect(d.basis.requireSignature).toBe(true);
        expect(emptyBasisDraft().requireSignature).toBe(false);
        expect(draftsToCatalogue([d])[0].basis).toEqual({ ...SPEC, require_signature: true });
        const off = { ...d, basis: { ...d.basis, requireSignature: false } };
        expect(draftsToCatalogue([off])[0].basis).toEqual(SPEC);
    });
});

describe('basis_signature on the sealed basis', () => {
    const read = (sig: unknown) => readSealedBasis({ records: [], basis_signature: sig });

    it('reads verified and invalid with their kid, absent without', () => {
        expect(read({ verdict: 'verified', kid: 'k-1' })?.signature).toEqual({ verdict: 'verified', kid: 'k-1' });
        expect(read({ verdict: 'invalid', kid: 'k-1' })?.signature).toEqual({ verdict: 'invalid', kid: 'k-1' });
        expect(read({ verdict: 'invalid' })?.signature).toEqual({ verdict: 'invalid', kid: null });
        expect(read({ verdict: 'absent' })?.signature).toEqual({ verdict: 'absent', kid: null });
    });

    it('reads nothing of a verdict it does not know, or none', () => {
        expect(read({ verdict: 'maybe' })?.signature).toBeNull();
        expect(read('verified')?.signature).toBeNull();
        expect(readSealedBasis({ records: [] })?.signature).toBeNull();
    });

    it('rides on a served call', () => {
        const b = readServedBasis({
            outcome_basis_conformance: 'ok',
            outcome_basis: { records: [], basis_signature: { verdict: 'verified', kid: 'k' } },
        });
        expect(b?.sealed?.signature?.verdict).toBe('verified');
    });

    it('words each verdict', () => {
        expect(signatureVerdictText({ verdict: 'verified', kid: 'k-1' })).toBe('Signature verified · key k-1');
        expect(signatureVerdictText({ verdict: 'invalid', kid: 'k-1' })).toBe('Signature invalid · key k-1');
        expect(signatureVerdictText({ verdict: 'invalid', kid: null })).toBe('Signature invalid');
        expect(signatureVerdictText({ verdict: 'absent', kid: null })).toBe('No signature');
    });
});
