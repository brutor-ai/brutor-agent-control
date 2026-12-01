/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The basis of a delegated outcome — the pure half. Pinned: the five
 * conformance words and tones, the catalogue `basis` on the form (what the
 * control plane's `_basis` accepts and its 422 paths), the sealed and clear
 * forms read through `narrow` (hostile input never throws), the health
 * signal sentence, the edge figures and the report block.
 */

import { describe, expect, it } from 'vitest';

import {
    BASIS_CONFORMANCES,
    BASIS_CONFORMANCE_CLASSES,
    BASIS_CONFORMANCE_HELP,
    BASIS_CONFORMANCE_LABELS,
    BASIS_FIELDS,
    CONFORMANCE_CLASSES,
    basisSpecSummary,
    catalogueServerErrors,
    catalogueToDrafts,
    delegateBasisSignalText,
    draftsToCatalogue,
    edgeBasisText,
    emptyBasisDraft,
    emptyOutcomeDraft,
    isBasisConformance,
    isBasisDeviation,
    readActionBasis,
    readBasisSpecs,
    readClearBasis,
    readDelegateBasisSignal,
    readDelegateOutcomeBasis,
    readEdgeBasis,
    readServedBasis,
    readSealedBasis,
    sealedIdDigits,
    validateCatalogueDraft,
    type OutcomeDraft,
} from '../runOutcomes';

describe('basis conformance vocabulary', () => {
    it('names the five values with the contract wording', () => {
        expect(BASIS_CONFORMANCES).toEqual(['none', 'ok', 'capped', 'missing', 'invalid']);
        expect(BASIS_CONFORMANCE_LABELS).toEqual({
            none: 'No basis required',
            ok: 'Basis ok',
            capped: 'Basis ok · expiry capped',
            missing: 'Basis missing',
            invalid: 'Basis invalid',
        });
        for (const c of BASIS_CONFORMANCES) expect(BASIS_CONFORMANCE_HELP[c].length).toBeGreaterThan(20);
    });

    it('tones missing and invalid as an undeclared outcome, capped as a warning, the rest neutral', () => {
        expect(BASIS_CONFORMANCE_CLASSES.missing).toBe(CONFORMANCE_CLASSES.undeclared);
        expect(BASIS_CONFORMANCE_CLASSES.invalid).toBe(CONFORMANCE_CLASSES.undeclared);
        expect(BASIS_CONFORMANCE_CLASSES.capped).toBe(CONFORMANCE_CLASSES.unreported);
        expect(BASIS_CONFORMANCE_CLASSES.none).toBe(CONFORMANCE_CLASSES.declared);
        expect(BASIS_CONFORMANCE_CLASSES.ok).toBe(CONFORMANCE_CLASSES.declared);
    });

    it('guards the union and says which values are deviations', () => {
        expect(isBasisConformance('capped')).toBe(true);
        expect(isBasisConformance('CAPPED')).toBe(false);
        expect(isBasisConformance(null)).toBe(false);
        expect(isBasisConformance(3)).toBe(false);
        expect(['none', 'ok', 'capped', 'missing', 'invalid'].filter(isBasisDeviation)).toEqual(['missing', 'invalid']);
    });
});

describe('catalogue basis: spec, summary', () => {
    const closure = [
        { id: 'a', label: 'A', counts_toward_baseline: true, basis: { require: ['record', 'as_of', 'ruleset'], max_validity_seconds: 900 } },
        { id: 'b', label: 'B', counts_toward_baseline: true },
        { id: 'c', label: 'C', counts_toward_baseline: true, basis: { require: ['nonsense'], max_validity_seconds: 5 } },
        { id: 'd', label: 'D', counts_toward_baseline: true, basis: { require: ['expires'], max_validity_seconds: '9' } },
        { id: 'e', label: 'E', counts_toward_baseline: true, basis: 'x' },
    ];

    it('reads each outcome basis from a sealed closure, ignoring what is malformed', () => {
        const specs = readBasisSpecs(closure);
        expect(Object.keys(specs)).toEqual(['a']);
        expect(specs.a).toEqual({ require: ['record', 'as_of', 'ruleset'], max_validity_seconds: 900 });
        expect(readBasisSpecs(null)).toEqual({});
        expect(readBasisSpecs('x')).toEqual({});
    });

    it('summarises as the contract writes it', () => {
        expect(basisSpecSummary({ require: ['record', 'as_of', 'ruleset'], max_validity_seconds: 900 })).toBe(
            'Basis: record, as_of, ruleset · valid ≤ 900 s',
        );
        expect(basisSpecSummary({ require: ['expires'], max_validity_seconds: 1 })).toBe('Basis: expires · valid ≤ 1 s');
    });

    it('keeps the canonical field order whatever order the document lists', () => {
        const specs = readBasisSpecs([
            { id: 'a', label: 'A', counts_toward_baseline: true, basis: { require: ['ruleset', 'record'], max_validity_seconds: 60 } },
        ]);
        expect(specs.a.require).toEqual(['record', 'ruleset']);
    });
});

describe('catalogue basis on the form', () => {
    const outcome = (patch: Partial<OutcomeDraft> = {}): OutcomeDraft => ({
        ...emptyOutcomeDraft(),
        id: 'screened',
        label: 'Screened',
        ...patch,
    });
    const basisOn = (require: Partial<Record<(typeof BASIS_FIELDS)[number], boolean>>, max: string) => ({
        enabled: true,
        require: { record: false, as_of: false, ruleset: false, expires: false, ...require },
        max_validity_seconds: max,
        requireSignature: false,
    });

    it('is off by default and sends no basis', () => {
        expect(emptyOutcomeDraft().basis).toEqual(emptyBasisDraft());
        expect(emptyBasisDraft().enabled).toBe(false);
        expect(draftsToCatalogue([outcome()])[0]).not.toHaveProperty('basis');
    });

    it('sends the checked fields in canonical order and the validity as a number', () => {
        const doc = draftsToCatalogue([outcome({ basis: basisOn({ ruleset: true, record: true, as_of: true }, ' 900 ') })]);
        expect(doc[0].basis).toEqual({ require: ['record', 'as_of', 'ruleset'], max_validity_seconds: 900 });
    });

    it('loads a saved basis into the form, and a catalogue without one into the empty draft', () => {
        const drafts = catalogueToDrafts([
            // The generated type does not name `basis` yet: it travels as extra data.
            Object.assign(
                { id: 'screened', label: 'Screened', counts_toward_baseline: true },
                { basis: { require: ['as_of', 'expires'], max_validity_seconds: 60 } },
            ),
            { id: 'plain', label: 'Plain', counts_toward_baseline: true },
        ]);
        expect(drafts[0].basis).toEqual(basisOn({ as_of: true, expires: true }, '60'));
        expect(drafts[1].basis).toEqual(emptyBasisDraft());
    });

    it('refuses what the control plane refuses, on the paths its 422 uses', () => {
        const errs = (b: ReturnType<typeof basisOn>) => validateCatalogueDraft([outcome({ basis: b })]);
        expect(errs(basisOn({}, '900'))['outcomes.0.basis.require']).toBe(
            'require must list 1–4 distinct basis fields: record, as_of, ruleset, expires',
        );
        for (const bad of ['', '0', '86401', '1.5', '-3', 'abc', '1e3', '9'.repeat(30)]) {
            expect(errs(basisOn({ record: true }, bad))['outcomes.0.basis.max_validity_seconds']).toBe(
                'max_validity_seconds must be a whole number from 1 to 86400',
            );
        }
        for (const good of ['1', '900', '86400']) {
            expect(errs(basisOn({ record: true }, good))).toEqual({});
        }
        // Off, the fields are not looked at.
        expect(validateCatalogueDraft([outcome({ basis: { ...basisOn({}, 'zzz'), enabled: false } })])).toEqual({});
    });

    it('places the server 422 by loc', () => {
        const fields = catalogueServerErrors({
            details: {
                detail: [
                    { loc: ['body', 'outcomes', 0, 'basis', 'require'], msg: 'require must list 1–4 distinct basis fields: record, as_of, ruleset, expires' },
                    { loc: ['body', 'outcomes', 0, 'basis', 'max_validity_seconds'], msg: 'max_validity_seconds must be a whole number from 1 to 86400' },
                    { loc: ['body', 'outcomes', 1, 'variants', 0], msg: 'basis applies to the outcome and all its variants' },
                ],
            },
        });
        expect(fields['outcomes.0.basis.require']).toContain('require must list');
        expect(fields['outcomes.0.basis.max_validity_seconds']).toContain('1 to 86400');
        expect(fields['outcomes.1.variants.0']).toContain('all its variants');
    });
});

describe('the sealed basis', () => {
    const sealed = {
        carrier: 'header',
        received_at: '2026-11-23T10:00:05Z',
        raw_hmac: 'rraw1:k2:' + 'ab'.repeat(32),
        records: [{ kind: 'application', id_hmac: 'rid1:k2:0123456789abcdef' + 'f'.repeat(48), version: '7' }],
        as_of: '2026-11-23T10:00:00Z',
        ruleset: 'sanctions@2026.11',
        expires: '2026-11-23T10:30:00Z',
        expires_effective: '2026-11-23T10:15:00Z',
    };

    it('reads every member, in received order', () => {
        const b = readSealedBasis({ ...sealed, records: [...sealed.records, { kind: 'case', id_hmac: 'rid1:k1:00', version: '1' }] });
        expect(b?.carrier).toBe('header');
        expect(b?.receivedAt).toBe('2026-11-23T10:00:05Z');
        expect(b?.asOf).toBe('2026-11-23T10:00:00Z');
        expect(b?.ruleset).toBe('sanctions@2026.11');
        expect(b?.expires).toBe('2026-11-23T10:30:00Z');
        expect(b?.expiresEffective).toBe('2026-11-23T10:15:00Z');
        expect(b?.records.map((r) => [r.kind, r.version])).toEqual([['application', '7'], ['case', '1']]);
    });

    it('shows only the first 12 hex digits of the sealed id', () => {
        expect(sealedIdDigits('rid1:k2:0123456789abcdef0123')).toBe('0123456789ab');
        expect(sealedIdDigits('rid1:k2:abc')).toBe('abc');
        expect(sealedIdDigits('no-colons-here-at-all-xyz')).toBe('no-colons-he');
        expect(sealedIdDigits('')).toBe('');
    });

    it('reads the members of a missing or invalid basis', () => {
        const m = readSealedBasis({ carrier: 'metadata', received_at: 't', missing: ['as_of', 'ruleset'] });
        expect(m?.missing).toEqual(['as_of', 'ruleset']);
        expect(m?.records).toEqual([]);
        const i = readSealedBasis({ carrier: 'header', received_at: 't', raw_hmac: 'rraw1:k1:00', problem: 'bad_timestamp' });
        expect(i?.problem).toBe('bad_timestamp');
    });

    it('drops malformed members and never throws on hostile input', () => {
        expect(readSealedBasis(null)).toBeNull();
        expect(readSealedBasis('x')).toBeNull();
        expect(readSealedBasis([])).toBeNull();
        const b = readSealedBasis({ records: [null, 3, { kind: 'a' }, { kind: 'a', id_hmac: 'rid1:k1:aa', version: 'v' }], missing: [1, 'as_of'], carrier: 5 });
        expect(b?.records).toHaveLength(1);
        expect(b?.missing).toEqual(['as_of']);
        expect(b?.carrier).toBeNull();
    });

    it('reads the clear form index-aligned, and never invents one', () => {
        expect(readClearBasis(null)).toBeNull();
        const c = readClearBasis({ raw: 'record=application:A-1@7', records: [{ kind: 'application', id: 'A-1', version: '7' }, 9] });
        expect(c?.raw).toBe('record=application:A-1@7');
        expect(c?.records).toEqual([{ kind: 'application', id: 'A-1', version: '7' }, null]);
    });
});

describe('an outbound A2A action', () => {
    it('is null on every other action', () => {
        expect(readActionBasis({ proxy_type: 'llm' })).toBeNull();
        expect(readActionBasis(null)).toBeNull();
        expect(readActionBasis({ outcome_id: null, outcome_basis: null, outcome_basis_conformance: null })).toBeNull();
    });

    it('carries the outcome, the conformance, the sealed and the clear forms and the flags', () => {
        const a = readActionBasis({
            outcome_id: 'screening_completed.clear',
            outcome_basis_conformance: 'capped',
            outcome_basis: { carrier: 'header', received_at: 't', records: [{ kind: 'k', id_hmac: 'rid1:k1:aa', version: '1' }] },
            outcome_basis_clear: { records: [{ kind: 'k', id: 'R-1', version: '1' }] },
            outcome_basis_erased: false,
        });
        expect(a?.outcomeId).toBe('screening_completed.clear');
        expect(a?.conformance).toBe('capped');
        expect(a?.sealed?.records).toHaveLength(1);
        expect(a?.clear?.records[0]?.id).toBe('R-1');
        expect(a).toMatchObject({ erased: false, withheld: false, unreadable: false });
    });

    it('reads an unknown conformance as null (never rendered as a known one)', () => {
        const a = readActionBasis({ outcome_id: 'x', outcome_basis_conformance: 'weird' });
        expect(a?.conformance).toBeNull();
    });

    it('reads the erased, withheld and unreadable flags', () => {
        const a = readActionBasis({
            outcome_id: 'x',
            outcome_basis: { carrier: 'header', received_at: 't' },
            outcome_basis_erased: true,
            outcome_basis_clear_withheld: true,
            outcome_basis_unreadable: true,
        });
        expect(a).toMatchObject({ erased: true, withheld: true, unreadable: true });
    });
});

describe('a served call', () => {
    it('reads the segment basis in sealed form only, and is null without one', () => {
        expect(readServedBasis({ outcome_basis: null, outcome_basis_conformance: null })).toBeNull();
        const s = readServedBasis({
            outcome_basis: { carrier: 'metadata', received_at: 't', records: [{ kind: 'k', id_hmac: 'rid1:k1:abcdef0123456789', version: '2' }] },
            outcome_basis_conformance: 'ok',
        });
        expect(s?.conformance).toBe('ok');
        expect(s?.sealed?.records[0].idHmac).toBe('rid1:k1:abcdef0123456789');
    });

    it('a clear id on a segment is never read (segments hold none)', () => {
        const s = readServedBasis({ outcome_basis_conformance: 'ok', outcome_basis_clear: { records: [{ kind: 'k', id: 'LEAK', version: '1' }] } });
        expect(JSON.stringify(s)).not.toContain('LEAK');
    });
});

describe('the delegate_basis health signal', () => {
    it('is absent from a payload without it', () => {
        expect(readDelegateBasisSignal({ health_state: 'healthy' })).toBeNull();
    });

    it('reads n/a when off, not measured under the minimum, else score and deviations', () => {
        const base = { min_segments: 20, warn_share: 0.01, fail_share: 0.05 };
        const off = readDelegateBasisSignal({ delegate_basis: { enabled: false, ...base } });
        expect(delegateBasisSignalText(off)).toBe('n/a');
        const few = readDelegateBasisSignal({ delegate_basis: { enabled: true, measured_segments: 7, deviations: 1, deviation_share: null, score: null, ...base } });
        expect(delegateBasisSignalText(few)).toBe('not measured');
        const on = readDelegateBasisSignal({ delegate_basis: { enabled: true, measured_segments: 400, deviations: 6, deviation_share: 0.015, score: 0.5, ...base } });
        expect(delegateBasisSignalText(on)).toBe('50% · 6 of 400 served outcomes deviated');
        expect(on).toMatchObject({ minSegments: 20, warnShare: 0.01, failShare: 0.05 });
    });

    it('falls back on the flat score when the object is missing, and on n/a without either', () => {
        expect(delegateBasisSignalText(readDelegateBasisSignal({ delegate_basis_score: 1 }))).toBe('100%');
        expect(delegateBasisSignalText(null)).toBe('n/a');
    });
});

describe('composition edge figures', () => {
    const edge = {
        window_hours: 168,
        outcomes: 97,
        by_conformance: { none: 0, ok: 95, capped: 1, missing: 1, invalid: 0 },
        recorded_age_seconds: { count: 96, p50: 1, p95: 4 },
    };

    it('is null on external edges and edges without a segment', () => {
        expect(readEdgeBasis(null)).toBeNull();
        expect(readEdgeBasis(undefined)).toBeNull();
        expect(readEdgeBasis('x')).toBeNull();
    });

    it('writes the sentence of the contract', () => {
        expect(edgeBasisText(readEdgeBasis(edge))).toBe(
            'Delegate verdicts: 95 ok · 1 capped · 1 missing; basis age at receipt p50 1 s, p95 4 s (last 7 days)',
        );
    });

    it('leaves the age out when no segment gave an as_of, and names a one-day and an odd window', () => {
        expect(edgeBasisText(readEdgeBasis({ ...edge, window_hours: 24, recorded_age_seconds: { count: 0, p50: null, p95: null } }))).toBe(
            'Delegate verdicts: 95 ok · 1 capped · 1 missing (last 1 day)',
        );
        expect(edgeBasisText(readEdgeBasis({ ...edge, window_hours: 36 }))).toContain('(last 36 hours)');
    });

    it('names an edge with nothing but no-basis outcomes', () => {
        expect(
            edgeBasisText(readEdgeBasis({ ...edge, by_conformance: { none: 3, ok: 0, capped: 0, missing: 0, invalid: 0 }, recorded_age_seconds: { count: 0, p50: null, p95: null } })),
        ).toBe('Delegate verdicts: 3 no basis required (last 7 days)');
    });

    it('counts hostile members as zero', () => {
        const b = readEdgeBasis({ window_hours: 'x', outcomes: 'x', by_conformance: { ok: 'many', missing: 2 }, recorded_age_seconds: 5 });
        expect(b?.byConformance.ok).toBe(0);
        expect(b?.byConformance.missing).toBe(2);
        expect(b?.age.count).toBe(0);
    });
});

describe('the report block delegate_outcome_basis', () => {
    const block = {
        title: 'Delegate outcomes missing a required basis',
        statement: 'Delegate outcomes missing a required basis: 6 of 400 served outcomes whose contract asks for a basis. Brutor records and judges what the delegate asserts; it does not check the system of record.',
        segments_judged: 412,
        requiring_basis: 400,
        by_conformance: { none: 12, ok: 390, capped: 4, missing: 5, invalid: 1 },
        deviations: 6,
        key_unavailable: 0,
        by_outcome: [{ outcome_id: 'screening_completed.clear', ok: 300, capped: 3, missing: 4, invalid: 1 }],
        health_dimension: { enabled: true, measured_segments: 400, deviation_share: 0.015, score: 0.5 },
        inbox_findings: { open: 2, raised_in_period: 3 },
    };

    it('is null where the report carries none', () => {
        expect(readDelegateOutcomeBasis({})).toBeNull();
        expect(readDelegateOutcomeBasis({ delegate_outcome_basis: null })).toBeNull();
        expect(readDelegateOutcomeBasis(null)).toBeNull();
    });

    it('reads every figure', () => {
        const b = readDelegateOutcomeBasis({ delegate_outcome_basis: block });
        expect(b).toMatchObject({ segmentsJudged: 412, requiringBasis: 400, deviations: 6, keyUnavailable: 0 });
        expect(b?.byConformance).toEqual({ none: 12, ok: 390, capped: 4, missing: 5, invalid: 1 });
        expect(b?.byOutcome).toEqual([{ outcomeId: 'screening_completed.clear', ok: 300, capped: 3, missing: 4, invalid: 1 }]);
        expect(b?.health).toEqual({ enabled: true, measuredSegments: 400, deviationShare: 0.015, score: 0.5 });
        expect(b?.inbox).toEqual({ open: 2, raisedInPeriod: 3 });
        expect(b?.statement).toContain('does not check the system of record');
    });

    it('reads a dimension that is off, and drops malformed outcome rows', () => {
        const b = readDelegateOutcomeBasis({
            delegate_outcome_basis: {
                ...block,
                by_outcome: [null, { ok: 1 }, ...block.by_outcome],
                health_dimension: { enabled: false, measured_segments: null, deviation_share: null, score: null },
            },
        });
        expect(b?.byOutcome).toHaveLength(1);
        expect(b?.health.enabled).toBe(false);
        expect(b?.health.score).toBeNull();
    });
});
