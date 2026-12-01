/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';

import {
    ageFiguresText,
    consumptionLines,
    edgeConsumedAgeText,
    edgeRecordedAgeText,
    readAgeFigures,
    readConsumptions,
    reasonCountsText,
} from '../consumptions';
import { buildCompositionModel } from '../composition';
import { COMPOSITION_PAYLOAD } from '../../components/ai-systems/__tests__/fixtures/compositionPayload';

const entry = (o: Record<string, unknown> = {}) => ({
    policy_id: 'recommend', action: 'mcp:apps/set_recommendation', dependency_id: 'dep1', outcome_id: 'screening_completed',
    mode: 'enforce', effect: 'deny', consumed: 41, refused_by_reason: { expired: 3, version_mismatch: 1 }, held_by_reason: {},
    audit_would_refuse_by_reason: {}, consumed_age_seconds: { count: 41, p50: 120, p95: 840 }, ...o,
});

describe('readConsumptions', () => {
    it('reads each entry and keeps only counts', () => {
        const [e] = readConsumptions({ consumptions: [entry()] }) ?? [];
        expect(e).toMatchObject({ policyId: 'recommend', consumed: 41, refusedByReason: { expired: 3, version_mismatch: 1 }, consumedAge: { count: 41, p50: 120, p95: 840 } });
    });
    it('is null where the report has no section, an empty one or none valid', () => {
        expect(readConsumptions({})).toBeNull();
        expect(readConsumptions({ consumptions: [] })).toBeNull();
        expect(readConsumptions({ consumptions: [{ nope: 1 }] })).toBeNull();
        expect(readConsumptions('x')).toBeNull();
    });
    it('drops a count that is not a count, and a deleted policy keeps a null mode', () => {
        const [e] = readConsumptions({ consumptions: [entry({ mode: null, effect: null, refused_by_reason: { expired: -1, no_outcome: 2, odd: 'x' } })] }) ?? [];
        expect(e.refusedByReason).toEqual({ no_outcome: 2 });
        expect(e.mode).toBeNull();
    });
    it('keeps a missing age as no sample', () => {
        const [e] = readConsumptions({ consumptions: [entry({ consumed_age_seconds: undefined })] }) ?? [];
        expect(e.consumedAge).toEqual({ count: 0, p50: null, p95: null });
    });
});

describe('the words', () => {
    it('states the period', () => {
        const [e] = readConsumptions({ consumptions: [entry({ held_by_reason: { basis_nonconforming: 2 }, audit_would_refuse_by_reason: { expired: 5 } })] }) ?? [];
        expect(consumptionLines(e)).toEqual([
            '41 commits relied on the delegate\'s outcome.',
            'Refused: 4 (the outcome has expired or is too old 3, the outcome was for another version of the record 1).',
            'Held for approval: 2 (the outcome\'s basis does not conform 2).',
            'In audit mode the policy would have refused or held 5 (the outcome has expired or is too old 5).',
            'The delegate\'s data was median 2 min, 95th percentile 14 min (41 commits) old when a commit relied on it.',
        ]);
    });
    it('says no commit relied on the data when there is no sample, rather than an age', () => {
        const [e] = readConsumptions({ consumptions: [entry({ consumed: 0, refused_by_reason: {}, consumed_age_seconds: { count: 0, p50: null, p95: null } })] }) ?? [];
        const lines = consumptionLines(e);
        expect(lines[0]).toBe('0 commits relied on the delegate\'s outcome.');
        expect(lines[lines.length - 1]).toContain('No commit relied');
    });
    it('formats ages and reasons', () => {
        expect(ageFiguresText({ count: 1, p50: 30, p95: null }, 'commit')).toBe('median 30 s (1 commit)');
        expect(ageFiguresText({ count: 0, p50: null, p95: null }, 'commit')).toBeNull();
        expect(reasonCountsText({})).toBeNull();
        expect(readAgeFigures({ count: -1 })).toBeNull();
        expect(readAgeFigures({ count: 2, p50: 4, p95: 9 })).toEqual({ count: 2, p50: 4, p95: 9 });
    });
});

describe('the age on a composition edge', () => {
    const dep = (basis: unknown) => ({ outcome_basis: basis });
    it('says the age of the data when relied on and when received, each only with a sample', () => {
        const d = dep({ recorded_age_seconds: { count: 9, p50: 60, p95: 300 }, consumed_age_seconds: { count: 4, p50: 180, p95: 600 } });
        expect(edgeConsumedAgeText(d)).toBe('median 3 min, 95th percentile 10 min (4 commits)');
        expect(edgeRecordedAgeText(d)).toBe('median 1 min, 95th percentile 5 min (9 outcomes)');
        expect(edgeConsumedAgeText(dep({ consumed_age_seconds: { count: 0, p50: null, p95: null } }))).toBeNull();
        expect(edgeConsumedAgeText(dep(null))).toBeNull();
        expect(edgeConsumedAgeText({})).toBeNull();
    });
    it('shows on the shared-service node as facts, and on no node without a sample', () => {
        const withAge = {
            ...COMPOSITION_PAYLOAD,
            dependencies: COMPOSITION_PAYLOAD.dependencies.map((d, i) => ({
                ...d,
                outcome_basis: i === 0 ? { window_hours: 24, outcomes: 9, by_conformance: {}, recorded_age_seconds: { count: 9, p50: 60, p95: 300 }, consumed_age_seconds: { count: 4, p50: 180, p95: 600 } } : null,
            })),
        };
        const nodes = buildCompositionModel(withAge as never).sections.flatMap((s) => s.nodes);
        const aged = nodes.filter((n) => n.facts.some((f) => f.label === 'Data age when relied on'));
        expect(aged).toHaveLength(1);
        expect(aged[0].facts.find((f) => f.label === 'Data age when relied on')?.value).toContain('median 3 min');
        expect(aged[0].facts.find((f) => f.label === 'Data age at receipt')?.value).toContain('9 outcomes');
        const plain = buildCompositionModel(COMPOSITION_PAYLOAD).sections.flatMap((s) => s.nodes);
        expect(plain.some((n) => n.facts.some((f) => f.label.startsWith('Data age')))).toBe(false);
    });
});
