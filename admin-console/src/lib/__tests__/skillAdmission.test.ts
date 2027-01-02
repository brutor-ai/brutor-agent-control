/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The words and checks of skill admission: only `clean` reads as clean, a refusal is explained, an exception's expiry is bounded. */

import { describe, expect, it } from 'vitest';

import {
    SCAN_STATE_HELP,
    SCAN_STATE_LABELS,
    SEPARATION_OF_DUTIES_REASON,
    asDecision,
    exceptionExpiryProblem,
    exceptionInForce,
    publishRefusalReasons,
    samePolicy,
    scanStateTone,
    type AdmissionPolicy,
    type ScanState,
} from '../skillAdmission';

const STATES: ScanState[] = ['clean', 'findings', 'error', 'timeout', 'not_run', 'incomplete', 'not_scanned', 'stale'];

describe('scan state', () => {
    it('reads as clean only for clean', () => {
        expect(STATES.filter((s) => scanStateTone(s) === 'ok')).toEqual(['clean']);
    });

    it('says Not scanned in its own words, never clean', () => {
        expect(SCAN_STATE_LABELS.not_scanned).toBe('Not scanned');
        expect(scanStateTone('not_scanned')).toBe('neutral');
        for (const s of STATES.filter((x) => x !== 'clean' && x !== 'findings')) {
            expect(SCAN_STATE_HELP[s]).toMatch(/not a clean result/);
        }
    });

    it('has a label and a help sentence for every state', () => {
        for (const s of STATES) {
            expect(SCAN_STATE_LABELS[s]).toBeTruthy();
            expect(SCAN_STATE_HELP[s]).toBeTruthy();
        }
    });
});

describe('publish refusal', () => {
    const decision = asDecision({
        admitted: false,
        skill_id: 's',
        content_hash: 'h',
        origin: 'zip',
        policy_version: 2,
        requirements: [
            { requirement: 'content_identity', satisfied: true, state: 'ok' },
            { requirement: 'scanner:cisco-skill-scanner', satisfied: false, state: 'not_scanned', detail: 'no scan of this content hash: scan it' },
            { requirement: 'separation_of_duties', satisfied: false, state: 'publisher_is_author', detail: 'x' },
        ],
    });

    it('lists the unsatisfied requirements only, with the separation-of-duties explanation', () => {
        expect(decision).not.toBeNull();
        expect(publishRefusalReasons(decision!)).toEqual([
            'Scanner cisco-skill-scanner: no scan of this content hash: scan it',
            SEPARATION_OF_DUTIES_REASON,
        ]);
    });

    it('reads nothing from what is not a decision', () => {
        expect(asDecision(null)).toBeNull();
        expect(asDecision({ requirements: 'x' })).toBeNull();
    });
});

describe('exception expiry', () => {
    const now = new Date('2026-11-25T12:00:00Z');
    const days = (n: number) => new Date(now.getTime() + n * 86_400_000);

    it('refuses nothing, the past, and beyond the policy maximum', () => {
        expect(exceptionExpiryProblem(null, now, 90)).toMatch(/Choose/);
        expect(exceptionExpiryProblem(days(-1), now, 90)).toMatch(/future/);
        expect(exceptionExpiryProblem(days(91), now, 90)).toMatch(/at most 90 days/);
    });

    it('accepts a date within the maximum', () => {
        expect(exceptionExpiryProblem(days(30), now, 90)).toBeNull();
        expect(exceptionExpiryProblem(days(89), now, 90)).toBeNull();
    });

    it('is in force until revoked or expired', () => {
        const base = { id: 'e', skill_id: 's', content_hash: 'h', scanner_id: 'x', kind: 'findings' as const, reason: 'r' };
        expect(exceptionInForce({ ...base, expires_at: days(1).toISOString() }, now)).toBe(true);
        expect(exceptionInForce({ ...base, expires_at: days(-1).toISOString() }, now)).toBe(false);
        expect(exceptionInForce({ ...base, expires_at: days(1).toISOString(), revoked_at: now.toISOString() }, now)).toBe(false);
    });
});

describe('policy comparison', () => {
    const policy = (over: Partial<AdmissionPolicy> = {}): AdmissionPolicy => ({
        origins: {
            manual: { required_scanners: [], separation_of_duties: false, dependency_pinning: 'off', commands_on_load: 'block', preapproved_shells: 'report' },
            zip: { required_scanners: ['cisco-skill-scanner'], separation_of_duties: true, dependency_pinning: 'off', commands_on_load: 'block', preapproved_shells: 'report' },
            git: { required_scanners: ['cisco-skill-scanner'], separation_of_duties: true, dependency_pinning: 'off', commands_on_load: 'block', preapproved_shells: 'report' },
        },
        trusted_origins: ['manual', 'zip', 'git'],
        block_severity: 'high',
        max_evidence_age_days: 30,
        max_exception_days: 90, rescan_days: 7, on_bad_rescan: 'alert',
        ...over,
    });

    it('ignores the order of lists and sees a change', () => {
        expect(samePolicy(policy(), policy({ trusted_origins: ['git', 'zip', 'manual'] }))).toBe(true);
        expect(samePolicy(policy(), policy({ block_severity: 'medium' }))).toBe(false);
    });
});
