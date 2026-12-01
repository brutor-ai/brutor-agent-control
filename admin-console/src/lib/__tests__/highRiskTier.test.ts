/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Which AI Systems are high risk, decided in one place.
 *
 * `unacceptable` is stricter than `high` in the law, and Korea's AI Basic Act
 * classification `high_impact` counts the same, so every floor the console
 * shows for a high-risk system (the gate's human approval, the identity
 * policy's high-risk floor) applies to all of them. The decision is
 * `isHighRiskTier`, which reads the EU tier and the system's compliance
 * profile framework blocks (where Korea's classification lives); the guard
 * below holds every source file of both editions to it: no file compares a
 * risk tier with `'high'` or `'unacceptable'`, or anything with
 * `'high_impact'`, by hand, and no call leaves the framework blocks out.
 */

import { readFileSync, readdirSync, statSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { NOT_SOURCE_DIRS, scanRoots, sourceName } from '../../test/sourceRoots';
import { HIGH_RISK_CLASSIFICATIONS, HIGH_RISK_TIERS, highRiskClassification, isHighRiskTier } from '../aiAssetTypes';
import { HIGH_RISK_FLOOR_CONDITION, gateFloorsOf } from '../lifecycleGates';

/** A risk tier compared with a tier name by hand, either way round. */
const HAND_WRITTEN = /[Tt]ier\w*\)?\s*[!=]==?\s*['"](high|unacceptable)['"]|['"](high|unacceptable)['"]\s*[!=]==?\s*[\w.?]*[Tt]ier/;
/** Korea's classification compared by hand, or the helper called on the EU tier alone. */
const KOREA_BY_HAND = /[!=]==?\s*['"]high_impact['"]|['"]high_impact['"]\s*[!=]==?/;
const WITHOUT_FRAMEWORKS = /\b(isHighRiskTier|highRiskClassification)\(\s*[^,()]*(\([^()]*\))?[^,()]*\)|\b(isHighRiskTier|highRiskClassification)\([^,()]*(\([^()]*\))?[^,()]*,\s*(null|undefined)\s*\)/;

function sourceFiles(dir: string, out: string[] = []): string[] {
    for (const entry of readdirSync(dir)) {
        const full = join(dir, entry);
        if (statSync(full).isDirectory()) {
            if (entry === '__tests__' || entry === 'generated' || NOT_SOURCE_DIRS.has(entry)) continue;
            sourceFiles(full, out);
        } else if (/\.(ts|tsx)$/.test(entry) && !/\.test\.tsx?$/.test(entry)) {
            out.push(full);
        }
    }
    return out;
}

function handWritten(text: string): number[] {
    return text
        .split('\n')
        .flatMap((line, i) =>
            (HAND_WRITTEN.test(line) || KOREA_BY_HAND.test(line) || WITHOUT_FRAMEWORKS.test(line)) &&
            !line.trim().startsWith('//') &&
            !line.trim().startsWith('*')
                ? [i + 1]
                : [],
        );
}

const KOREA_HIGH = { korea: { classification: 'high_impact' } };
const KOREA_NOT_HIGH = { korea: { classification: 'not_high_impact' } };

describe('the high-risk tiers', () => {
    it('are high and unacceptable', () => {
        expect(HIGH_RISK_TIERS).toEqual(['high', 'unacceptable']);
        expect(isHighRiskTier('high', undefined)).toBe(true);
        expect(isHighRiskTier('unacceptable', KOREA_NOT_HIGH)).toBe(true);
        for (const lower of ['minimal', 'limited', null, undefined, '']) {
            expect(isHighRiskTier(lower, undefined)).toBe(false);
            expect(isHighRiskTier(lower, KOREA_NOT_HIGH)).toBe(false);
        }
    });

    it("count Korea's high-impact classification whatever the EU tier", () => {
        expect(HIGH_RISK_CLASSIFICATIONS).toEqual({ korea: { field: 'classification', values: ['high_impact'] } });
        for (const tier of ['minimal', 'limited', null, undefined]) {
            expect(isHighRiskTier(tier, KOREA_HIGH)).toBe(true);
            expect(isHighRiskTier(tier, { korea: { classification: 'HIGH_IMPACT' } })).toBe(true);
            expect(highRiskClassification(tier, KOREA_HIGH)).toBe('high_impact');
        }
        expect(highRiskClassification('unacceptable', KOREA_HIGH)).toBe('unacceptable');
        for (const frameworks of [{}, { korea: null }, { korea: 'high_impact' }, { korea: { risk_tier: 'high_impact' } }, { colorado: { classification: 'high_impact' } }]) {
            expect(isHighRiskTier(null, frameworks)).toBe(false);
        }
    });

    it('name every high-risk classification in the gate floor the Control Plane states', () => {
        expect(HIGH_RISK_FLOOR_CONDITION).toBe(
            "eu_ai_act_risk_tier in ('high', 'unacceptable') or korea.classification in ('high_impact')",
        );
        const [floor] = gateFloorsOf({ immutable_floors: [{ condition: HIGH_RISK_FLOOR_CONDITION, always_required: ['human_approval'] }] });
        expect(floor.when).toBe('On a high-risk system (risk tier high or unacceptable, or Korea: high_impact)');
    });
});

describe('guard: no source file decides high risk by hand', () => {
    it('every comparison is isHighRiskTier', () => {
        const offences = scanRoots((root) => sourceFiles(root)).flatMap((file) =>
            handWritten(readFileSync(file, 'utf8')).map((line) => `${sourceName(file)}:${line}`),
        );
        expect(offences, 'compare risk tiers with isHighRiskTier (src/lib/aiAssetTypes.ts)').toEqual([]);
    });

    it('sees the shapes it forbids', () => {
        expect(handWritten("const high = riskTier === 'high';")).toEqual([1]);
        expect(handWritten("{lifecycle.eu_ai_act_risk_tier === 'high' && (")).toEqual([1]);
        expect(handWritten("effectiveTier === 'high' || effectiveTier === 'unacceptable'")).toEqual([1]);
        expect(handWritten(`condition === "eu_ai_act_risk_tier == 'high'"`)).toEqual([1]);
        expect(handWritten("'unacceptable' !== tier")).toEqual([1]);
        expect(handWritten("const high = isHighRiskTier(riskTier);")).toEqual([1]);
        expect(handWritten('{isHighRiskTier(lifecycle.eu_ai_act_risk_tier) && (')).toEqual([1]);
        expect(handWritten('isHighRiskTier(tier, null)')).toEqual([1]);
        expect(handWritten('const k = highRiskClassification(source.risk_tier, undefined);')).toEqual([1]);
        expect(handWritten("const korea = block.classification === 'high_impact';")).toEqual([1]);
        expect(handWritten("'high_impact' !== fw.korea?.classification")).toEqual([1]);
        expect(handWritten('const high = isHighRiskTier(riskTier, frameworks);')).toEqual([]);
        expect(handWritten('isHighRiskTier(lifecycle.eu_ai_act_risk_tier, lifecycle.compliance_frameworks) && (')).toEqual([]);
        expect(handWritten('isHighRiskTier(tierOf(system), system.compliance_frameworks)')).toEqual([]);
    });
});
