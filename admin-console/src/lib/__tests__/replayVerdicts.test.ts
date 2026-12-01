/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The console's replay verdicts are the core's, word for word.
 *
 * The core defines each verdict once (`services/replay/diff.rs`,
 * `DEFINITIONS`) and publishes the table as
 * `core-gateway/tests/fixtures/replay_verdicts.json`, read here from the core
 * beside the console; without it these cases are skipped. The console's hints
 * once said `policy_changed` meant "a different rule decided it, same
 * outcome", and another verdict "usually a schema edit": neither is what the
 * gate counts.
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import { siblingForTest } from '../../../scripts/sibling-repositories.mjs';
import { REPLAY_VERDICTS, verdictHint } from '../replayVerdicts';

const CORE = siblingForTest('core-gateway', 'the replay verdicts are the core’s definitions');

interface Fixture {
    schema: string;
    verdicts: { verdict: string; meaning: string; passes: boolean | null }[];
}

const fixture = (): Fixture =>
    JSON.parse(readFileSync(resolve(CORE ?? '', 'tests/fixtures/replay_verdicts.json'), 'utf8')) as Fixture;

describe.skipIf(!CORE)('replay verdicts', () => {
    it('are the core’s definitions, in the core’s order', () => {
        const f = fixture();
        expect(f.schema).toBe('brutor/replay-verdicts/1');
        expect(REPLAY_VERDICTS.map(({ verdict, meaning, passes }) => ({ verdict, meaning, passes }))).toEqual(f.verdicts);
    });
});

describe('a verdict hint', () => {
    it('is the definition, then what the gate makes of it', () => {
        const by = Object.fromEntries(REPLAY_VERDICTS.map((d) => [d.verdict, d]));
        expect(verdictHint(by.matched)).toBe('Same outcome, same governance decisions. Counts as a pass.');
        expect(verdictHint(by.policy_changed)).toBe(
            'A governance decision differs: something is now blocked that was not, or the reverse. Does not pass.'
        );
        expect(verdictHint(by.skipped)).toBe(
            'Deliberately not evaluated (the case is marked `skip_case`). Excluded from the pass rate.'
        );
    });

    it('starts with the definition for every verdict', () => {
        for (const d of REPLAY_VERDICTS) expect(verdictHint(d).startsWith(d.meaning)).toBe(true);
    });
});

/**
 * The console's replay surfaces never say replay sends, re-runs or bills
 * anything: the same claims `core-gateway/tests/replay_guard.rs` refuses in
 * the replay code of both planes.
 */
const STALE_WORDING = [
    /live providers?/i,
    /dispatch(es)? judge/i,
    /real money/i,
    /same guardrails/i,
    /trajectory replay/i,
    /replays? hits?\b/i,
    /re-?runs? (the )?(recorded|production|request)/i,
    /real gateway path/i,
    /replay real traffic/i,
    /billed twice/i,
    /re-?issu(e|es|ing) (the )?(root|recorded|first) request/i,
    /provider latency/i,
    /score the answers/i,
    // A verdict replay cannot produce: it re-decides the recorded route.
    /shape_changed/i,
];

const REPLAY_SURFACES = [
    'src/components/ai-systems/ReplayPanel.tsx',
    'src/components/ai-systems/AISystemsFleetTab.tsx',
    'src/lib/aiSystemTypes.ts',
    'src/lib/replayVerdicts.ts',
];

const staleClaims = (text: string): string[] => {
    // A phrase may wrap across lines and string concatenations.
    const joined = text.replace(/['"]\s*\+\s*\n\s*['"]/g, '').replace(/\s*\n\s*(\*|\/\/)?\s*/g, ' ');
    return STALE_WORDING.flatMap((p) => joined.match(new RegExp(p.source, 'gi')) ?? []);
};

describe('the console’s replay wording', () => {
    it('never says replay sends, re-runs or bills anything', () => {
        const root = resolve(__dirname, '../../..');
        const found = REPLAY_SURFACES.flatMap((file) =>
            staleClaims(readFileSync(resolve(root, file), 'utf8')).map((claim) => `${file}: ${claim}`)
        );
        expect(found).toEqual([]);
    });

    it('catches the wording that shipped', () => {
        const shipped =
            "        'Offline evaluation: replay suites re-run recorded tasks against ' +\n" +
            "        'the system and score the answers. Shows the pass rate of the most ' +";
        expect(staleClaims(shipped)).toEqual(['re-run recorded', 'score the answers']);
        expect(staleClaims('It does not re-run your agent.')).toEqual([]);
        expect(staleClaims("    shape_changed: number;")).toEqual(['shape_changed']);
    });
});

describe('the verdicts replay can produce', () => {
    it('are five: replay re-decides the recorded route, so no verdict says the route changed', () => {
        expect(REPLAY_VERDICTS.map((d) => d.verdict)).toEqual([
            'matched',
            'policy_changed',
            'outcome_changed',
            'failed',
            'skipped',
        ]);
    });
});
