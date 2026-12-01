/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What each replay verdict means, as the gateway core defines it.
 *
 * The core states every verdict once (`services/replay/diff.rs`,
 * `DEFINITIONS`) and publishes the table as
 * `core-gateway/tests/fixtures/replay_verdicts.json`. `verdict`, `meaning`
 * and `passes` here are that table, word for word, in its order, and
 * `src/lib/__tests__/replayVerdicts.test.ts` holds them to the fixture.
 * `label` is the console's own title for the verdict's tile.
 *
 * `passes`: `true` counts as a pass of the promotion gate, `false` does not,
 * `null` is excluded from the pass rate.
 */

export type ReplayVerdict =
    | 'matched'
    | 'policy_changed'
    | 'outcome_changed'
    | 'failed'
    | 'skipped';

export interface VerdictDefinition {
    verdict: ReplayVerdict;
    label: string;
    meaning: string;
    passes: boolean | null;
}

export const REPLAY_VERDICTS: readonly VerdictDefinition[] = [
    {
        verdict: 'matched',
        label: 'Matched',
        meaning: 'Same outcome, same governance decisions.',
        passes: true,
    },
    {
        verdict: 'policy_changed',
        label: 'Policy changed',
        meaning:
            'A governance decision differs: something is now blocked that was not, or the reverse.',
        passes: false,
    },
    {
        verdict: 'outcome_changed',
        label: 'Outcome changed',
        meaning: 'The run ended differently.',
        passes: false,
    },
    {
        verdict: 'failed',
        label: 'Failed',
        meaning: 'The replay itself could not run.',
        passes: false,
    },
    {
        verdict: 'skipped',
        label: 'Skipped',
        meaning: 'Deliberately not evaluated (the case is marked `skip_case`).',
        passes: null,
    },
];

/** The verdict's definition, then what the promotion gate makes of it. */
export function verdictHint(d: VerdictDefinition): string {
    const gate =
        d.passes === null
            ? 'Excluded from the pass rate.'
            : d.passes
              ? 'Counts as a pass.'
              : 'Does not pass.';
    return `${d.meaning} ${gate}`;
}
