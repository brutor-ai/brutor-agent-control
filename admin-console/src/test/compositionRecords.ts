/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Holding the console's composition to its records (`scripts/composition-records.mjs`).
 *
 * A composition test describes what the console composes (`describeComposition.ts`)
 * and compares it with a record, byte for byte. A difference, or a record that is
 * not there, fails the test with the command that records it. The records are
 * written only by that command, which turns the registry's switch
 * `BRUTOR_UPDATE_COMPOSITION_RECORDS` on: then a test writes the record it owns and
 * still compares the records it only reads. No other file is written; vitest's own
 * snapshot update never touches these records.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';

import { COMPOSITION_RECORDS, RECORD_SWITCH, recordOwner } from '../../scripts/composition-records.mjs';
import { toolFlag } from '../../scripts/tool-env.mjs';
import { REPO_ROOT, enterpriseUnderTest } from './sourceRoots';

/** What a comparison with a record found, or did. */
export type RecordOutcome =
    | { kind: 'matches' }
    | { kind: 'written'; previous: string | null }
    | { kind: 'missing'; message: string }
    | { kind: 'differs'; recorded: string; message: string };

export interface RecordCheck {
    /** The description of the composition, as `asRecord` writes it. */
    actual: string;
    /** The record, from the console's root. */
    file: string;
    /** True when this test writes the record while recording; false when it only reads one another test writes. */
    writes: boolean;
    /** The recording switch is on. */
    recording: boolean;
    /** The package whose tests run: a test writes only that package's records. */
    packageUnderTest: 'community' | 'enterprise';
    /** The console's root. */
    root?: string;
}

/**
 * Compares `actual` with the record `file`, or, recording and owning it, writes it.
 * A record path that is not a composition record is refused either way, and so is a
 * writer of another package's record.
 */
export function checkRecord({ actual, file, writes, recording, packageUnderTest, root = REPO_ROOT }: RecordCheck): RecordOutcome {
    const owner = recordOwner(file);
    if (owner === undefined) {
        throw new Error(`${file} is not a composition record (scripts/composition-records.mjs lists them)`);
    }
    if (writes && owner !== packageUnderTest) {
        throw new Error(`${file} is a record of the ${owner} package: a ${packageUnderTest} test only reads it`);
    }
    const command = COMPOSITION_RECORDS[owner].command;
    const absolute = path.join(root, file);
    const recorded = existsSync(absolute) ? readFileSync(absolute, 'utf8') : null;

    if (recording && writes) {
        if (recorded !== actual) {
            mkdirSync(path.dirname(absolute), { recursive: true });
            writeFileSync(absolute, actual);
        }
        return recorded === actual ? { kind: 'matches' } : { kind: 'written', previous: recorded };
    }
    if (recorded === null) {
        return { kind: 'missing', message: `${file} is not there. Record it with \`${command}\`, review it and commit it.` };
    }
    if (recorded === actual) return { kind: 'matches' };
    return {
        kind: 'differs',
        recorded,
        message:
            `${file} is not what the console composes now. If the change is intended, record it with \`${command}\`, ` +
            'review the diff and commit it with the change; otherwise the change is the bug.',
    };
}

/**
 * A failed comparison with a record. The test runner shows `expected` (the record) and
 * `actual` (the console) as a line-by-line diff under the message that says how to record it.
 */
export class RecordDiffers extends Error {
    readonly showDiff = true;

    constructor(message: string, readonly actual: string, readonly expected: string) {
        super(message);
        this.name = 'RecordDiffers';
    }
}

/** The recording switch, as the build tools read it. */
export const recordingCompositions = (): boolean => toolFlag(RECORD_SWITCH);

/**
 * Holds `actual` to the record `file` (a path from the console's root). `writes`: this test owns the
 * record and writes it while recording; a test that only reads another test's record passes false.
 */
export function expectRecord(actual: string, file: string, { writes }: { writes: boolean }): void {
    const packageUnderTest = enterpriseUnderTest() ? 'enterprise' : 'community';
    const outcome = checkRecord({ actual, file, writes, recording: recordingCompositions(), packageUnderTest });
    if (outcome.kind === 'missing') throw new Error(outcome.message);
    if (outcome.kind === 'differs') throw new RecordDiffers(outcome.message, actual, outcome.recorded);
}
