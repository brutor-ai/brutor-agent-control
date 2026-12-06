/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The composition records are compared, never rewritten by a test run, and
 * written only by the record command, only where it is told to.
 */

import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { COMPOSITION_RECORDS, RECORD_SWITCH, recordOwner } from '../../../scripts/composition-records.mjs';
import { readRegistry, toolEnvironmentWith, toolFlag } from '../../../scripts/tool-env.mjs';
import { RecordDiffers, checkRecord, expectRecord, recordingCompositions } from '../compositionRecords';
import { REPO_ROOT, enterpriseUnderTest } from '../sourceRoots';

const COMMUNITY_RECORD = 'src/app/__tests__/recorded/composition.community.json';
const SHIPPED_RECORD = 'enterprise/src/host/app/__tests__/recorded/composition.shipped.json';

describe('a composition record', () => {
    let root: string;
    const at = (file: string): string => path.join(root, file);
    const put = (file: string, text: string): void => {
        mkdirSync(path.dirname(at(file)), { recursive: true });
        writeFileSync(at(file), text);
    };
    const base = { writes: true, recording: false, packageUnderTest: 'community' as const };

    beforeEach(() => {
        root = mkdtempSync(path.join(tmpdir(), 'composition-records-'));
    });
    afterEach(() => {
        rmSync(root, { recursive: true, force: true });
    });

    it('matches when the console composes what it records, byte for byte', () => {
        put(COMMUNITY_RECORD, '{\n  "a": 1\n}\n');
        expect(checkRecord({ ...base, root, file: COMMUNITY_RECORD, actual: '{\n  "a": 1\n}\n' })).toEqual({ kind: 'matches' });
    });

    it('fails on any difference, even a trailing newline, and leaves the record as it was', () => {
        put(COMMUNITY_RECORD, '{\n  "a": 1\n}\n');
        for (const actual of ['{\n  "a": 2\n}\n', '{\n  "a": 1\n}', '{\n  "a": 1,\n  "config": 2\n}\n']) {
            const outcome = checkRecord({ ...base, root, file: COMMUNITY_RECORD, actual });
            expect(outcome.kind).toBe('differs');
            expect(outcome).toMatchObject({ recorded: '{\n  "a": 1\n}\n' });
            expect(readFileSync(at(COMMUNITY_RECORD), 'utf8')).toBe('{\n  "a": 1\n}\n');
        }
    });

    it('names the command that records it, per package', () => {
        put(COMMUNITY_RECORD, 'old\n');
        put(SHIPPED_RECORD, 'old\n');
        const community = checkRecord({ ...base, root, file: COMMUNITY_RECORD, actual: 'new\n' });
        const shipped = checkRecord({ ...base, packageUnderTest: 'enterprise', root, file: SHIPPED_RECORD, actual: 'new\n' });
        expect(community.kind === 'differs' && community.message).toContain('`npm run record:composition`');
        expect(community.kind === 'differs' && community.message).toContain(COMMUNITY_RECORD);
        expect(shipped.kind === 'differs' && shipped.message).toContain('`npm run enterprise:record:composition`');
    });

    it('that is not there fails, and is not created by a test run', () => {
        const outcome = checkRecord({ ...base, root, file: COMMUNITY_RECORD, actual: 'new\n' });
        expect(outcome).toEqual({ kind: 'missing', message: expect.stringContaining('`npm run record:composition`') as string });
        expect(existsSync(at(COMMUNITY_RECORD))).toBe(false);
    });

    it('is written while recording, by the test that owns it', () => {
        put(COMMUNITY_RECORD, 'old\n');
        expect(checkRecord({ ...base, recording: true, root, file: COMMUNITY_RECORD, actual: 'new\n' })).toEqual({ kind: 'written', previous: 'old\n' });
        expect(readFileSync(at(COMMUNITY_RECORD), 'utf8')).toBe('new\n');
        // recorded again with nothing changed: nothing is written
        expect(checkRecord({ ...base, recording: true, root, file: COMMUNITY_RECORD, actual: 'new\n' })).toEqual({ kind: 'matches' });
        // and a record that was not there is created
        expect(checkRecord({ ...base, packageUnderTest: 'enterprise', recording: true, root, file: SHIPPED_RECORD, actual: 'x\n' })).toEqual({
            kind: 'written',
            previous: null,
        });
        expect(readFileSync(at(SHIPPED_RECORD), 'utf8')).toBe('x\n');
    });

    it('is still compared while recording by a test that only reads it', () => {
        put(COMMUNITY_RECORD, 'old\n');
        const outcome = checkRecord({ ...base, writes: false, recording: true, root, file: COMMUNITY_RECORD, actual: 'new\n' });
        expect(outcome.kind).toBe('differs');
        expect(readFileSync(at(COMMUNITY_RECORD), 'utf8')).toBe('old\n');
    });

    it('of the other package cannot be written by this one', () => {
        put(COMMUNITY_RECORD, 'old\n');
        expect(() => checkRecord({ ...base, packageUnderTest: 'enterprise', recording: true, root, file: COMMUNITY_RECORD, actual: 'new\n' })).toThrow(
            'is a record of the community package: a enterprise test only reads it',
        );
        expect(() => checkRecord({ ...base, root, file: SHIPPED_RECORD, actual: 'new\n' })).toThrow('is a record of the enterprise package');
        expect(readFileSync(at(COMMUNITY_RECORD), 'utf8')).toBe('old\n');
    });

    it('is only a file the list names: any other path is refused, recording or not', () => {
        for (const file of [
            'src/app/__tests__/screens.recorded.json',
            'src/app/__tests__/__snapshots__/principals.pieces.recorded.test.tsx.snap',
            'package.json',
            '../outside.json',
        ]) {
            expect(() => checkRecord({ ...base, recording: true, root, file, actual: 'x' })).toThrow('is not a composition record');
            expect(existsSync(at(file))).toBe(false);
        }
    });
});

describe('holding the console to a record', () => {
    it('passes when the record is what the console composes', () => {
        const file = COMMUNITY_RECORD;
        expectRecord(readFileSync(path.join(REPO_ROOT, file), 'utf8'), file, { writes: false });
    });

    it('fails with the record and the console as a diff, under the command that records it', () => {
        // a record of the package under test, which this test could write if it were recording
        const file = enterpriseUnderTest() ? SHIPPED_RECORD : COMMUNITY_RECORD;
        const command = enterpriseUnderTest() ? 'npm run enterprise:record:composition' : 'npm run record:composition';
        const recorded = readFileSync(path.join(REPO_ROOT, file), 'utf8');
        let failure: unknown;
        try {
            expectRecord(`${recorded} `, file, { writes: true });
        } catch (error) {
            failure = error;
        }
        expect(failure).toBeInstanceOf(RecordDiffers);
        expect(failure).toMatchObject({ showDiff: true, expected: recorded, actual: `${recorded} ` });
        expect((failure as Error).message).toContain(`\`${command}\``);
        // a test run wrote nothing
        expect(readFileSync(path.join(REPO_ROOT, file), 'utf8')).toBe(recorded);
    });
});

describe('the list of composition records', () => {
    const sets = Object.entries(COMPOSITION_RECORDS).filter(([edition]) => edition === 'community' || enterpriseUnderTest());

    it('names each record once, under the package that writes it', () => {
        const all = Object.values(COMPOSITION_RECORDS).flatMap((set) => set.records);
        expect(new Set(all).size).toBe(all.length);
        for (const [edition, set] of Object.entries(COMPOSITION_RECORDS)) {
            for (const file of set.records) {
                expect(recordOwner(file)).toBe(edition);
                expect({ file, inPackage: file.startsWith(set.packageDir === '.' ? 'src/' : `${set.packageDir}/`) }).toEqual({ file, inPackage: true });
            }
        }
    });

    it.each(sets)('the %s tests and records are there, no test uses a vitest snapshot, and each record has a test that writes it', (_edition, set) => {
        const tests = set.tests.map((file) => readFileSync(path.join(REPO_ROOT, file), 'utf8'));
        expect(set.records.filter((file) => !existsSync(path.join(REPO_ROOT, file)))).toEqual([]);
        // vitest's own file snapshots would be rewritten by `vitest -u`, with every other snapshot
        expect(set.tests.filter((_file, index) => /toMatchFileSnapshot|toMatchSnapshot|toMatchInlineSnapshot/.test(tests[index]))).toEqual([]);
        // every record of the package is written by one of its tests
        const unwritten = set.records.filter((file) => !tests.some((source) => source.includes(path.basename(file)) && /writes: true/.test(source)));
        expect(unwritten).toEqual([]);
    });
});

describe('the recording switch', () => {
    it('is a build-tool switch of the Community registry, off unless set', () => {
        const variable = readRegistry('community')?.variables.find((candidate) => candidate.name === RECORD_SWITCH);
        expect(variable).toMatchObject({ read_by: 'tool', type: 'boolean', default: 'false', edition: 'both', build_name: null });
        expect(toolFlag(RECORD_SWITCH, {})).toBe(false);
        expect(toolFlag(RECORD_SWITCH, { [RECORD_SWITCH]: '1' })).toBe(true);
        expect(() => toolFlag(RECORD_SWITCH, { [RECORD_SWITCH]: 'please' })).toThrow(`${RECORD_SWITCH} is not valid`);
    });

    it('is off in an ordinary test run', () => {
        expect(recordingCompositions()).toBe(false);
    });

    it('is what the record command turns on for the tests it runs', () => {
        const environment = toolEnvironmentWith([RECORD_SWITCH], { PATH: '/bin' });
        expect(environment).toEqual({ PATH: '/bin', [RECORD_SWITCH]: 'true' });
        expect(toolFlag(RECORD_SWITCH, environment)).toBe(true);
    });
});
