/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Where a sibling component is: `scripts/sibling-repositories.mjs`, the one
 * place a test or a script of the console looks for the Control Plane or
 * the gateway core.
 *
 * The console is `admin-console/` of its repository, and each sibling is the
 * directory of its own name beside it (`../control-plane`,
 * `../core-gateway`). Where it is not there, the cross-component tests are
 * skipped, and what they say names that place; where the run says every
 * sibling is there (`BRUTOR_TEST_SIBLINGS=required`), they fail instead.
 */

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterEach, describe, expect, it, vi } from 'vitest';

import { SIBLINGS, builtForTest, missingSibling, siblingPlace, siblingRepository, siblingsRequired, skipped } from '../../scripts/sibling-repositories.mjs';
import { REPO_ROOT } from '../test/sourceRoots';

const made: string[] = [];

/** A directory holding `admin/` (the console) and the sibling directories named. */
function layout(...siblings: string[]): string {
    const root = mkdtempSync(path.join(tmpdir(), 'sibling-repositories-'));
    made.push(root);
    for (const dir of ['admin', ...siblings]) mkdirSync(path.join(root, dir));
    return path.join(root, 'admin');
}

afterEach(() => {
    for (const root of made.splice(0)) rmSync(root, { recursive: true, force: true });
});

describe('siblingRepository', () => {
    it('names each sibling by its directory in the repository, and by nothing else', () => {
        expect(SIBLINGS['control-plane'].directory).toBe('control-plane');
        expect(SIBLINGS['core-gateway'].directory).toBe('core-gateway');
    });

    it.each(['control-plane', 'core-gateway'] as const)('finds the %s beside the console', (name) => {
        const admin = layout(name);
        expect(siblingRepository(name, admin)).toEqual({ root: path.resolve(admin, '..', name), place: path.resolve(admin, '..', name) });
    });

    it('finds nothing under another name, and says where it looked', () => {
        const admin = layout('brutor-gateway-control', 'brutor-gateway-core');
        const found = siblingRepository('control-plane', admin);
        expect(found.root).toBeNull();
        expect(found.place).toBe(path.resolve(admin, '..', 'control-plane'));
        expect(siblingPlace('control-plane')).toBe('../control-plane');
        expect(missingSibling('control-plane')).toBe('the Control Plane is not beside the console: it was looked for at ../control-plane');
        expect(missingSibling('core-gateway')).toBe('the gateway core is not beside the console: it was looked for at ../core-gateway');
    });

    it('a file under a sibling name is not the sibling', () => {
        const admin = layout();
        // A plain file where the directory would be.
        writeFileSync(path.resolve(admin, '..', 'core-gateway'), '');
        expect(siblingRepository('core-gateway', admin).root).toBeNull();
    });

    it('looks beside the console by default', () => {
        expect(siblingRepository('control-plane').place).toBe(path.resolve(REPO_ROOT, '..', 'control-plane'));
        expect(siblingRepository('control-plane').root).toBe(path.resolve(REPO_ROOT, '..', 'control-plane'));
    });

    it('refuses a sibling it does not know, by name', () => {
        // @ts-expect-error: not a sibling's name
        expect(() => siblingRepository('portal')).toThrow('No sibling is called "portal"');
    });
});

describe('a test whose sibling is not there', () => {
    it('is skipped, and says so, unless the run says every sibling is there', () => {
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
        try {
            for (const environment of [{}, { BRUTOR_TEST_SIBLINGS: '' }, { BRUTOR_TEST_SIBLINGS: 'optional' }]) {
                expect(siblingsRequired(environment)).toBe(false);
                skipped('the cases', 'not here', environment);
            }
            expect(warn.mock.calls.map((call) => String(call[0]))).toEqual(Array(3).fill('SKIPPED: the cases: not here'));
        } finally {
            warn.mockRestore();
        }
    });

    it('fails where BRUTOR_TEST_SIBLINGS=required: the test file does not load', () => {
        const environment = { BRUTOR_TEST_SIBLINGS: 'required' };
        expect(siblingsRequired(environment)).toBe(true);
        expect(() => skipped('the cases', 'not here', environment)).toThrow(
            'the cases: not here (BRUTOR_TEST_SIBLINGS=required: everything a test reads must be there)',
        );
    });

    it('refuses a value that is neither optional nor required', () => {
        expect(() => siblingsRequired({ BRUTOR_TEST_SIBLINGS: 'sometimes' })).toThrow('BRUTOR_TEST_SIBLINGS=sometimes is neither optional nor required');
    });
});

describe('a test that reads a build', () => {
    it('reads it when it is there', () => {
        const root = layout();
        writeFileSync(path.join(root, 'index.html'), '');
        expect(builtForTest(path.join(root, 'index.html'), 'the scan', { BRUTOR_TEST_SIBLINGS: 'required' })).toBe(true);
    });

    it('is skipped without it, and says so, unless the run says every input is there', () => {
        const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
        try {
            const missing = path.join(layout(), 'dist', 'index.html');
            expect(builtForTest(missing, 'the scan', {})).toBe(false);
            expect(String(warn.mock.calls[0]?.[0])).toBe(`SKIPPED: the scan: there is no build: ${missing} does not exist (npm run build)`);
            expect(() => builtForTest(missing, 'the scan', { BRUTOR_TEST_SIBLINGS: 'required' })).toThrow('BRUTOR_TEST_SIBLINGS=required');
        } finally {
            warn.mockRestore();
        }
    });
});
