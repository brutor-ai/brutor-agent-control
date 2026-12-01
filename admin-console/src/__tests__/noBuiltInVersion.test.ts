/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The public bundle does not carry the product version: the console asks the
 * control plane for it after sign-in. So no build-time `__APP_VERSION__`
 * define, and none read in source.
 *
 * The files are those of the edition under test (`../test/sourceRoots.ts`):
 * the Community package reads `src/` and its own `vite.config.ts`, and
 * nothing under `enterprise/`, which a Community tree does not have; the
 * Enterprise package runs this file again (`COMMUNITY_TESTS_RERUN`) and reads
 * `enterprise/src/` and `enterprise/vite.config.ts` as well.
 */

import { mkdtempSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { NOT_SOURCE_DIRS, REPO_ROOT, SRC_ROOT, enterpriseUnderTest, sourceRoots } from '../test/sourceRoots';

const SELF = path.join(SRC_ROOT, '__tests__', 'noBuiltInVersion.test.ts');

const files = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
        NOT_SOURCE_DIRS.has(e.name)
            ? []
            : e.isDirectory()
              ? files(path.join(dir, e.name))
              : /\.(ts|tsx|mjs)$/.test(e.name)
                ? [path.join(dir, e.name)]
                : [],
    );

/** What a build of each package directory reads: its `vite.config.ts` and its `src/`. */
const buildFiles = (packages: readonly string[]): string[] =>
    packages.flatMap((dir) => [path.join(dir, 'vite.config.ts'), ...files(path.join(dir, 'src'))]);

/** The package directories of the edition under test: the repository root for `src/`, and each added tree. */
const packagesUnderTest = (): string[] => sourceRoots().map((tree) => (tree === SRC_ROOT ? REPO_ROOT : tree));

const versionReaders = (paths: readonly string[]): string[] =>
    paths.filter((file) => file !== SELF).filter((file) => /__APP_VERSION__/.test(readFileSync(file, 'utf8')));

describe('no version in the bundle', () => {
    it('defines no __APP_VERSION__ and reads none, in the edition under test', () => {
        const read = buildFiles(packagesUnderTest());
        expect(read).toContain(path.join(REPO_ROOT, 'vite.config.ts'));
        expect(read.some((file) => file.startsWith(SRC_ROOT + path.sep))).toBe(true);
        // The Enterprise tree: read in full by the Enterprise run, not at all by the Community one.
        const enterprise = read.filter((file) => file.startsWith(path.join(REPO_ROOT, 'enterprise') + path.sep));
        expect({
            config: enterprise.includes(path.join(REPO_ROOT, 'enterprise', 'vite.config.ts')),
            source: enterprise.some((file) => file.startsWith(path.join(REPO_ROOT, 'enterprise', 'src') + path.sep)),
            any: enterprise.length > 0,
        }).toEqual({ config: enterpriseUnderTest(), source: enterpriseUnderTest(), any: enterpriseUnderTest() });
        expect(versionReaders(read)).toEqual([]);
    });

    it('catches a define in a vite configuration and a read in source, in every root, and skips installs', () => {
        const dir = mkdtempSync(path.join(tmpdir(), 'no-built-in-version-'));
        try {
            const community = path.join(dir, 'console');
            const extension = path.join(community, 'enterprise');
            const write = (file: string, text: string): string => {
                mkdirSync(path.dirname(file), { recursive: true });
                writeFileSync(file, text);
                return file;
            };
            const define = write(path.join(community, 'vite.config.ts'), "export default { define: { __APP_VERSION__: '\"1\"' } };\n");
            write(path.join(community, 'src', 'ok.ts'), 'export const a = 1;\n');
            const read = write(path.join(extension, 'src', 'deep', 'about.tsx'), 'export const v = __APP_VERSION__;\n');
            write(path.join(extension, 'vite.config.ts'), 'export default {};\n');
            write(path.join(extension, 'src', 'node_modules', 'pkg', 'index.mjs'), 'export const v = __APP_VERSION__;\n');
            const planted = buildFiles([community, extension]);
            expect(planted).toHaveLength(4);
            expect(versionReaders(planted).sort()).toEqual([define, read].sort());
        } finally {
            rmSync(dir, { recursive: true, force: true });
        }
    });
});
