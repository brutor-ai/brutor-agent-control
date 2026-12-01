/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The images and the CI install exactly what `package-lock.json` records,
 * with npm's own check of peer dependencies: `npm ci` and no flag that
 * switches the check off. A lock file that does not install that way is
 * repaired, not installed around.
 */

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

import { findWorkflows } from '../test/workflows';

const ROOT = path.resolve(__dirname, '..', '..');

/** The image of each package in this tree: a Community tree has no enterprise/. */
const IMAGES = ['Dockerfile', 'enterprise/Dockerfile'].filter((file) => existsSync(path.join(ROOT, file)));

/**
 * The files that install the dependencies, by their path from the root: the
 * images and the console's workflows, in this repository or at the root of
 * the public one (`../test/workflows.ts`).
 */
const INSTALLERS = [...IMAGES, ...findWorkflows(ROOT).mine.map((file) => path.relative(ROOT, file).split(path.sep).join('/'))];

/** The pages that tell a person how to install. */
const READMES = ['README.md', 'enterprise/README.md', 'docs/getting-started-guide.md'].filter((file) => existsSync(path.join(ROOT, file)));

/** The commands of a file, without its comments. */
const commands = (file: string) =>
    readFileSync(path.join(ROOT, file), 'utf8')
        .split('\n')
        .filter((line) => !line.trimStart().startsWith('#'))
        .join('\n');

describe('the install of the dependencies', () => {
    it.each(IMAGES)('is `npm ci` in %s', (file) => {
        expect(commands(file)).toMatch(/^RUN npm ci\b/m);
        expect(commands(file)).not.toMatch(/\bnpm (install|i)\b/);
    });

    it.each(INSTALLERS)('switches no peer-dependency check off in %s', (file) => {
        expect(commands(file)).not.toMatch(/--legacy-peer-deps|--force\b|legacy-peer-deps\s*=\s*true/);
    });

    it.each(READMES)('is not told to do so by %s either', (file) => {
        expect(readFileSync(path.join(ROOT, file), 'utf8')).not.toMatch(/--legacy-peer-deps/);
    });

    it.each(['.npmrc', '../.npmrc'])('has no %s that switches it off for everyone', (file) => {
        // ../.npmrc: the repository root's, the npm workspace root, which npm reads too.
        const npmrc = path.join(ROOT, file);
        expect(existsSync(npmrc) ? readFileSync(npmrc, 'utf8') : '').not.toMatch(/legacy-peer-deps\s*=\s*true|force\s*=\s*true/);
    });
});

/**
 * A lock that installs is not yet a tree that resolves: npm hoists what one
 * workspace declares to the root, where it also satisfies a peer of another
 * workspace's dependency that the other workspace never declared. `npm ci`
 * then installs, and a fresh resolve (`npm install` without the lock, which
 * every dependency update is) fails with ERESOLVE, or picks a version the
 * code was never built with. So every workspace declares each required peer
 * of each of its direct dependencies itself; an optional peer
 * (`peerDependenciesMeta.<name>.optional`) is the dependency's to do without.
 */
type LockEntry = {
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
    peerDependencies?: Record<string, string>;
    optionalDependencies?: Record<string, string>;
    peerDependenciesMeta?: Record<string, { optional?: boolean }>;
    workspaces?: string[];
};

/** [workspace, direct dependency, the peer it requires that the workspace does not declare]. */
export function undeclaredPeers(packages: Record<string, LockEntry>): [string, string, string][] {
    const found: [string, string, string][] = [];
    for (const workspace of packages['']?.workspaces ?? []) {
        const entry = packages[workspace];
        if (!entry) continue;
        const declared = new Set(
            [entry.dependencies, entry.devDependencies, entry.peerDependencies, entry.optionalDependencies].flatMap((deps) => Object.keys(deps ?? {})),
        );
        for (const dependency of declared) {
            const installed = packages[`${workspace}/node_modules/${dependency}`] ?? packages[`node_modules/${dependency}`];
            for (const peer of Object.keys(installed?.peerDependencies ?? {})) {
                if (installed?.peerDependenciesMeta?.[peer]?.optional) continue;
                if (!declared.has(peer)) found.push([workspace, dependency, peer]);
            }
        }
    }
    return found;
}

describe('the dependency tree', () => {
    const lockFile = path.join(ROOT, '..', 'package-lock.json');
    const lock = JSON.parse(readFileSync(lockFile, 'utf8')) as { packages: Record<string, LockEntry> };

    it('names this console as a workspace of the root lock', () => {
        expect(lock.packages['']?.workspaces).toContain('admin-console');
    });

    it('declares, in every workspace, each required peer of its direct dependencies', () => {
        expect(undeclaredPeers(lock.packages)).toEqual([]);
    });

    it('finds a planted undeclared peer, and leaves an optional or a declared one alone', () => {
        const packages: Record<string, LockEntry> = {
            '': { workspaces: ['app'] },
            app: { dependencies: { editor: '^4', react: '^18' } },
            'node_modules/editor': {
                peerDependencies: { react: '*', 'react-dom': '*', 'editor-core': '*' },
                peerDependenciesMeta: { 'editor-core': { optional: true } },
            },
        };
        expect(undeclaredPeers(packages)).toEqual([['app', 'editor', 'react-dom']]);
        packages.app.devDependencies = { 'react-dom': '^18' };
        expect(undeclaredPeers(packages)).toEqual([]);
    });
});
