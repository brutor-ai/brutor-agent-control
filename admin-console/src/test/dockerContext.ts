/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The build context of the console's images, for the tests that read it.
 *
 * Every image is built from the repository root (`docker build -f
 * admin-console/Dockerfile .`), and each Dockerfile has its own ignore file
 * beside it (`<Dockerfile>.dockerignore`), which BuildKit reads instead of a
 * `.dockerignore` at the root. Its patterns name paths from the repository
 * root.
 */

import { readFileSync } from 'node:fs';
import path from 'node:path';

import { REPO_ROOT } from './sourceRoots';

/** The repository root: the build context of every image. */
export const CONTEXT_ROOT = path.resolve(REPO_ROOT, '..');

/** A file of this package (a path from admin-console/) as the build context names it. */
export function contextPath(file: string): string {
    return path.relative(CONTEXT_ROOT, path.join(REPO_ROOT, file)).split(path.sep).join('/');
}

/** One pattern of an ignore file as a test on a context path: `**` crosses directories, `*` and `?` do not. */
function pattern(text: string): RegExp {
    const source = text
        .replace(/^\/+|\/+$/g, '')
        .split(/(\*\*\/|\/\*\*|\*\*|\*|\?)/)
        .map((part) => {
            if (part === '**/') return '(?:.*/)?';
            if (part === '/**') return '(?:/.*)?';
            if (part === '**') return '.*';
            if (part === '*') return '[^/]*';
            if (part === '?') return '[^/]';
            return part.replace(/[.+^${}()|[\]\\]/g, '\\$&');
        })
        .join('');
    return new RegExp(`^${source}$`);
}

/**
 * Whether the ignore file of a Dockerfile (a path from admin-console/) sends
 * a context path to the build, by Docker's rules: the last pattern that
 * matches the path or a directory above it decides, and `!` takes a path
 * back in.
 */
export function sentBy(ignoreFile: string): (contextFile: string) => boolean {
    const rules = readFileSync(path.join(REPO_ROOT, ignoreFile), 'utf8')
        .split('\n')
        .map((line) => line.trim())
        .filter((line) => line !== '' && !line.startsWith('#'))
        .map((line) => ({ back: line.startsWith('!'), test: pattern(line.replace(/^!/, '')) }));
    return (contextFile) => {
        const parts = contextFile.split('/');
        const paths = parts.map((_, i) => parts.slice(0, i + 1).join('/'));
        let sent = true;
        for (const rule of rules) {
            if (paths.some((p) => rule.test.test(p))) sent = rule.back;
        }
        return sent;
    };
}
