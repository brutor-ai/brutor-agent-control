/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The console waits for the browser before it says that something is copied.
 *
 * A browser may refuse the clipboard, and has none on a page without https.
 * A key that is shown once is lost when its dialog said "Copied" all the
 * same. So nothing is written to the clipboard and left alone: `useCopy`
 * waits and says what happened, and what is shown once uses it.
 */

import { readFileSync, readdirSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { NOT_SOURCE_DIRS, scanRoots, sourceName } from '../test/sourceRoots';

/** A copy whose end nobody waits for, or one that is quietly not made. */
const leftAlone = (text: string): boolean => /clipboard\?\.|(?:\bvoid|\brunUserAction\(|\brunBackground\()\s*navigator\.clipboard/.test(text);
/** Shown once, with a button to copy it. */
const shownOnce = (text: string): boolean => /not shown again|won't be shown again|cannot be shown again/.test(text) && /<Copy\b/.test(text);

function sources(dir: string): string[] {
    return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) return NOT_SOURCE_DIRS.has(entry.name) || entry.name === '__tests__' ? [] : sources(full);
        return /\.tsx?$/.test(entry.name) ? [full] : [];
    });
}

describe('a copy', () => {
    const files = scanRoots(sources).map((file) => ({ name: sourceName(file), text: readFileSync(file, 'utf8') }));

    it('is seen when nobody waits for it', () => {
        expect(leftAlone("void navigator.clipboard.writeText(value);")).toBe(true);
        expect(leftAlone("runUserAction(navigator.clipboard.writeText(key), 'copy');")).toBe(true);
        expect(leftAlone('await navigator.clipboard?.writeText(id);')).toBe(true);
        expect(leftAlone('await navigator.clipboard.writeText(id);')).toBe(false);
    });

    it('is always waited for', () => {
        expect(files.length).toBeGreaterThan(500);
        expect(files.filter(({ text }) => leftAlone(text)).map(({ name }) => name)).toEqual([]);
    });

    it('of something shown once says what happened', () => {
        const once = files.filter(({ text }) => shownOnce(text));
        expect(once.length).toBeGreaterThanOrEqual(4);
        expect(once.filter(({ text }) => !text.includes('useCopy()') || !text.includes('<CopyRefused')).map(({ name }) => name)).toEqual([]);
    });
});
