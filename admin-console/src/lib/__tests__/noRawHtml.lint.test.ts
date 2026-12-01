/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The ESLint rule that refuses `dangerouslySetInnerHTML` (`eslint.config.js`,
 * the block named `html/no-raw-html`; the rule is
 * `scripts/eslint/no-raw-html.js`): a partner's finding title, an evidence
 * value or any other answer is rendered as text, never as markup.
 *
 * The rule runs here as the configuration defines it, on text (the plant:
 * each way of writing the prop is refused as an error), on the clean tree
 * (the console's source holds none), and it is switched on for every file of
 * the source, tests included.
 */

import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

import { ESLint, type Linter } from 'eslint';
import tseslint from 'typescript-eslint';
import { describe, expect, it } from 'vitest';

import config, { NO_RAW_HTML } from '../../../eslint.config.js';
import { REPO_ROOT } from '../../test/sourceRoots';

const blocks = config as Linter.Config[];
const block = blocks.filter((candidate) => candidate.name === NO_RAW_HTML);

const eslint = new ESLint({
    cwd: REPO_ROOT,
    overrideConfigFile: true,
    overrideConfig: [
        { files: ['**/*.{ts,tsx}'], languageOptions: { parser: tseslint.parser, parserOptions: { ecmaFeatures: { jsx: true } } } },
        ...block,
    ],
});

async function findings(text: string, file = 'src/components/Planted.tsx'): Promise<string[]> {
    const [result] = await eslint.lintText(text, { filePath: path.join(REPO_ROOT, file) });
    return result.messages.map((m) => `${m.line}: ${m.ruleId} ${m.messageId} (${m.severity === 2 ? 'error' : 'warning'})`);
}

describe('dangerouslySetInnerHTML', () => {
    it('is one block of the configuration, an error for the whole source', () => {
        expect(block).toHaveLength(1);
        expect(block[0].files).toEqual(['src/**/*.{ts,tsx,js,jsx}']);
        expect(block[0].ignores).toBeUndefined();
        expect(block[0].rules).toEqual({ 'brutor-html/no-raw-html': 'error' });
    });

    it('is refused as a JSX attribute (the plant)', async () => {
        expect(await findings('export const X = ({ t }: { t: string }) => <div dangerouslySetInnerHTML={{ __html: t }} />;\n')).toEqual([
            '1: brutor-html/no-raw-html jsx (error)',
        ]);
    });

    it('is refused in props built for createElement or spread into an element', async () => {
        const text = [
            "import React from 'react';",
            "export const A = (t: string) => React.createElement('div', { dangerouslySetInnerHTML: { __html: t } });",
            "export const B = (t: string) => <div {...{ 'dangerouslySetInnerHTML': { __html: t } }} />;",
            'export const C = (t: string) => ({ [`dangerouslySetInnerHTML`]: { __html: t } });',
        ].join('\n');
        expect(await findings(text)).toEqual([
            '2: brutor-html/no-raw-html object (error)',
            '3: brutor-html/no-raw-html object (error)',
            '4: brutor-html/no-raw-html object (error)',
        ]);
    });

    it('is refused in a test file as well', async () => {
        expect(await findings('export const X = () => <i dangerouslySetInnerHTML={{ __html: "" }} />;\n', 'src/components/__tests__/X.test.tsx')).toHaveLength(1);
    });

    it('leaves text alone: a text node, a <pre> of JSON, a prop of another name', async () => {
        const text = [
            'export const A = ({ t }: { t: string }) => <p title={t}>{t}</p>;',
            'export const B = ({ e }: { e: unknown }) => <pre>{JSON.stringify(e, null, 2)}</pre>;',
            "export const C = { innerText: 'x', dangerouslySetInnerHTMLNot: 1 };",
        ].join('\n');
        expect(await findings(text)).toEqual([]);
    });

    it('is nowhere in the console source today (the clean tree)', () => {
        const files: string[] = [];
        const walk = (dir: string) => {
            for (const entry of readdirSync(dir, { withFileTypes: true })) {
                const full = path.join(dir, entry.name);
                if (entry.isDirectory()) {
                    if (entry.name !== 'node_modules' && entry.name !== 'generated') walk(full);
                } else if (/\.(tsx?|jsx?)$/.test(entry.name) && !full.endsWith('noRawHtml.lint.test.ts')) files.push(full);
            }
        };
        walk(path.join(REPO_ROOT, 'src'));
        expect(files.length).toBeGreaterThan(500);
        expect(files.filter((file) => readFileSync(file, 'utf8').includes('dangerouslySetInnerHTML')).map((f) => path.relative(REPO_ROOT, f))).toEqual([]);
    });
});
