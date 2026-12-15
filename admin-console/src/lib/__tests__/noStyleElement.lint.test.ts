/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The ESLint rule that refuses `<style>` elements (`eslint.config.js`, the
 * block named `html/no-style-element`; the rule is
 * `no-style-element` of the shared style system, `ui-style/src/eslint/`). The console's Content-Security-Policy
 * refuses a style element React renders, so its rules silently never apply.
 *
 * The rule runs here as the configuration defines it: on text (each way of
 * making a style element is refused as an error), on what it must leave
 * alone, and on the clean tree (the console's source holds none).
 */

import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';

import { ESLint, type Linter } from 'eslint';
import tseslint from 'typescript-eslint';
import { describe, expect, it } from 'vitest';

import config, { NO_STYLE_ELEMENT } from '../../../eslint.config.js';
import { REPO_ROOT } from '../../test/sourceRoots';

const blocks = config as Linter.Config[];
const block = blocks.filter((candidate) => candidate.name === NO_STYLE_ELEMENT);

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

describe('<style> elements', () => {
    it('is one block of the configuration, an error for the source', () => {
        expect(block).toHaveLength(1);
        expect(block[0].files).toEqual(['src/**/*.{ts,tsx,js,jsx}']);
        expect(block[0].rules).toEqual({ 'brutor-style/no-style-element': 'error' });
    });

    it('is refused as JSX, inside an SVG too (the plant)', async () => {
        const text = [
            'export const A = () => <style>{`.x{fill:red}`}</style>;',
            'export const B = () => <svg><defs><style>{`.y{}`}</style></defs></svg>;',
        ].join('\n');
        expect(await findings(text)).toEqual([
            '1: brutor-style/no-style-element jsx (error)',
            '2: brutor-style/no-style-element jsx (error)',
        ]);
    });

    it('is refused made with createElement, React\'s or the document\'s', async () => {
        const text = [
            "import React from 'react';",
            "export const A = () => React.createElement('style', null, '.x{}');",
            "export const B = () => document.createElement('style');",
            "export const C = () => document.createElementNS('http://www.w3.org/2000/svg', `style`);",
        ].join('\n');
        expect(await findings(text)).toEqual([
            '2: brutor-style/no-style-element create (error)',
            '3: brutor-style/no-style-element create (error)',
            '4: brutor-style/no-style-element create (error)',
        ]);
    });

    it('leaves alone a style prop, a class, another element and the word in text', async () => {
        const text = [
            'export const A = () => <div style={{ width: 4 }} className="style" />;',
            "export const B = () => document.createElement('div');",
            'export const C = () => <p>style</p>;',
        ].join('\n');
        expect(await findings(text)).toEqual([]);
    });

    it('is nowhere in the console source today (the clean tree)', async () => {
        const files: string[] = [];
        const walk = (dir: string) => {
            for (const entry of readdirSync(dir, { withFileTypes: true })) {
                const full = path.join(dir, entry.name);
                if (entry.isDirectory()) {
                    if (!['node_modules', 'generated', '__tests__'].includes(entry.name)) walk(full);
                } else if (/\.(tsx|jsx)$/.test(entry.name) && !/\.(test|spec)\./.test(entry.name)) files.push(full);
            }
        };
        walk(path.join(REPO_ROOT, 'src'));
        expect(files.length).toBeGreaterThan(300);
        const offending: string[] = [];
        for (const file of files) {
            if (!/<style\b|createElement(NS)?\(/.test(readFileSync(file, 'utf8'))) continue;
            const [result] = await eslint.lintText(readFileSync(file, 'utf8'), { filePath: file });
            if (result.messages.some((m) => m.ruleId === 'brutor-style/no-style-element')) offending.push(path.relative(REPO_ROOT, file));
        }
        expect(offending).toEqual([]);
    });
});
