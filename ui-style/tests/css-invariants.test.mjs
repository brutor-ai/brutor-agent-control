/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Guards the properties that make a stylesheet fragile. These are the
 * rules a reviewer would otherwise have to remember.
 */

import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

import postcss from 'postcss';
import { describe, expect, it } from 'vitest';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
const css = (name) => readFileSync(join(ROOT, 'src', 'css', name), 'utf8');

/**
 * Comments legitimately name the very things these tests ban — they record
 * why the bans exist — so declarations are checked, not prose.
 */
const declarations = (name) => css(name).replace(/\/\*[\s\S]*?\*\//g, '');

const ALL = ['tokens.css', 'base.css', 'layout.css', 'components.css', 'index.css'];

/**
 * Tailwind utility class names no stylesheet may redefine globally.
 * Redefining any of these makes markup lie about its own layout: a page
 * clips its content with no scrollbar.
 */
const UTILITY_SELECTORS = [
    /\.h-full(?![\w-])/,
    /\.flex-1(?![\w-])/,
    /\.overflow-auto(?![\w-])/,
    /\.overflow-hidden(?![\w-])/,
    /\.flex-col(?![\w-])/,
    /\.h-screen(?![\w-])/,
    /\.min-h-0(?![\w-])/,
];

describe('every stylesheet is parseable CSS', () => {
    /*
     * A real parse, not a regex. It catches, for example, a generated
     * comment that lists the role variables as a slash-separated glob: the
     * glob's trailing star plus the slash closes the comment early and
     * breaks the whole build with "Unknown word fall", which is invisible
     * on review. (Writing that glob here would break this file the same
     * way.)
     */
    for (const name of ALL) {
        it(`${name} parses`, () => {
            const text = css(name);
            expect(() => postcss.parse(text, { from: name })).not.toThrow();
        });
    }

    it('no comment contains a premature terminator', () => {
        for (const name of ALL) {
            // A `*/` inside comment prose ends the comment where the author
            // did not intend it to.
            const comments = [...css(name).matchAll(/\/\*([\s\S]*?)\*\//g)].map((m) => m[1]);
            for (const body of comments) {
                expect(body, `${name}: comment body contains */`).not.toContain('*/');
            }
        }
    });
});

describe('no global redefinition of Tailwind utilities', () => {
    for (const name of ALL) {
        it(`${name} defines no layout utility`, () => {
            // Selectors only — comments explain the ban and legitimately
            // name these classes.
            const withoutComments = declarations(name);
            for (const pattern of UTILITY_SELECTORS) {
                expect(withoutComments, `${name} must not redefine ${pattern}`).not.toMatch(pattern);
            }
        });
    }
});

describe('no !important in the theme layer', () => {
    /*
     * A per-class override table needs `!important` to beat Tailwind's
     * utilities. A theme-aware palette needs none: the variable *is* the
     * utility's value.
     */
    it('tokens.css has none', () => {
        expect(declarations('tokens.css')).not.toMatch(/!important/);
    });

    it('layout.css has none', () => {
        expect(declarations('layout.css')).not.toMatch(/!important/);
    });

    it('components.css uses it only for vendor autofill overrides', () => {
        const offenders = declarations('components.css')
            .split('\n')
            .filter((l) => l.includes('!important'));
        expect(offenders).toEqual([]);
    });

    it('base.css uses it only where the browser gives no choice', () => {
        // Chrome ignores `background-color` on autofilled inputs; an inset
        // shadow with `!important` is the documented workaround.
        const offenders = declarations('base.css')
            .split('\n')
            .filter((l) => l.includes('!important'))
            .filter((l) => !l.includes('-webkit-box-shadow') && !l.includes('-webkit-text-fill-color'));
        expect(offenders).toEqual([]);
    });
});

describe('every theme defines every semantic token', () => {
    /*
     * A token missing from one theme silently inherits the previous theme's
     * value, which is how "light text on a light chip" bugs appear.
     */
    it('no theme is missing a token another theme declares', () => {
        const text = css('tokens.css');
        const blocks = {};
        const re = /(?:^:root,\n\[data-theme="light"\]|^\[data-theme="([a-z-]+)"\])\s*\{([\s\S]*?)\n\}/gm;
        let m;
        while ((m = re.exec(text))) {
            const name = m[1] ?? 'light';
            // Skip the bare `:root` palette block (no semantic tokens).
            const tokens = [...m[2].matchAll(/(--color-[a-z-]+):/g)].map((t) => t[1]);
            if (tokens.length) blocks[name] = new Set(tokens);
        }

        expect(Object.keys(blocks).sort()).toEqual(['dark', 'high-contrast', 'light']);

        // Brand tokens are declared once (light) and overwritten per tenant
        // at runtime; every other token must appear in every theme.
        const brand = new Set([
            '--color-primary', '--color-primary-dark', '--color-primary-light',
            '--color-primary-pale', '--color-primary-rgb', '--color-primary-ch',
            '--color-secondary',
        ]);
        const required = [...blocks.light].filter((t) => !brand.has(t));

        for (const [theme, tokens] of Object.entries(blocks)) {
            const missing = required.filter((t) => !tokens.has(t));
            expect(missing, `${theme} is missing tokens`).toEqual([]);
        }
    });
});

describe('generated output is committed and current', () => {
    it('matches what the generator produces', () => {
        // Fails the build if someone edits tokens.css by hand or changes a
        // transform without regenerating.
        execFileSync('node', [join(ROOT, 'scripts', 'generate.mjs'), '--check'], {
            stdio: 'pipe',
        });
    });
});
