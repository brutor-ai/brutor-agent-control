/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Compiles real Tailwind against the shared preset and asserts on the CSS
 * that actually reaches the browser.
 *
 * The unit tests check the preset's colour *functions*; this checks that
 * Tailwind accepts them, that the utilities come out with the right
 * declarations, and that variants (`dark:`, `hover:`, opacity modifiers)
 * survive. A preset can be perfectly reasonable in isolation and still emit
 * nothing useful: `rgb(27, 181, 232 / 0.1)` is an invalid declaration that
 * silently paints no background.
 */

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { JSDOM } from 'jsdom';
import postcss from 'postcss';
import tailwindcss from 'tailwindcss';
import { beforeAll, describe, expect, it } from 'vitest';

import preset from '../src/tailwind/preset.js';

/** Markup exercising every construction the apps rely on. */
const MARKUP = `
    <div class="bg-blue-50 text-blue-900 border-blue-200"></div>
    <div class="bg-surface text-default border-default"></div>
    <div class="bg-primary-50 bg-primary-500 text-primary-700"></div>
    <div class="bg-sky-500/10 bg-red-900/20 bg-primary-50/50"></div>
    <div class="dark:bg-red-900/20 dark:text-gray-200"></div>
    <div class="dark-any:bg-surface-alt high-contrast:text-default"></div>
    <div class="hover:bg-amber-200 divide-green-200 ring-blue-200"></div>
    <div class="bg-emerald-100 text-emerald-800 bg-violet-50 text-violet-900"></div>
    <div class="placeholder-muted text-muted text-disabled"></div>
    <div class="animate-float animate-spin"></div>
`;

let css = '';

beforeAll(async () => {
    const result = await postcss([
        tailwindcss({
            presets: [preset],
            content: [{ raw: MARKUP, extension: 'html' }],
        }),
    ]).process('@tailwind base;@tailwind components;@tailwind utilities;', { from: undefined });
    css = result.css;
}, 60_000);

/** The declaration block for a single class, or '' if the class is absent. */
function rule(selector) {
    const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const m = new RegExp(`(?:^|\\})[^{}]*\\.${escaped}(?![\\w-])[^{}]*\\{([^}]*)\\}`, 'm').exec(css);
    return m ? m[1].trim() : '';
}

describe('Tailwind accepts the preset', () => {
    it('compiles without error and emits utilities', () => {
        expect(css.length).toBeGreaterThan(1000);
        expect(css).toContain('--tw-');
    });
});

describe('palette utilities', () => {
    it('emit the role variable with its palette fallback', () => {
        expect(rule('bg-blue-50')).toContain('var(--bg-blue-50, var(--p-blue-50))');
        expect(rule('text-blue-900')).toContain('var(--tx-blue-900, var(--p-blue-900))');
        expect(rule('border-blue-200')).toContain('var(--bd-blue-200, var(--p-blue-200))');
    });

    it('keep background and text on different variables for the same shade', () => {
        // The property-scoped split, verified in compiled output.
        expect(rule('bg-emerald-100')).toContain('--bg-emerald-100');
        expect(rule('text-emerald-800')).toContain('--tx-emerald-800');
    });

    it('honour explicit opacity modifiers', () => {
        expect(rule('bg-sky-500\\/10')).toMatch(/0\.1\)/);
        expect(rule('bg-red-900\\/20')).toMatch(/0\.2\)/);
    });

    /*
     * Tailwind substitutes `var(--tw-bg-opacity)` into a bare utility. If
     * that shadowed the theme's tint alpha, `bg-blue-50` would render as a
     * solid mid-blue chip in dark mode.
     */
    it('keep the theme tint alpha ahead of Tailwind\'s opacity variable', () => {
        expect(rule('bg-blue-50')).toContain('var(--bg-blue-50-a, var(--tw-bg-opacity, 1))');
        expect(rule('text-blue-900')).toContain('var(--tx-blue-900-a, var(--tw-text-opacity, 1))');
    });

    it('cover every family, not a listed few', () => {
        // violet stands for a family no hand-written list would name.
        expect(rule('bg-violet-50')).toContain('--bg-violet-50');
        expect(rule('text-violet-900')).toContain('--tx-violet-900');
    });

    it('theme divide and ring colours too', () => {
        expect(rule('divide-green-200')).toContain('--bd-green-200');
        expect(rule('ring-blue-200')).toContain('--bd-blue-200');
    });

    it('theme the placeholder colour', () => {
        expect(css).toContain('--color-text-muted');
    });
});

describe('brand utilities', () => {
    /*
     * `rgb(27, 181, 232 / 0.1)` — commas plus a slash — is invalid CSS and
     * browsers drop the whole declaration.
     */
    it('never emit a comma-and-slash colour', () => {
        expect(css).not.toMatch(/rgba?\([^)]*,[^)]*\/[^)]*\)/);
    });

    it('drive brand tints from the channel variable', () => {
        expect(rule('bg-primary-50')).toContain('var(--color-primary-ch)');
        expect(rule('bg-primary-50')).not.toContain('--color-primary-rgb');
    });

    it('keep the brand tint alpha', () => {
        // Not `var(--tw-bg-opacity)` — that made every brand tint solid.
        expect(rule('bg-primary-50')).toMatch(/var\(--color-primary-ch\) \/ 0\.1\)/);
    });

    it('drive the solid brand colour from the brand variable', () => {
        expect(rule('bg-primary-500')).toContain('var(--color-primary)');
    });

    it('support opacity modifiers on brand tints', () => {
        expect(rule('bg-primary-50\\/50')).toMatch(/0\.5\)/);
    });
});

describe('semantic utilities', () => {
    it('emit the surface and text tokens', () => {
        expect(rule('bg-surface')).toContain('var(--color-surface)');
        expect(rule('text-default')).toContain('var(--color-text)');
        expect(rule('text-muted')).toContain('var(--color-text-muted)');
        expect(rule('text-disabled')).toContain('var(--color-disabled)');
        expect(rule('border-default')).toContain('var(--color-border)');
    });
});

describe('variants', () => {
    it('key `dark:` off data-theme, not the OS media query', () => {
        // Tailwind 3 emits the selector as `.dark\:x:is([data-theme="dark"] *)`.
        expect(css).toMatch(/\.dark\\:bg-red-900\\\/20:is\(\[data-theme="dark"\] \*\)/);
        // A `prefers-color-scheme` block would mean the toggle is ignored.
        expect(css).not.toContain('prefers-color-scheme');
    });

    it('emit `dark-any:` for every dark-ish theme', () => {
        expect(css).toMatch(/\[data-theme="dark"\] \.dark-any\\:bg-surface-alt/);
        expect(css).toMatch(/\[data-theme="high-contrast"\] \.dark-any\\:bg-surface-alt/);
    });

    it('emit a `high-contrast:` variant', () => {
        expect(css).toMatch(/\[data-theme="high-contrast"\] \.high-contrast\\:text-default/);
    });

    it('keep hover variants themed', () => {
        expect(css).toMatch(/\.hover\\:bg-amber-200:hover/);
        expect(rule('hover\\:bg-amber-200:hover')).toContain('--bg-amber-200');
    });
});

describe('animations', () => {
    it('ship the shared keyframes', () => {
        expect(css).toContain('animate-float');
        expect(css).toMatch(/@keyframes float/);
    });
});

describe('no global utility overrides', () => {
    /*
     * The preset must never redefine a layout utility for every element on
     * the page.
     */
    it('emits no layout utility with a compound selector', () => {
        expect(css).not.toMatch(/\.h-full\.flex/);
        expect(css).not.toMatch(/\.flex-1\s*\{[^}]*min-height/);
    });
});

/*
 * A dialog is written where it is opened from, which is often one of several
 * children of a `space-y-*` box. The margin such a box gives its children
 * moved the dark layer down: a light strip stayed at the top of the window.
 */
describe('a layer over the whole window', () => {
    const LAYERS = ['fixed inset-0 bg-black bg-opacity-50 z-50', 'modal-overlay'];
    let sheet = '';

    beforeAll(async () => {
        const markup = '<div class="space-y-4 space-x-2 divide-y fixed inset-0 bg-black bg-opacity-50 z-50"></div>';
        const utilities = await postcss([
            tailwindcss({ presets: [preset], content: [{ raw: markup, extension: 'html' }] }),
        ]).process('@tailwind components;@tailwind utilities;', { from: undefined });
        // As the consoles have them: Tailwind first, the shared sheets after it.
        const shared = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '../src/css/components.css'), 'utf8');
        sheet = `${utilities.css}\n${shared}`;
    }, 60_000);

    it.each(LAYERS)('covers it wherever it is written: %s', (layer) => {
        const { window } = new JSDOM(`<style>${sheet}</style><div class="space-y-4 space-x-2 divide-y"><p>a</p><p id="text">b</p><div id="layer" class="${layer}"></div></div>`);
        const styleOf = (id) => window.getComputedStyle(window.document.getElementById(id));
        // The box does move what is in the page.
        expect(styleOf('text').marginTop).not.toMatch(/^0?(px)?$/);
        const sides = ['marginTop', 'marginBottom', 'marginLeft', 'marginRight', 'borderTopWidth', 'borderBottomWidth'];
        expect(sides.filter((side) => !/^0(px)?$/.test(styleOf('layer')[side]))).toEqual([]);
    });
});
