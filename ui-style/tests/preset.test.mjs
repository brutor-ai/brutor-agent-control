/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';

import preset from '../src/tailwind/preset.js';
import { FAMILIES, SHADES } from '../src/theme/palette.mjs';

const { backgroundColor, textColor, borderColor } = preset.theme.extend;

/** Render a Tailwind colour definition the way Tailwind itself would. */
const render = (def, opacityValue) =>
    typeof def === 'function' ? def({ opacityValue }) : def;

describe('darkMode', () => {
    /*
     * Tailwind's default is `media`, which keys off the OS setting. Both
     * apps drive the theme from `data-theme` on <html>, so under the default
     * a `dark:` utility fires off the operating system rather than the
     * in-app toggle.
     */
    it('is driven by data-theme, not the OS', () => {
        expect(preset.darkMode).toEqual(['class', '[data-theme="dark"]']);
    });
});

describe('palette colours', () => {
    /*
     * Tailwind passes `var(--tw-bg-opacity)` for a bare utility so that the
     * legacy `bg-opacity-*` utilities work. Mistaking that for an
     * author-specified opacity makes `bg-blue-50` a *solid* mid-blue in dark
     * mode instead of a 10% tint. The theme's alpha must win, with
     * Tailwind's variable as the fallback.
     */
    it('lets the theme alpha win over Tailwind\'s opacity variable', () => {
        expect(render(backgroundColor.blue['50'], 'var(--tw-bg-opacity)')).toBe(
            'rgb(var(--bg-blue-50, var(--p-blue-50)) / var(--bg-blue-50-a, var(--tw-bg-opacity)))',
        );
        // Brand tints have no theme variable — the default is the intent.
        expect(render(backgroundColor.primary['50'], 'var(--tw-bg-opacity)')).toBe(
            'rgb(var(--color-primary-ch) / 0.1)',
        );
    });

    it('resolve through a role variable with a palette fallback', () => {
        expect(render(backgroundColor.blue['50'])).toBe(
            'rgb(var(--bg-blue-50, var(--p-blue-50)) / var(--bg-blue-50-a, 1))',
        );
    });

    /*
     * 137 call sites across the two apps use an opacity modifier
     * (`bg-sky-500/10`, `dark:bg-red-900/20`). A plain string colour would
     * silently drop them, so the definitions are functions.
     */
    it('let an explicit opacity modifier win over the theme default', () => {
        expect(render(backgroundColor.blue['50'], '0.4')).toBe(
            'rgb(var(--bg-blue-50, var(--p-blue-50)) / 0.4)',
        );
    });

    it('keep background and text on separate variables', () => {
        // The whole reason the transform is property-scoped.
        expect(render(backgroundColor.red['900'])).toContain('--bg-red-900');
        expect(render(textColor.red['900'])).toContain('--tx-red-900');
        expect(render(borderColor.red['200'])).toContain('--bd-red-200');
    });

    it('cover every family and shade for every role', () => {
        for (const family of FAMILIES) {
            for (const shade of SHADES) {
                for (const scale of [backgroundColor, textColor, borderColor]) {
                    expect(typeof scale[family]?.[shade]).toBe('function');
                }
            }
        }
    });

    it('emit syntactically valid CSS colours', () => {
        const valid = /^rgb\(var\(--[a-z0-9-]+, var\(--[a-z0-9-]+\)\) \/ (?:var\(--[a-z0-9-]+, (?:1|var\(--tw-[a-z-]+\))\)|[\d.]+)\)$/;
        for (const family of FAMILIES) {
            for (const shade of SHADES) {
                expect(render(backgroundColor[family][shade])).toMatch(valid);
                expect(render(backgroundColor[family][shade], '0.5')).toMatch(valid);
            }
        }
    });
});

describe('brand scale', () => {
    /*
     * `--color-primary-rgb` holds the *comma* form `27, 181, 232`, so
     *   `rgb(var(--color-primary-rgb) / 0.1)`
     * produces `rgb(27, 181, 232 / 0.1)` — commas and a slash cannot be
     * mixed, so the declaration is invalid and a brand tint written that
     * way paints nothing. The channel variable exists to make this valid.
     */
    it('uses the space-separated channel variable, not the comma form', () => {
        for (const shade of ['50', '100', '200', '300', '400']) {
            const css = render(backgroundColor.primary[shade]);
            expect(css).toContain('--color-primary-ch');
            expect(css).not.toContain('--color-primary-rgb');
            expect(css).toMatch(/^rgb\(var\(--color-primary-ch\) \/ [\d.]+\)$/);
        }
    });

    it('supports opacity modifiers on brand colours', () => {
        expect(render(backgroundColor.primary['50'], '0.5')).toBe(
            'rgb(var(--color-primary-ch) / 0.5)',
        );
    });

    it('drives 500+ from the tenant brand variables', () => {
        expect(backgroundColor.primary['500']).toBe('var(--color-primary)');
        expect(backgroundColor.primary['600']).toBe('var(--color-primary-dark)');
    });
});

describe('semantic scales', () => {
    it('expose the text/border token names both apps already use', () => {
        expect(textColor.default).toBe('var(--color-text)');
        expect(textColor.secondary).toBe('var(--color-text-secondary)');
        expect(textColor.muted).toBe('var(--color-text-muted)');
        expect(textColor.disabled).toBe('var(--color-disabled)');
        expect(borderColor.default).toBe('var(--color-border)');
        expect(borderColor.strong).toBe('var(--color-border-strong)');
    });

    it('expose surfaces on backgrounds', () => {
        expect(backgroundColor.surface.DEFAULT).toBe('var(--color-surface)');
        expect(backgroundColor.surface.alt).toBe('var(--color-surface-alt)');
        expect(backgroundColor.surface.raised).toBe('var(--color-surface-raised)');
        expect(backgroundColor.surface.inset).toBe('var(--color-surface-inset)');
    });
});
