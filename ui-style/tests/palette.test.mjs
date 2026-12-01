/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { createRequire } from 'node:module';

import { describe, expect, it } from 'vitest';

import { FAMILIES, SHADES, hexToChannels, resolve, THEME_TRANSFORMS } from '../src/theme/palette.mjs';

const require = createRequire(import.meta.url);
const warn = console.warn;
console.warn = () => {};
const palette = require('tailwindcss/colors');
console.warn = warn;

describe('hexToChannels', () => {
    it('converts 6-digit hex', () => {
        expect(hexToChannels('#3b82f6')).toBe('59 130 246');
    });

    it('expands 3-digit hex', () => {
        expect(hexToChannels('#fff')).toBe('255 255 255');
    });

    it('rejects anything else', () => {
        expect(() => hexToChannels('rebeccapurple')).toThrow(/not a hex colour/);
    });
});

describe('light theme', () => {
    it('leaves every colour exactly as Tailwind publishes it', () => {
        for (const family of FAMILIES) {
            for (const shade of SHADES) {
                for (const role of ['bg', 'tx', 'bd']) {
                    expect(resolve(palette, 'light', role, family, shade)).toBeNull();
                }
            }
        }
    });
});

describe('dark theme', () => {
    it('tints light background shades with the family mid-tone', () => {
        const r = resolve(palette, 'dark', 'bg', 'blue', '50');
        expect(r).toEqual({ channels: hexToChannels(palette.blue['500']), alpha: 0.1 });
    });

    it('lightens dark text shades up the ramp', () => {
        expect(resolve(palette, 'dark', 'tx', 'blue', '900'))
            .toEqual({ channels: hexToChannels(palette.blue['100']) });
        expect(resolve(palette, 'dark', 'tx', 'blue', '700'))
            .toEqual({ channels: hexToChannels(palette.blue['300']) });
    });

    /*
     * The invariant that lets author-written `dark:` variants survive.
     * `dark:bg-red-900/20` must still paint a dark red — if the dark theme
     * remapped background shade 900 it would paint a light one at 20%.
     */
    it('leaves dark background shades alone so `dark:` variants keep working', () => {
        for (const shade of ['300', '400', '500', '600', '700', '800', '900', '950']) {
            expect(resolve(palette, 'dark', 'bg', 'red', shade)).toBeNull();
        }
    });

    it('leaves light text shades alone (already readable on a dark surface)', () => {
        for (const shade of ['50', '100', '200', '300', '400', '500']) {
            expect(resolve(palette, 'dark', 'tx', 'red', shade)).toBeNull();
        }
    });

    it('covers every family — no palette can be forgotten', () => {
        for (const family of FAMILIES) {
            expect(resolve(palette, 'dark', 'bg', family, '50')).not.toBeNull();
            expect(resolve(palette, 'dark', 'tx', family, '800')).not.toBeNull();
            expect(resolve(palette, 'dark', 'bd', family, '200')).not.toBeNull();
        }
    });
});

describe('high-contrast theme', () => {
    it('is strictly denser than dark for fills', () => {
        for (const shade of ['50', '100', '200']) {
            const dark = resolve(palette, 'dark', 'bg', 'green', shade);
            const hc = resolve(palette, 'high-contrast', 'bg', 'green', shade);
            expect(hc.alpha).toBeGreaterThan(dark.alpha);
        }
    });

    it('is strictly brighter than dark for text', () => {
        const order = SHADES.indexOf.bind(SHADES);
        for (const shade of ['600', '700', '800', '900']) {
            const darkTo = THEME_TRANSFORMS.dark.tx.shadeMap[shade];
            const hcTo = THEME_TRANSFORMS['high-contrast'].tx.shadeMap[shade];
            expect(order(hcTo)).toBeLessThan(order(darkTo));
        }
    });
});

describe('transform shape', () => {
    it('only ever maps a shade onto a real shade', () => {
        for (const theme of Object.keys(THEME_TRANSFORMS)) {
            for (const role of ['bg', 'tx', 'bd']) {
                const map = THEME_TRANSFORMS[theme][role].shadeMap ?? {};
                for (const [from, to] of Object.entries(map)) {
                    expect(SHADES).toContain(String(from));
                    expect(SHADES).toContain(to);
                }
            }
        }
    });

    it('keeps every alpha in (0, 1]', () => {
        for (const theme of Object.keys(THEME_TRANSFORMS)) {
            for (const role of ['bg', 'tx', 'bd']) {
                const alphas = THEME_TRANSFORMS[theme][role].alpha ?? {};
                for (const a of Object.values(alphas)) {
                    expect(a).toBeGreaterThan(0);
                    expect(a).toBeLessThanOrEqual(1);
                }
            }
        }
    });
});
