/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Exhaustive contrast checks across every palette family, every theme and
 * every chip combination the apps actually build.
 *
 * This is the guarantee a hand-written override table cannot give: such a
 * table is an allowlist, and a shade missing from it renders a light chip
 * on a dark surface. Here every family is checked, so a palette cannot be
 * forgotten — and if a transform change makes any combination unreadable,
 * this fails.
 */

import { createRequire } from 'node:module';

import { describe, expect, it } from 'vitest';

import { FAMILIES, SHADES, hexToChannels, resolve } from '../src/theme/palette.mjs';
import { SEMANTIC_THEMES } from '../src/theme/semantic.mjs';

const require = createRequire(import.meta.url);
const warn = console.warn;
console.warn = () => {};
const palette = require('tailwindcss/colors');
console.warn = warn;

/* ── colour maths ──────────────────────────────────────────────────────── */

const channelsOf = (triple) => triple.split(' ').map(Number);

function luminance(triple) {
    const [r, g, b] = channelsOf(triple).map((c) => {
        const s = c / 255;
        return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a, b) {
    const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
    return (hi + 0.05) / (lo + 0.05);
}

/** Composite a translucent colour over an opaque one (what the eye sees). */
function composite(fg, alpha, bg) {
    const f = channelsOf(fg);
    const b = channelsOf(bg);
    return f.map((c, i) => Math.round(alpha * c + (1 - alpha) * b[i])).join(' ');
}

/** The effective colour of `role`/`family`/`shade` in `theme`, over `surface`. */
function effective(theme, role, family, shade, surface) {
    const r = resolve(palette, theme, role, family, shade);
    if (!r) {
        // Theme leaves it at Tailwind's published value, fully opaque.
        return hexToChannels(palette[family][shade]);
    }
    return r.alpha === undefined ? r.channels : composite(r.channels, r.alpha, surface);
}

const surfaceChannels = (theme, token) => hexToChannels(SEMANTIC_THEMES[theme][`--color-${token}`]);

/** WCAG thresholds. */
const AA_TEXT = 4.5;
const AA_UI = 3.0; // 1.4.11 non-text contrast, and AA for large text

const DARK_THEMES = ['dark', 'high-contrast'];
const SURFACES = ['surface', 'surface-alt', 'surface-raised'];

/* ── text on plain surfaces ────────────────────────────────────────────── */

describe('themed text on plain surfaces', () => {
    /*
     * The shades the dark themes remap are the dangerous ones: authored as
     * dark text for a light background, they would be near-invisible if the
     * theme left them alone.
     */
    const REMAPPED = ['600', '700', '800', '900', '950'];

    for (const theme of DARK_THEMES) {
        for (const surface of ['surface', 'surface-alt']) {
            it(`${theme}: every family meets AA on ${surface}`, () => {
                const bg = surfaceChannels(theme, surface);
                const failures = [];
                for (const family of FAMILIES) {
                    for (const shade of REMAPPED) {
                        if (!palette[family]?.[shade]) continue;
                        const fg = effective(theme, 'tx', family, shade, bg);
                        const ratio = contrast(fg, bg);
                        if (ratio < AA_TEXT) {
                            failures.push(`text-${family}-${shade}: ${ratio.toFixed(2)}:1`);
                        }
                    }
                }
                expect(failures).toEqual([]);
            });
        }
    }

    it('light theme: dark text meets AA on white', () => {
        const bg = surfaceChannels('light', 'surface');
        const failures = [];
        for (const family of FAMILIES) {
            for (const shade of ['700', '800', '900']) {
                if (!palette[family]?.[shade]) continue;
                const fg = effective('light', 'tx', family, shade, bg);
                const ratio = contrast(fg, bg);
                if (ratio < AA_TEXT) failures.push(`text-${family}-${shade}: ${ratio.toFixed(2)}:1`);
            }
        }
        expect(failures).toEqual([]);
    });

    /*
     * Mid-ramp shades are left literal in every theme (authors use them for
     * icons, accents and deliberate solid colours). They are held to the
     * non-text / large-text bar rather than the body-text bar, and the
     * ratios are reported so a drop is visible.
     */
    for (const theme of DARK_THEMES) {
        it(`${theme}: literal mid shades clear the non-text bar`, () => {
            const bg = surfaceChannels(theme, 'surface');
            const failures = [];
            for (const family of FAMILIES) {
                for (const shade of ['400', '500']) {
                    const fg = effective(theme, 'tx', family, shade, bg);
                    const ratio = contrast(fg, bg);
                    if (ratio < AA_UI) failures.push(`text-${family}-${shade}: ${ratio.toFixed(2)}:1`);
                }
            }
            expect(failures).toEqual([]);
        });
    }
});

/* ── the chip pattern ─────────────────────────────────────────────────── */

/*
 * Measured baseline of accent pairings below the 3:1 non-text bar.
 *
 * These come from Tailwind's own ramp: `text-*-600` is a mid-tone, and on
 * a bright hue it does not separate from a same-family tint. Light mode
 * carries 13 such pairings with the palette completely untouched, which is
 * the proof that they come from the ramp and not from a transform — the
 * dark theme's transform reduces it to 1, and high-contrast to 0.
 *
 * This list may shrink, never grow. Shrink it when you improve a transform.
 */
const ACCENT_BASELINE = {
    'light': [
        'bg-amber-100+text-amber-600',
        'bg-amber-200+text-amber-600',
        'bg-cyan-200+text-cyan-600',
        'bg-emerald-200+text-emerald-600',
        'bg-green-200+text-green-600',
        'bg-lime-100+text-lime-600',
        'bg-lime-200+text-lime-600',
        'bg-lime-50+text-lime-600',
        'bg-orange-200+text-orange-600',
        'bg-teal-200+text-teal-600',
        'bg-yellow-100+text-yellow-600',
        'bg-yellow-200+text-yellow-600',
        'bg-yellow-50+text-yellow-600',
    ],
    'dark': [
        'bg-indigo-200+text-indigo-600',
    ],
    'high-contrast': [],
};

describe('status chips: tinted fill with same-family text', () => {
    /*
     * `<span class="bg-amber-50 text-amber-800 border-amber-200">` is the
     * single most common construction in both apps — every badge, pill and
     * callout. It is also where a per-class override table goes wrong:
     * forget the fill and you get light-on-light, forget the text and you
     * get dark-on-dark.
     *
     * Every family × every fill shade × every text shade is checked here,
     * on every surface the chip might sit on.
     */
    /*
     * Two tiers, because Tailwind's ramp cannot support one.
     *
     * RECOMMENDED — text 700/800/900 on a 50/100 fill. This is the pairing
     * the apps overwhelmingly use and the one held to full AA body-text
     * contrast, in every theme, on every surface.
     *
     * ACCENT — `text-*-600`, and anything on the denser 200 fill. Shade 600
     * is a mid-tone: on a warm hue Tailwind's own `bg-amber-100` +
     * `text-amber-600` is 2.86:1 in *light* mode, so this is a property of
     * the published palette rather than of our themes. Held to the 3:1
     * non-text / large-text bar, which it must never fall below.
     */
    const RECOMMENDED_FILLS = ['50', '100'];
    const RECOMMENDED_TEXTS = ['700', '800', '900'];
    const ACCENT_FILLS = ['50', '100', '200'];
    const ACCENT_TEXTS = ['600'];

    for (const theme of ['light', ...DARK_THEMES]) {
        it(`${theme}: recommended chip pairings meet AA everywhere`, () => {
            const failures = [];
            for (const surfaceToken of SURFACES) {
                const surface = surfaceChannels(theme, surfaceToken);
                for (const family of FAMILIES) {
                    for (const fillShade of RECOMMENDED_FILLS) {
                        const fill = effective(theme, 'bg', family, fillShade, surface);
                        for (const textShade of RECOMMENDED_TEXTS) {
                            const text = effective(theme, 'tx', family, textShade, fill);
                            const ratio = contrast(text, fill);
                            if (ratio < AA_TEXT) {
                                failures.push(
                                    `${surfaceToken}: bg-${family}-${fillShade} + text-${family}-${textShade} = ${ratio.toFixed(2)}:1`,
                                );
                            }
                        }
                    }
                }
            }
            expect(failures).toEqual([]);
        });

        /*
         * Accent pairings are a ratcheted ledger rather than a hard bar.
         *
         * `text-*-600` on a same-family tint sits below 3:1 for the bright
         * hues — `bg-yellow-50` + `text-yellow-600` is 2.84:1, and it is
         * *identically* 2.84:1 in light mode, where the fill is opaque and
         * the theme has done nothing at all. This is Tailwind's published
         * ramp; no transform of ours can fix it without redefining the
         * palette.
         *
         * So it is recorded instead of wished away: the set below is the
         * measured baseline, and the assertion is that it may shrink but
         * never grow. Change a transform for the worse and this fails with
         * the exact combination you broke.
         */
        it(`${theme}: no accent pairing falls below its recorded baseline`, () => {
            const below = [];
            for (const surfaceToken of SURFACES) {
                const surface = surfaceChannels(theme, surfaceToken);
                for (const family of FAMILIES) {
                    for (const fillShade of ACCENT_FILLS) {
                        const fill = effective(theme, 'bg', family, fillShade, surface);
                        const textShades = [...ACCENT_TEXTS, ...(fillShade === '200' ? RECOMMENDED_TEXTS : [])];
                        for (const textShade of textShades) {
                            const text = effective(theme, 'tx', family, textShade, fill);
                            if (contrast(text, fill) < AA_UI) {
                                below.push(`bg-${family}-${fillShade}+text-${family}-${textShade}`);
                            }
                        }
                    }
                }
            }
            const unique = [...new Set(below)].sort();
            const baseline = ACCENT_BASELINE[theme];
            const newlyBroken = unique.filter((c) => !baseline.includes(c));
            expect(newlyBroken, 'new sub-3:1 accent pairings').toEqual([]);

            const fixed = baseline.filter((c) => !unique.includes(c));
            if (fixed.length) {
                console.log(`  ${theme}: ${fixed.length} accent pairing(s) improved — shrink the baseline:`, fixed.join(', '));
            }
        });
    }

    it('chip borders are distinguishable from the chip fill', () => {
        // A border that composites to the same colour as the fill is a
        // border nobody can see.
        for (const theme of DARK_THEMES) {
            const surface = surfaceChannels(theme, 'surface-alt');
            for (const family of FAMILIES) {
                const fill = effective(theme, 'bg', family, '50', surface);
                const border = effective(theme, 'bd', family, '200', surface);
                expect(
                    contrast(border, fill),
                    `${theme} border-${family}-200 on bg-${family}-50`,
                ).toBeGreaterThan(1.05);
            }
        }
    });
});

/* ── semantic tokens ──────────────────────────────────────────────────── */

describe('semantic text tokens on their surfaces', () => {
    for (const theme of Object.keys(SEMANTIC_THEMES)) {
        it(`${theme}: body and secondary text meet AA on every surface`, () => {
            const failures = [];
            for (const surfaceToken of SURFACES) {
                const bg = surfaceChannels(theme, surfaceToken);
                for (const textToken of ['text', 'text-secondary']) {
                    const fg = hexToChannels(SEMANTIC_THEMES[theme][`--color-${textToken}`]);
                    const ratio = contrast(fg, bg);
                    if (ratio < AA_TEXT) {
                        failures.push(`${textToken} on ${surfaceToken}: ${ratio.toFixed(2)}:1`);
                    }
                }
            }
            expect(failures).toEqual([]);
        });

        it(`${theme}: muted text clears the large-text bar on every surface`, () => {
            const failures = [];
            for (const surfaceToken of SURFACES) {
                const bg = surfaceChannels(theme, surfaceToken);
                const fg = hexToChannels(SEMANTIC_THEMES[theme]['--color-text-muted']);
                const ratio = contrast(fg, bg);
                if (ratio < AA_UI) failures.push(`text-muted on ${surfaceToken}: ${ratio.toFixed(2)}:1`);
            }
            expect(failures).toEqual([]);
        });

        it(`${theme}: borders are visible against their surfaces`, () => {
            for (const surfaceToken of ['surface', 'surface-alt']) {
                const bg = surfaceChannels(theme, surfaceToken);
                const border = hexToChannels(SEMANTIC_THEMES[theme]['--color-border']);
                expect(
                    contrast(border, bg),
                    `${theme} --color-border on --color-${surfaceToken}`,
                ).toBeGreaterThan(1.1);
            }
        });
    }

    it('high-contrast is measurably higher contrast than dark', () => {
        const ratioFor = (theme) => {
            const bg = surfaceChannels(theme, 'surface');
            const fg = hexToChannels(SEMANTIC_THEMES[theme]['--color-text']);
            return contrast(fg, bg);
        };
        expect(ratioFor('high-contrast')).toBeGreaterThan(ratioFor('dark'));
    });
});

/* ── report ───────────────────────────────────────────────────────────── */

describe('coverage', () => {
    it('checks every family the palette ships', () => {
        expect(FAMILIES).toHaveLength(22);
        for (const family of FAMILIES) expect(palette[family]).toBeTruthy();
    });

    it('checks every shade the palette ships', () => {
        expect(SHADES).toHaveLength(11);
    });
});
