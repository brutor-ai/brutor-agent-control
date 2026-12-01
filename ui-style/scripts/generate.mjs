/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Emits `src/css/tokens.css` — every theme's variable block — from the
 * transform in `src/theme/palette.mjs` and the token set in
 * `src/theme/semantic.mjs`.
 *
 *   node scripts/generate.mjs           # write
 *   node scripts/generate.mjs --check   # fail if the committed output is stale
 *
 * The output is committed so the apps need no build step (see README).
 */

import { createRequire } from 'node:module';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join, resolve as resolvePath } from 'node:path';

import { SHADES, FAMILIES, resolve, varName, baseVarName, hexToChannels } from '../src/theme/palette.mjs';
import { SEMANTIC_THEMES, COLOR_SCHEME, SHADOW_OVERRIDES } from '../src/theme/semantic.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = resolvePath(HERE, '..');
const OUT = join(ROOT, 'src', 'css', 'tokens.css');

/**
 * Tailwind's published palette, from the tailwindcss the repository root
 * installs (one install for every workspace: `npm ci` at the root).
 */
function loadTailwindPalette() {
    const require = createRequire(import.meta.url);
    // Tailwind's colors module logs deprecation warnings for the renamed v2
    // families on import; silence them, we only read the current names.
    const warn = console.warn;
    console.warn = () => {};
    try {
        const mod = require('tailwindcss/colors');
        return mod.default ?? mod;
    } finally {
        console.warn = warn;
    }
}

const palette = loadTailwindPalette();

const ROLES = ['bg', 'tx', 'bd'];
const THEMES = Object.keys(SEMANTIC_THEMES);

/** Selector for a theme's variable block. */
function selectorFor(theme) {
    // `:root` carries light as the default so a document with no
    // `data-theme` attribute still renders correctly (first paint, and any
    // surface that forgets to set it).
    return theme === 'light' ? ':root,\n[data-theme="light"]' : `[data-theme="${theme}"]`;
}

const lines = [];
const push = (s = '') => lines.push(s);

push('/*');
push(' * GENERATED FILE — DO NOT EDIT.');
push(' *');
push(' * Produced by @brutor/ui-style: `npm run generate` in ui-style/.');
push(' * Edit src/theme/palette.mjs (the per-theme transform) or');
push(' * src/theme/semantic.mjs (the token values) and regenerate.');
push(' *');
push(' * Every theme is one variable block. There is no `!important`');
push(' * anywhere and no per-class override table: the palette itself is');
push(' * theme-aware, so a colour nobody thought about still themes.');
push(' */');
push();

// ── Base palette ────────────────────────────────────────────────────────
// One channel triple per family/shade, theme-independent. Role variables
// fall back to these, so a theme only declares what it actually changes.
push('/* Tailwind\'s published palette as channel triples. The role variables');
push('   (bg, tx and bd) fall back to these, so each theme below declares');
push('   only the colours it actually changes. */');
push(':root {');
for (const family of FAMILIES) {
    const decls = SHADES
        .filter((shade) => palette[family]?.[shade])
        .map((shade) => `    ${baseVarName(family, shade)}: ${hexToChannels(palette[family][shade])};`);
    push(decls.join('\n'));
}
push('}');
push();

// ── Per-theme blocks ────────────────────────────────────────────────────
for (const theme of THEMES) {
    push(`/* ───────── ${theme} ───────── */`);
    push(`${selectorFor(theme)} {`);
    push(`    color-scheme: ${COLOR_SCHEME[theme]};`);
    push();
    push('    /* Semantic tokens */');
    for (const [name, value] of Object.entries(SEMANTIC_THEMES[theme])) {
        push(`    ${name}: ${value};`);
    }

    const roleDecls = [];
    for (const role of ROLES) {
        const decls = [];
        for (const family of FAMILIES) {
            for (const shade of SHADES) {
                if (!palette[family]?.[shade]) continue;
                const r = resolve(palette, theme, role, family, shade);
                if (!r) continue;
                decls.push(`    ${varName(role, family, shade)}: ${r.channels};`);
                if (r.alpha !== undefined) {
                    decls.push(`    ${varName(role, family, shade)}-a: ${r.alpha};`);
                }
            }
        }
        if (decls.length) roleDecls.push({ role, decls });
    }

    if (roleDecls.length) {
        const ROLE_LABEL = { bg: 'backgrounds', tx: 'text', bd: 'borders' };
        for (const { role, decls } of roleDecls) {
            push();
            push(`    /* Palette — ${ROLE_LABEL[role]} */`);
            push(decls.join('\n'));
        }
    }
    push('}');
    push();

    const shadows = SHADOW_OVERRIDES[theme];
    if (shadows) {
        push(`/* ${theme}: the light-mode shadow ramp is invisible on a dark`);
        push('   surface, so deepen it. Utility-scoped rather than token-scoped');
        push('   because Tailwind bakes shadow values into the utility. */');
        for (const [size, value] of Object.entries(shadows)) {
            push(`[data-theme="${theme}"] .shadow-${size} { box-shadow: ${value}; }`);
        }
        push();
    }
}

const output = lines.join('\n').replace(/\n{3,}/g, '\n\n');

if (process.argv.includes('--check')) {
    if (!existsSync(OUT)) {
        console.error(`✗ ${OUT} is missing — run: npm run generate`);
        process.exit(1);
    }
    const current = readFileSync(OUT, 'utf8');
    if (current !== output) {
        console.error('✗ src/css/tokens.css is stale — run: npm run generate');
        process.exit(1);
    }
    console.log('✓ src/css/tokens.css is up to date');
} else {
    writeFileSync(OUT, output);
    const vars = (output.match(/^\s+--/gm) ?? []).length;
    console.log(`✓ wrote src/css/tokens.css — ${THEMES.length} themes, ${vars} variable declarations, ${output.length} bytes`);
}
