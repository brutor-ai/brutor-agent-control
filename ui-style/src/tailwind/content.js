/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Whether an app's Tailwind configuration makes every class that this
 * package's own sources use.
 *
 * Tailwind generates only the classes it finds in its `content` files. The
 * React components here use classes that no file of an app uses, so an app
 * whose `content` leaves this package's `src/` out still builds, and those
 * components render unstyled. Each app holds this in a test:
 *
 *     import { uiStyleSelectors } from '@brutor/ui-style/tailwind/content';
 *     const { wanted, missing } = await uiStyleSelectors('<app>/tailwind.config.js');
 *     // wanted is not empty; missing is []
 */

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import postcss from 'postcss';
import tailwindcss from 'tailwindcss';
import loadConfig from 'tailwindcss/loadConfig.js';

/** This package's sources, as a Tailwind `content` glob. */
export const UI_STYLE_SOURCES = join(dirname(fileURLToPath(import.meta.url)), '..', '**', '*.{js,ts,jsx,tsx}');

/**
 * Every selector Tailwind writes for a configuration (its `components` and
 * `utilities` layers).
 *
 * @param {import('tailwindcss').Config | string} config a configuration, or the path of its file
 * @returns {Promise<Set<string>>}
 */
export async function selectors(config) {
    const result = await postcss([tailwindcss(config)]).process('@tailwind components;@tailwind utilities;', {
        from: undefined,
    });
    const found = new Set();
    result.root.walkRules((rule) => {
        found.add(rule.selector);
    });
    return found;
}

/**
 * `wanted`: the selectors the configuration (its presets and theme) makes
 * for this package's sources alone. `missing`: those of them the
 * configuration, with its own `content`, does not make.
 *
 * @param {string} configFile the path of the app's `tailwind.config.js`
 * @returns {Promise<{ wanted: string[], missing: string[] }>}
 */
export async function uiStyleSelectors(configFile) {
    const config = loadConfig(configFile);
    const wanted = await selectors({ ...config, content: [UI_STYLE_SOURCES] });
    const made = await selectors(configFile);
    return { wanted: [...wanted], missing: [...wanted].filter((selector) => !made.has(selector)).sort() };
}
