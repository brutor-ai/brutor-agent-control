/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The check each app runs on its Tailwind `content` (src/tailwind/content.js):
 * it names the classes of this package that an app's build would leave out.
 */

import { mkdtempSync, realpathSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { describe, expect, it } from 'vitest';

import { UI_STYLE_SOURCES, uiStyleSelectors } from '../src/tailwind/content.js';

const PRESET = pathToFileURL(join(import.meta.dirname, '..', 'src', 'tailwind', 'preset.js')).href;

/** A throwaway app configuration: the preset, and `content` as given. */
function appConfig(content) {
    const dir = mkdtempSync(join(realpathSync(tmpdir()), 'ui-style-content-'));
    writeFileSync(join(dir, 'app.html'), '<div class="flex p-4 text-sm"></div>');
    const file = join(dir, 'tailwind.config.js');
    writeFileSync(
        file,
        `import preset from ${JSON.stringify(PRESET)};\n` +
            `export default { presets: [preset], content: ${JSON.stringify(content.map((c) => (c.startsWith('/') ? c : join(dir, c))))} };\n`,
    );
    return file;
}

describe('uiStyleSelectors', () => {
    it('names the classes of this package that an app without it in `content` does not make', async () => {
        const { wanted, missing } = await uiStyleSelectors(appConfig(['app.html']));
        expect(wanted.length).toBeGreaterThan(50);
        expect(missing).toEqual(expect.arrayContaining(['.h-screen']));
    }, 60_000);

    it('names none when `content` lists this package', async () => {
        const { missing } = await uiStyleSelectors(appConfig(['app.html', UI_STYLE_SOURCES]));
        expect(missing).toEqual([]);
    }, 60_000);
});
