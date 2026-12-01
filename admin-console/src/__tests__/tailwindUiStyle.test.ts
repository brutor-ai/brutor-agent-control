/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The console's CSS holds every Tailwind class that the shared components of
 * `@brutor/ui-style` use (`ui-style/src/tailwind/content.js`).
 */

import path from 'node:path';
import { describe, expect, it } from 'vitest';

import { uiStyleSelectors } from '@brutor/ui-style/tailwind/content';

describe("the Community console's Tailwind build", () => {
    it('makes every class that ui-style/src uses', async () => {
        const { wanted, missing } = await uiStyleSelectors(path.resolve(__dirname, '../../tailwind.config.js'));
        expect(wanted.length).toBeGreaterThan(50);
        expect(missing).toEqual([]);
    }, 60_000);
});
