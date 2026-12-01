/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { defineConfig } from 'vitest/config';

export default defineConfig({
    test: {
        environment: 'jsdom',
        include: ['tests/**/*.test.{ts,tsx,mjs}'],
        globals: true,
        // Node 26 has a global localStorage of its own (Web Storage, on by
        // default since Node 25, undefined without --localstorage-file), and
        // with it the jsdom environment leaves jsdom's localStorage out: the
        // tests that read it fail. The workers run without Node's, so the
        // tests use jsdom's, a real Storage.
        execArgv: ['--no-experimental-webstorage'],
    },
});
