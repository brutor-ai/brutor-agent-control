/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import brutorPreset from '@brutor/ui-style/preset';

/**
 * Everything theme- and colour-related lives in the shared preset
 * (`@brutor/ui-style`), so the admin console and the user portal cannot
 * drift apart.
 *
 * Only `content` belongs here — the paths are app-relative. It lists
 * `../ui-style/src` too: Tailwind makes only the classes it finds in
 * `content`, and the shared components use some that no file here does
 * (held by src/__tests__/tailwindUiStyle.test.ts).
 *
 * @type {import('tailwindcss').Config}
 */
export default {
    presets: [brutorPreset],
    content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}', '../ui-style/src/**/*.{js,ts,jsx,tsx}'],
};
