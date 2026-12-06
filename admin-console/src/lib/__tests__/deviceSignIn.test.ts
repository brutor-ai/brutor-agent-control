/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The address the CLI's device sign-in sends the person to opens the
 * device sign-in screen, with the code it carried; any other address opens
 * nothing. A typed code is compared as the Control Plane compares it.
 */

import { describe, expect, it } from 'vitest';

import { deviceScreenFor, formatUserCode, normaliseUserCode, userCodeOfScreen } from '../deviceSignIn';

describe('device sign-in address', () => {
    it.each([
        [{ pathname: '/device', search: '?user_code=BCDF-GHJK' }, 'device-sign-in:BCDF-GHJK'],
        [{ pathname: '/device/', search: '?user_code=bcdfghjk' }, 'device-sign-in:BCDF-GHJK'],
        [{ pathname: '/device', search: '' }, 'device-sign-in'],
        [{ pathname: '/device', search: '?user_code=<script>' }, 'device-sign-in'],
        [{ pathname: '/', search: '?user_code=BCDF-GHJK' }, null],
        [{ pathname: '/devices', search: '' }, null],
    ])('%o opens %s', (location, screen) => {
        expect(deviceScreenFor(location)).toBe(screen);
    });

    it('reads the code back from the screen id', () => {
        expect(userCodeOfScreen('device-sign-in:BCDF-GHJK')).toBe('BCDF-GHJK');
        expect(userCodeOfScreen('device-sign-in')).toBe('');
    });

    it.each([
        ['bcdf-ghjk', 'BCDFGHJK'],
        [' BCDF GHJK ', 'BCDFGHJK'],
        ['BCDF-GHJ', null],
        ['BCDF-GHJA', null],
        ['BCDF-GHJ1', null],
        ['', null],
    ])('normalises %s', (raw, code) => {
        expect(normaliseUserCode(raw)).toBe(code);
    });

    it('formats a code as the terminal shows it', () => {
        expect(formatUserCode('BCDFGHJK')).toBe('BCDF-GHJK');
    });
});
