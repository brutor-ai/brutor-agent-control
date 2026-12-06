/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Where the CLI's device sign-in sends the person: `<console>/device`, with
 * the code filled in as `?user_code=BCDF-GHJK` when the terminal opened the
 * browser. The console has no URL router; the address opens the screen
 * `device-sign-in` (with the code: `device-sign-in:<code>`) once the person
 * is signed in.
 */

/** The path the Control Plane's `verification_uri` names. */
export const DEVICE_PATH = '/device';
export const DEVICE_SCREEN = 'device-sign-in';

/** The letters of a user code (consonants without ambiguous ones), as the Control Plane draws them. */
export const USER_CODE_ALPHABET = 'BCDFGHJKLMNPQRSTVWXZ';

/** A typed code as it is compared (`BCDFGHJK`), or null when it cannot be one. */
export function normaliseUserCode(raw: string): string | null {
    const value = raw.replace(/[\s-]/g, '').toUpperCase();
    if (value.length !== 8) return null;
    for (const c of value) {
        if (!USER_CODE_ALPHABET.includes(c)) return null;
    }
    return value;
}

/** The code as the terminal shows it (`BCDF-GHJK`). */
export function formatUserCode(code: string): string {
    return `${code.slice(0, 4)}-${code.slice(4)}`;
}

/**
 * The screen an address opens: `device-sign-in` (or with the code) for the
 * device sign-in's page, null for any other address.
 */
export function deviceScreenFor(location: Pick<Location, 'pathname' | 'search'>): string | null {
    const path = location.pathname.replace(/\/+$/, '');
    if (!path.endsWith(DEVICE_PATH)) return null;
    const code = normaliseUserCode(new URLSearchParams(location.search).get('user_code') ?? '');
    return code ? `${DEVICE_SCREEN}:${formatUserCode(code)}` : DEVICE_SCREEN;
}

/** The code a device sign-in screen's tab id carries, or ''. */
export function userCodeOfScreen(tab: string): string {
    return tab.startsWith(`${DEVICE_SCREEN}:`) ? tab.slice(DEVICE_SCREEN.length + 1) : '';
}
