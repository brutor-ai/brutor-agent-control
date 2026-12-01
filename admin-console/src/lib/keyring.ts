/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The installation keyring as Settings → Keys shows it. */

import type { KeyringStatus, KeyVersion } from './gatewayApi/keyring';

export const KEYRING_READ = 'keyring:read';
export const KEYRING_MANAGE = 'keyring:manage';
/** The docs page on key management. */
export const KEY_MANAGEMENT_URL = 'https://docs.brutor.ai/installation/key-management/';

/** What is left under `kid` after the last pass over every column. */
export function remainingUnder(status: KeyringStatus, kid: string): number {
    return status.reencryption.reduce((n, pass) => n + (pass.remaining[kid] ?? 0), 0);
}

/**
 * Whether `v` may be retired now, as far as the page knows: it decrypts
 * only, its time has come, and the last passes left nothing under it. The
 * Control Plane counts again before it retires.
 */
export function retirable(status: KeyringStatus, v: KeyVersion): boolean {
    return (
        v.recorded_state === 'decrypt_only' &&
        v.retirable_at !== null &&
        v.retirable_at <= status.now &&
        remainingUnder(status, v.kid) === 0
    );
}

/** `seconds` in words: days, hours, minutes and seconds that are not zero. */
export function duration(seconds: number): string {
    const parts: string[] = [];
    let rest = seconds;
    for (const [unit, size] of [['day', 86400], ['hour', 3600], ['minute', 60]] as const) {
        const n = Math.floor(rest / size);
        rest -= n * size;
        if (n > 0) parts.push(`${n} ${unit}${n === 1 ? '' : 's'}`);
    }
    if (rest > 0 || parts.length === 0) parts.push(`${rest} second${rest === 1 ? '' : 's'}`);
    return parts.length === 1 ? parts[0] : `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`;
}
