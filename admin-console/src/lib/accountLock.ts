/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What the console says when the control plane refuses a sign-in (or a step
 * of one) for the account rather than for the answer.
 *
 * 423: the account cannot be used. A coded refusal whose code says why:
 *
 *     {"detail": {"code": "deactivated", "message": <text>}}
 *
 * Deactivation is the one state that stops an account. Wrong answers never
 * lock one: they cost a wait from the address that sent them and, after a
 * few, a proof of work (`proofOfWork.ts`), which an administrator lifts by
 * clearing the account's failed sign-ins.
 *
 * 429: too many requests. `rate_limited` (from this address) or
 * `sign_in_backoff` (wrong passwords from this address for this account),
 * with `retry_after_seconds`.
 *
 * A code this console does not know (or none) is answered with the control
 * plane's message. The API client throws the refusal with the body as the
 * error's `details`; it is read by the one reader of refusals,
 * `serverRefusal`.
 */

import { errorMessage, getNumber } from './narrow';
import { serverRefusal } from './serverRefusal';

const LOCKED = 423;

/**
 * The permission the control plane asks of whoever clears a tenant
 * administrator's failed sign-ins
 * (`DELETE /v1/admin/users/tenant/{admin_id}/failed-sign-ins`) or
 * reactivates one. The console offers those actions to a viewer who holds it
 * and to nobody else.
 */
export const ADMIN_USER_UPDATE = 'admin:user:update';

/**
 * The text for a caught 423, or `undefined` for anything else (the caller
 * then says what it says of any refusal).
 */
export function accountLockMessage(error: unknown): string | undefined {
    if (getNumber(error, 'status') !== LOCKED) return undefined;
    const refusal = serverRefusal(error);
    const said = refusal?.message ?? errorMessage(error, 'This account cannot be used right now.');

    switch (refusal?.code) {
        case 'deactivated':
            return 'This account is deactivated. An administrator must reactivate it.';
        default:
            return said;
    }
}

const TOO_MANY = 429;

/** "45 seconds", "1 second", "2 minutes". */
function wait(seconds: number): string {
    if (seconds >= 120) {
        const minutes = Math.ceil(seconds / 60);
        return `${minutes} minutes`;
    }
    return `${seconds} second${seconds === 1 ? '' : 's'}`;
}

/**
 * The text for a sign-in refused for the account or the address (423, 429),
 * or `undefined` for anything else (a wrong password, say: the caller then
 * says what the control plane said).
 */
export function signInRefusalMessage(error: unknown): string | undefined {
    const locked = accountLockMessage(error);
    if (locked !== undefined) return locked;
    if (getNumber(error, 'status') !== TOO_MANY) return undefined;
    const refusal = serverRefusal(error);
    const seconds = Math.max(1, Math.ceil(getNumber(refusal?.context, 'retry_after_seconds') ?? 0));
    if (refusal?.code === 'sign_in_backoff') {
        return `Too many failed sign-ins for this account. Try again in ${wait(seconds)}.`;
    }
    if (refusal?.code === 'rate_limited') {
        return `Too many sign-in attempts from this address. Try again in ${wait(seconds)}.`;
    }
    return refusal?.message ?? errorMessage(error, 'Too many requests. Try again later.');
}
