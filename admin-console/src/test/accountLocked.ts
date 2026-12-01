/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The control plane's refusals of a sign-in, as the API client throws them:
 * the body is the error's `details`, its message the error's message. For
 * the tests of every place that shows one.
 *
 * - 423 (`AccountLockedResponse`): a coded refusal whose code is the reason,
 *   `deactivated` (the one state that stops an account; wrong answers never
 *   lock one). Without a reason, the body is a sentence.
 * - 429: `rate_limited` or `sign_in_backoff`, with `retry_after_seconds`.
 */

import { GatewayAPIError } from '../lib/gatewayApi/base';

/** The control plane's own words for each reason (`app/core/account_lock.py`). */
export const SERVER_TEXT = {
    deactivated: 'This account is deactivated. An administrator must reactivate it.',
} as const;

export function accountLocked(
    reason: string | undefined,
    message: string = SERVER_TEXT[reason as keyof typeof SERVER_TEXT] ?? 'The account cannot be used.',
): GatewayAPIError {
    const body = reason === undefined ? { detail: message } : { detail: { code: reason, message } };
    return new GatewayAPIError(message, 423, undefined, body);
}

export function tooManySignIns(code: 'rate_limited' | 'sign_in_backoff', seconds: number): GatewayAPIError {
    const message = `Too many requests. Try again in ${seconds} seconds.`;
    return new GatewayAPIError(message, 429, code, {
        detail: { code, message, retry_after_seconds: seconds },
    });
}
