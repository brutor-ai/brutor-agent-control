/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What the Control Plane said when it refused a request: the one reader of
 * its refusals in the console.
 *
 * Every route of the Control Plane answers a refusal in one of three bodies:
 *
 *     {"detail": "<a sentence>"}                                   no code
 *     {"detail": {"code": "<code>", "message": "<a sentence>", ...context}}
 *     {"detail": [{"loc": [...], "msg": "...", "type": "..."}]}    a validation answer
 *
 * `code` is for programs (`identity_policy_below_floor`, `in_use`,
 * `enterprise_edition_feature`, ...), `message` the sentence for the person,
 * and every other member of the coded detail (its context) says what the
 * refusal is about: `problems`, `used_by`, `feature`, `agent_ids`, ...
 *
 * A page catches a refusal as the API client's error, which keeps the
 * response body under `details`. The error, the body itself and the bare
 * detail are read the same way.
 *
 * - `serverRefusal` is the coded refusal (its code, its sentence and its
 *   context), or null when the value carries none. Every reader of a
 *   particular refusal (`policyRefusal`, `licenceRefusal`, `inUseRefusalOf`,
 *   ...) starts from it.
 * - `refusalMessage` is `errorMessage` (`narrow.ts`) for a failed request:
 *   use it where the text shown is the server's reason. It never shows the
 *   code.
 */

import { errorMessage, getArray, getRecord, getString, isRecord } from './narrow';

/** A feature of the Enterprise Edition was asked of a composition without it. */
export const ENTERPRISE_EDITION_FEATURE = 'enterprise_edition_feature';
/** An action on a stored identity provider whose protocol this composition does not have. */
export const IDENTITY_PROTOCOL_UNAVAILABLE = 'identity_protocol_unavailable';

export interface ServerRefusal {
    /** The refusal's code. */
    code: string;
    /** The sentence for the person, when the server sent one. */
    message?: string;
    /** The members of the detail beside `code` and `message`: what the refusal is about. */
    context: Readonly<Record<string, unknown>>;
}

/** The `detail` of a caught value: on the error's body, on the body, or the value itself. */
function detailOf(value: unknown): unknown {
    if (!isRecord(value)) return undefined;
    const body = getRecord(value, 'details');
    if (body && 'detail' in body) return body.detail;
    if ('detail' in value) return value.detail;
    return value;
}

/** A sentence per field error of a validation answer: `field: what is wrong`. */
function fieldErrors(detail: readonly unknown[]): string | undefined {
    const lines = detail.flatMap((item) => {
        if (typeof item === 'string' && item) return [item];
        const msg = getString(item, 'msg');
        if (!msg) return [];
        // `loc` starts with where the field was looked for (`body`, `query`).
        const field = (getArray(item, 'loc') ?? []).slice(1).join('.');
        return [`${field || 'unknown'}: ${msg}`];
    });
    return lines.length > 0 ? lines.join('; ') : undefined;
}

/** The coded refusal a caught value carries, or `null` when it carries none. */
export function serverRefusal(value: unknown): ServerRefusal | null {
    const detail = detailOf(value);
    if (!isRecord(detail)) return null;
    const code = getString(detail, 'code');
    if (!code) return null;
    const context = Object.fromEntries(Object.entries(detail).filter(([name]) => name !== 'code' && name !== 'message'));
    const refusal: ServerRefusal = { code, context };
    const message = getString(detail, 'message');
    if (message) refusal.message = message;
    return refusal;
}

/** The code of the coded refusal a caught value carries, or undefined. */
export function refusalCode(value: unknown): string | undefined {
    return serverRefusal(value)?.code;
}

/**
 * The text to show for a failed request: the server's sentence when it sent
 * one, else what `errorMessage` makes of the value, else `fallback`. A coded
 * refusal without a sentence gives `fallback`, not the code.
 */
export function refusalMessage(value: unknown, fallback: string): string {
    const detail = detailOf(value);
    if (typeof detail === 'string' && detail) return detail;
    if (Array.isArray(detail)) return fieldErrors(detail as unknown[]) ?? fallback;
    const refusal = serverRefusal(value);
    if (refusal) return refusal.message ?? fallback;
    return errorMessage(value, fallback);
}
