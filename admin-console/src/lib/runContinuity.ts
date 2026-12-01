/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Run continuity: how strictly an AI System asks its callers to keep their
 * steps in one gateway run, what the gateway counts per principal, the
 * principal an operator holds after stopping a run, and what a run handle
 * holds when support reads one.
 *
 * Every answer of the Control Plane is read here from `unknown`: a field of
 * the wrong type is not shown as if it were right, and an answer without the
 * fields the console needs throws a sentence the screen can show.
 */

import { getArray, getBoolean, getNumber, getRecord, getString, isRecord } from './narrow';
import { refusalCode, refusalMessage } from './serverRefusal';

/** The run continuity an AI System asks for (the contract takes a string; the console names the three it offers). */
export type RunContinuityValue = 'optional' | 'required_for_protected' | 'required';

/** The values, loosest first: a stricter value wins wherever two meet. */
export const RUN_CONTINUITY_VALUES: readonly RunContinuityValue[] = ['optional', 'required_for_protected', 'required'];

export const RUN_CONTINUITY_LABELS: Record<RunContinuityValue, string> = {
    optional: 'Optional',
    required_for_protected: 'Required for protected actions',
    required: 'Required',
};

/** What each value asks of a caller, in a sentence. */
export const RUN_CONTINUITY_HELP: Record<RunContinuityValue, string> = {
    optional: 'Steps may arrive without a run handle or a delegation chain; each such step is recorded, and starts a run of its own when it carries neither.',
    required_for_protected:
        'A protected action is refused unless its step carries the run handle the gateway issued, or a verified delegation chain. Other steps may arrive without one.',
    required: 'Every governed step, model calls included, is refused unless it carries the run handle the gateway issued, or a verified delegation chain.',
};

export function isRunContinuityValue(value: unknown): value is RunContinuityValue {
    return typeof value === 'string' && (RUN_CONTINUITY_VALUES as readonly string[]).includes(value);
}

/** Where the effective value comes from. */
export interface EffectiveSource {
    /** `setting`: a declared value above the default; `production_default`: the default of a production stage. */
    kind: string;
    /** The AI System whose value it is: this one, or one it is nested in. */
    groupId: string | null;
}

export interface ProtectedAction {
    action: string;
    /** What protects it (`data_scope`: an enforced data-scope rule names it). */
    source: string;
}

/** The principal ceilings, by envelope term. */
export const PRINCIPAL_CEILING_TERMS = ['max_new_runs_per_window', 'new_runs_window_seconds', 'max_open_runs_per_principal'] as const;
export type PrincipalCeilingTerm = (typeof PRINCIPAL_CEILING_TERMS)[number];

export const PRINCIPAL_CEILING_LABELS: Record<PrincipalCeilingTerm, string> = {
    max_new_runs_per_window: 'New runs one principal may start in a window',
    new_runs_window_seconds: 'Window for new runs (seconds)',
    max_open_runs_per_principal: 'Runs one principal may hold open at once',
};

export interface PrincipalCeiling {
    term: PrincipalCeilingTerm;
    /** null: no ceiling. */
    value: number | null;
    /** `envelope`: declared in the operating envelope; `default`: the gateway's default, whatever the run continuity; `none`. */
    source: string;
}

export interface RunContinuitySettings {
    aiSystemId: string;
    /** The value declared for this AI System. */
    declared: RunContinuityValue;
    /** What the gateway enforces for steps acting in this AI System. */
    effective: RunContinuityValue;
    effectiveSource: EffectiveSource | null;
    protectedActions: ProtectedAction[];
    ceilings: PrincipalCeiling[];
    /** Live configuration differs from the active contract. */
    configDrifted: boolean;
}

function unreadable(what: string): Error {
    return new Error(`The Control Plane's answer about ${what} could not be read.`);
}

/** The answer of the run-continuity route; throws when it does not have its shape. */
export function parseRunContinuity(value: unknown): RunContinuitySettings {
    const what = 'run continuity';
    const aiSystemId = getString(value, 'ai_system_id');
    const declared = isRecord(value) ? value.run_continuity : undefined;
    const effective = isRecord(value) ? value.effective : undefined;
    if (aiSystemId === undefined || !isRunContinuityValue(declared) || !isRunContinuityValue(effective)) throw unreadable(what);
    const source = getRecord(value, 'effective_source');
    const kind = getString(source, 'kind');
    const ceilingsRecord = getRecord(value, 'principal_ceilings');
    const ceilings = PRINCIPAL_CEILING_TERMS.map((term): PrincipalCeiling => {
        const row = getRecord(ceilingsRecord, term);
        return { term, value: getNumber(row, 'value') ?? null, source: getString(row, 'source') ?? 'none' };
    });
    const protectedActions = (getArray(value, 'protected_actions') ?? []).flatMap((row): ProtectedAction[] => {
        const action = getString(row, 'action');
        return action === undefined ? [] : [{ action, source: getString(row, 'source') ?? 'data_scope' }];
    });
    return {
        aiSystemId,
        declared,
        effective,
        effectiveSource: kind === undefined ? null : { kind, groupId: getString(source, 'group_id') ?? null },
        protectedActions,
        ceilings,
        configDrifted: getBoolean(value, 'config_drifted') ?? false,
    };
}

/** Why a change of run continuity was refused, in words. */
export function runContinuityRefusal(error: unknown): string {
    if (refusalCode(error) === 'run_continuity_invalid') {
        return `The Control Plane does not accept that value. It accepts: ${RUN_CONTINUITY_VALUES.map((v) => RUN_CONTINUITY_LABELS[v]).join(', ')}.`;
    }
    return refusalMessage(error, 'Failed to save run continuity');
}

// ---------------------------------------------------------------------------
// How a run's steps joined it
// ---------------------------------------------------------------------------

/** The four ways a step joins its run, in the order an operator reads them. */
export const CONTINUITY_KINDS = ['handle', 'chain', 'asserted', 'minted'] as const;
export type ContinuityKind = (typeof CONTINUITY_KINDS)[number];

export const CONTINUITY_KIND_LABELS: Record<ContinuityKind, string> = {
    handle: 'Run handle',
    chain: 'Verified delegation chain',
    asserted: 'Run id asserted by the caller',
    minted: 'No proof of the run',
};

export const CONTINUITY_KIND_HELP: Record<ContinuityKind, string> = {
    handle: 'The step echoed the run handle the gateway issued to the same principal.',
    chain: 'The step arrived with a delegation chain the gateway verified.',
    asserted: 'The caller named the run itself; nothing proves the step belongs to it.',
    minted: 'The step carried no handle, chain or run id the gateway accepted.',
};

export type ContinuityCounts = Record<ContinuityKind, number>;

/** The run detail's `continuity` counts, or null when the run carries none. */
export function continuityCountsOf(record: unknown): ContinuityCounts | null {
    const counts = getRecord(record, 'continuity');
    if (counts === undefined) return null;
    const read = CONTINUITY_KINDS.map((kind) => getNumber(counts, kind));
    if (read.some((n) => n === undefined)) return null;
    return Object.fromEntries(CONTINUITY_KINDS.map((kind, i) => [kind, read[i] ?? 0])) as ContinuityCounts;
}

// ---------------------------------------------------------------------------
// The opening of a run
// ---------------------------------------------------------------------------

/** The row that opens a run: it records the opening and is not a call. */
export function isRunOpening(action: { proxy_type?: string | null; proxy_subtype?: string | null }): boolean {
    return action.proxy_type === 'run' && action.proxy_subtype === 'run_open';
}

/** Who opened a run, in words: the run API, or the extension named. */
export function openerLabel(openedBy: string | null | undefined): string | null {
    if (!openedBy) return null;
    return openedBy === 'api' ? 'the run API' : openedBy;
}

// ---------------------------------------------------------------------------
// Holding the principal of a stopped run
// ---------------------------------------------------------------------------

export interface PrincipalHold {
    /** The principal held, as the gateway names it (`agent:…`, `api_key:…`, `session:…`). */
    principalRef: string;
    restoredAt: string | null;
    restoredBy: string | null;
}

/** The hold an intervention carries, or null when it held nobody. */
export function principalHoldOf(intervention: unknown): PrincipalHold | null {
    if (getBoolean(intervention, 'hold_principal') !== true) return null;
    const principalRef = getString(intervention, 'held_principal_ref');
    if (principalRef === undefined) return null;
    return {
        principalRef,
        restoredAt: getString(intervention, 'principal_restored_at') ?? null,
        restoredBy: getString(intervention, 'principal_restored_by') ?? null,
    };
}

/** Why holding or restoring a principal was refused, in words, or null for another failure. */
export function principalHoldRefusal(error: unknown): string | null {
    switch (refusalCode(error)) {
        case 'hold_principal_unavailable':
            return "This run's caller has no principal that can be held. Stop the run without holding its principal.";
        case 'principal_not_held':
            return 'The stop of this run did not hold its principal.';
        case 'principal_already_restored':
            return 'This principal has already been restored.';
        default:
            return null;
    }
}

// ---------------------------------------------------------------------------
// Reading a run handle
// ---------------------------------------------------------------------------

/** The longest handle the Control Plane reads, in bytes. */
export const RUN_HANDLE_MAX_BYTES = 2048;

export interface ValidHandle {
    valid: true;
    /** `valid` or `expired`: an expired handle still reads. */
    result: string;
    kid: string | null;
    keyState: string | null;
    rootTaskId: string;
    delegationDepth: number | null;
    principalRef: string | null;
    aiSystemId: string | null;
    openedBy: string | null;
    issuedAt: string | null;
    expiresAt: string | null;
    expired: boolean;
}

export interface InvalidHandle {
    valid: false;
    result: string;
    failedStep: number | null;
    kid: string | null;
}

export type HandleInspection = ValidHandle | InvalidHandle;

/** The answer of the handle inspection route; throws when it does not have its shape. */
export function parseHandleInspection(value: unknown): HandleInspection {
    const valid = getBoolean(value, 'valid');
    const result = getString(value, 'result');
    if (valid === undefined || result === undefined) throw unreadable('the run handle');
    const kid = getString(value, 'kid') ?? null;
    if (!valid) return { valid: false, result, failedStep: getNumber(value, 'failed_step') ?? null, kid };
    const rootTaskId = getString(value, 'root_task_id');
    if (rootTaskId === undefined) throw unreadable('the run handle');
    return {
        valid: true,
        result,
        kid,
        keyState: getString(value, 'key_state') ?? null,
        rootTaskId,
        delegationDepth: getNumber(value, 'delegation_depth') ?? null,
        principalRef: getString(value, 'principal_ref') ?? null,
        aiSystemId: getString(value, 'ai_system_id') ?? null,
        openedBy: getString(value, 'opened_by') ?? null,
        issuedAt: getString(value, 'issued_at') ?? null,
        expiresAt: getString(value, 'expires_at') ?? null,
        expired: getBoolean(value, 'expired') ?? false,
    };
}

/** Why a handle did not read, in words, by the check it failed. */
export function handleFailureText(failedStep: number | null): string {
    switch (failedStep) {
        case 1:
            return 'This is not a run handle: its length or its form is not one the gateway issues.';
        case 2:
            return 'The key this handle names is not a usable run-handle key: it is unknown, or it has been retired.';
        case 3:
            return 'The handle did not decrypt for this tenant: it was altered or forged, or it was issued for another tenant.';
        case 4:
            return 'The handle decrypted, but what it holds is not what the gateway writes.';
        case 5:
            return 'The handle decrypted, but its issue and expiry times are not ones the gateway issues.';
        default:
            return 'The handle did not read.';
    }
}
