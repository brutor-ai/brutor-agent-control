/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The state of the signed-in administrator's tenant, where the installation
 * gives tenants one (beside the plan, `tenantPlan.ts`): `active`, or a word
 * for an account that can be read and not changed, or not used at all.
 *
 * The control plane holds every request to it. The console reads it so that
 * it sends nothing that would be refused: `refusedByState` is asked by the
 * one place every request passes (`gatewayApi/base.ts`), and answers the
 * control plane's own sentence without a request.
 */

import { getRecord, getString, isRecord } from './narrow';

export interface TenantState {
    readonly state: 'active' | 'read_only' | 'closing' | 'suspended';
    /** The state in the control plane's words; null in `active`. */
    readonly message: string | null;
    /** Until when the data is kept (RFC 3339), where a date is set. */
    readonly keptUntil: string | null;
    /** The writes the state still answers, as `POST /v1/admin/x/{id}`; null for every one. */
    readonly writes: readonly string[] | null;
}

const ACTIVE: TenantState = { state: 'active', message: null, keptUntil: null, writes: null };
export const SUSPENDED_CODE = 'tenant_suspended';
/** The code of a refusal that was not sent. */
export const HELD_BY_STATE = 'held_by_tenant_state';

/** The state in the answer to the tenant itself. One that is there and cannot be read lets nothing be sent. */
export function tenantStateOf(answer: unknown): TenantState {
    const stated = isRecord(answer) ? getRecord(getRecord(answer, 'plan'), 'state') : undefined;
    if (stated === undefined) return ACTIVE;
    const word = getString(stated, 'state');
    if (word === 'active') return ACTIVE;
    return {
        state: word === 'read_only' || word === 'closing' ? word : 'suspended',
        message: getString(stated, 'message') ?? 'This account cannot be changed now.',
        keptUntil: getString(stated, 'kept_until') ?? null,
        writes: Array.isArray(stated.writes) ? stated.writes.filter((r): r is string => typeof r === 'string') : [],
    };
}

/** Whether `method endpoint` is a request the state answers. */
export function stateAnswers(state: TenantState, method: string, endpoint: string): boolean {
    if (state.writes === null) return true;
    if (state.state === 'suspended') return false;
    if (method === 'GET' || method === 'HEAD') return true;
    const asked = endpoint.split('?')[0].split('/');
    return state.writes.some((route) => {
        const [on, path] = route.split(' ');
        const parts = path.split('/');
        return on === method && parts.length === asked.length
            && parts.every((part, i) => part === asked[i] || (part.startsWith('{') && asked[i] !== ''));
    });
}

let current: TenantState = ACTIVE;
const listeners = new Set<() => void>();

/** The state every request is held to from now on. */
export function holdRequestsTo(state: TenantState): void {
    if (state === current) return;
    current = state;
    listeners.forEach((tell) => { tell(); });
}

/** For `useSyncExternalStore`. */
export const currentTenantState = (): TenantState => current;
export function onTenantStateChange(tell: () => void): () => void {
    listeners.add(tell);
    return () => { listeners.delete(tell); };
}

/** The sentence that refuses a request without sending it, or null to send it. */
export function refusedByState(method: string, endpoint: string): string | null {
    return stateAnswers(current, method, endpoint) ? null : current.message;
}

/** A refusal said the account is suspended: nothing more is asked. */
export function suspendedByRefusal(message: string): void {
    holdRequestsTo({ state: 'suspended', message, keptUntil: null, writes: [] });
}

/** Signed out, or signed in as someone else: nothing is known. */
export function forgetTenantState(): void {
    holdRequestsTo(ACTIVE);
}
