/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The one tenant an administrator of no tenant works for, on every page.
 *
 * `TenantScoped` asks such an administrator on a page for the tenant whose
 * data it shows. A contributed principal can instead choose one for the whole
 * console: then every request that names no tenant names this one, the pages
 * of a tenant's administrator are there, and `TenantScoped` asks nothing.
 * Null for everybody else. Kept for the visit only.
 */

export interface WorkingFor {
    readonly tenantId: string;
    /** What the tenant is called. */
    readonly name: string;
}

let current: WorkingFor | null = null;
const listeners = new Set<() => void>();

export const workingFor = (): WorkingFor | null => current;

export function workFor(tenant: WorkingFor | null): void {
    if (current?.tenantId === tenant?.tenantId) return;
    current = tenant;
    listeners.forEach((tell) => { tell(); });
}

/** For `useSyncExternalStore`. */
export function onWorkingForChange(tell: () => void): () => void {
    listeners.add(tell);
    return () => { listeners.delete(tell); };
}
