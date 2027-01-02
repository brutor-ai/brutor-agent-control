/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What the role of the person at the console lets them change, and the
 * sentence that says why not. `AuthProvider` provides it. Outside a provider
 * nothing is held back: the Control Plane checks every request itself.
 *
 * What is held by it is drawn through `RoleButton`, or through `HeldControl`
 * and `HeldFields` with the reason from here.
 */

import { createContext, useContext } from 'react';

/** Whether the person holds a permission. */
export const RoleContext = createContext<(permission: string) => boolean>(() => true);

/** A permission, or several of which every one is needed. */
export type Needs = string | readonly string[];

/** Why the person may not do what needs these permissions; null where they may. */
export function useRoleReason(needs: Needs): string | null {
    const holds = useContext(RoleContext);
    const missing = (typeof needs === 'string' ? [needs] : needs).filter((permission) => !holds(permission));
    if (missing.length === 0) return null;
    return `Your role does not include this. It needs the permission ${missing.join(' and ')}.`;
}
