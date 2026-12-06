/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The warning before the console changes a resource managed as code.
 *
 * `guard(owner, 'edit', proceed)` runs `proceed` at once for an unowned
 * resource, and for an owned one only once the operator chose "Edit anyway"
 * (or "Delete anyway"). The page renders the hook's `dialog`. The warning
 * never refuses: the console stays able to change anything its permissions
 * allow. The mark itself is `ManagedAsCodeBadge` (`components/common/ManagedAsCode.tsx`).
 */

import React, { useCallback, useState } from 'react';

import { ConfirmationDialog } from '../components/common/ConfirmationDialog';
import { managedEditMessage, type OwnedResource } from '../lib/configOwnership';

export type ManagedAction = 'edit' | 'delete';

interface Pending {
    owner: OwnedResource;
    action: ManagedAction;
    proceed: () => void;
}

export interface ManagedEditGuard {
    /** Run `proceed` now for an unowned resource, after the operator confirms for an owned one. */
    guard: (owner: OwnedResource | undefined, action: ManagedAction, proceed: () => void) => void;
    /** The warning, while one is asked: render it in the page. */
    dialog: React.ReactNode;
}

export function useManagedEditGuard(): ManagedEditGuard {
    const [pending, setPending] = useState<Pending | null>(null);

    const guard = useCallback((owner: OwnedResource | undefined, action: ManagedAction, proceed: () => void) => {
        if (!owner) {
            proceed();
            return;
        }
        setPending({ owner, action, proceed });
    }, []);

    const cancel = useCallback(() => setPending(null), []);
    const confirm = useCallback(() => {
        const proceed = pending?.proceed;
        setPending(null);
        proceed?.();
    }, [pending]);

    const dialog = pending ? (
        <ConfirmationDialog
            title={pending.action === 'delete' ? 'Delete a resource managed as code?' : 'Edit a resource managed as code?'}
            message={managedEditMessage(pending.owner, pending.action)}
            note={`To keep the change, make it in the stack's files and apply the stack "${pending.owner.stack}".`}
            variant="warning"
            confirmLabel={pending.action === 'delete' ? 'Delete anyway' : 'Edit anyway'}
            onCancel={cancel}
            onConfirm={confirm}
        />
    ) : null;

    return { guard, dialog };
}
