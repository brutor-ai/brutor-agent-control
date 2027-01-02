/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A save that can raise the credential floor of an AI System in production
 * (its EU AI Act risk tier, a high-risk classification of another framework
 * such as Korea's `high_impact`) is previewed first: a dry run of the same
 * write says whether the floor would rise. When it would, the credentials
 * the gateway would refuse are shown and nothing is written until the
 * operator confirms (every AI System it raises, each with its own refused
 * credentials); when it would not, the write goes ahead; when the
 * preview cannot be made, the dialog says why and the operator may save
 * without one.
 *
 * `guard(preview, write)` runs the preview and then the write; `write`
 * answers whether it succeeded (it shows its own failure), and a failed
 * write keeps the dialog open. `element` renders the dialogs.
 */

import React, { useState } from 'react';

import { asyncHandler } from '../../lib/asyncSafe';
import { refusalMessage } from '../../lib/serverRefusal';
import type { IdentityFloorChange } from '../../lib/identityFloorChange';
import AccessibleDialog, { BUTTON_PRIMARY, BUTTON_SECONDARY } from '../idp/AccessibleDialog';
import IdentityFloorChangeDialog from './IdentityFloorChangeDialog';
import { RoleButton } from '../common/RoleButton';

type Write = () => Promise<boolean>;
type Pending = { changes: IdentityFloorChange[]; write: Write } | { failure: string; write: Write } | null;

export function useIdentityFloorPreview(): {
    guard: (preview: () => Promise<IdentityFloorChange[]>, write: Write) => Promise<void>;
    busy: boolean;
    element: React.ReactNode;
} {
    const [pending, setPending] = useState<Pending>(null);
    const [busy, setBusy] = useState(false);

    const guard = async (preview: () => Promise<IdentityFloorChange[]>, write: Write) => {
        setBusy(true);
        try {
            let changes: IdentityFloorChange[];
            try {
                changes = await preview();
            } catch (err) {
                setPending({ failure: refusalMessage(err, 'The Control Plane did not answer the preview.'), write });
                return;
            }
            if (changes.length === 0) await write();
            else setPending({ changes, write });
        } finally {
            setBusy(false);
        }
    };

    const confirm = async () => {
        if (!pending) return;
        setBusy(true);
        try {
            if (await pending.write()) setPending(null);
        } finally {
            setBusy(false);
        }
    };

    const cancel = () => setPending(null);

    const element =
        pending && 'changes' in pending ? (
            <IdentityFloorChangeDialog changes={pending.changes} busy={busy} onConfirm={asyncHandler(confirm, 'confirm floor change')} onCancel={cancel} />
        ) : pending ? (
            <AccessibleDialog
                title="The preview could not be made"
                description="Whether this change raises the credential floor of an AI System in production is not known."
                onClose={cancel}
                busy={busy}
                footer={
                    <>
                        <button type="button" onClick={cancel} disabled={busy} className={BUTTON_SECONDARY}>
                            Cancel
                        </button>
                        <RoleButton needs="resourcegroup:update" type="button" onClick={asyncHandler(confirm, 'save without a preview')} disabled={busy} className={BUTTON_PRIMARY}>
                            Save without a preview
                        </RoleButton>
                    </>
                }
            >
                <p className="text-sm text-secondary" role="alert">
                    {pending.failure}
                </p>
                <p className="text-sm text-secondary">
                    Saved anyway, a change that makes the system high risk raises the floor of a system in production to Workload + proof of possession at once.
                </p>
            </AccessibleDialog>
        ) : null;

    return { guard, busy, element };
}
