/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The preview of a high-risk classification of an AI System in production,
 * before it is saved: its credential floor would rise (to workload with proof
 * of possession) at once, and the gateway would refuse the credentials listed
 * from its next cache refresh. The Control Plane applies such a change, never
 * refuses it; this dialog asks for the confirmation and says what to do:
 * bind the agents to proof of possession, then re-evaluate the lifecycle gate
 * (active → active), which records the floor it judged.
 */

import React from 'react';

import { ago } from '../../lib/relativeTime';
import { LEVEL_LABELS } from '../../lib/identityPolicy';
import type { IdentityFloorChange } from '../../lib/identityFloorChange';
import { Loader2 } from 'lucide-react';

import AccessibleDialog, { BUTTON_DANGER, BUTTON_SECONDARY } from '../idp/AccessibleDialog';
import LevelBadge from './LevelBadge';

const level = (value: IdentityFloorChange['min_assurance_after']) => (value ? LEVEL_LABELS[value] : 'none');

interface Props {
    /** Every AI System whose floor would rise, the system of the written group first. */
    changes: readonly IdentityFloorChange[];
    /** The save is running. */
    busy?: boolean;
    onConfirm: () => void;
    onCancel: () => void;
}

/** One AI System: its floor before and after, and the credentials refused from then on. */
const SystemChange: React.FC<{ change: IdentityFloorChange }> = ({ change }) => {
    const shown = change.credentials_refused_from_now.length;
    return (
        <section className="space-y-2 rounded-md border border-default p-3" data-testid={`floor-system-${change.ai_system_id}`}>
            <h3 className="text-sm font-semibold text-default">
                <code className="font-mono">{change.ai_system_id}</code>: {level(change.min_assurance_before)} → {level(change.min_assurance_after)}
            </h3>
            {change.total === 0 ? (
                <p className="text-sm text-secondary">No credential seen in the last 7 days is below the new floor: nothing served now would be refused.</p>
            ) : (
                <>
                    <p className="text-xs text-secondary">
                        Refused from the gateway’s next cache refresh (calls of the last 7 days below the new floor, with credentials that can still authenticate):
                    </p>
                    <ul className="divide-y divide-default rounded-md border border-default text-xs" data-testid="floor-refused">
                        {change.credentials_refused_from_now.map((c, i) => (
                            <li key={`${c.credential_ref ?? 'none'}|${i}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-1.5">
                                <code className="font-mono break-all text-default">{c.credential_ref ?? 'no reference'}</code>
                                <span className="text-secondary">{c.kind ?? 'unknown kind'}</span>
                                <LevelBadge level={c.assurance} />
                                <span className="text-secondary">{c.calls} calls</span>
                                {c.last_seen && (
                                    <span className="text-muted">
                                        last <time dateTime={c.last_seen}>{ago(c.last_seen)}</time>
                                    </span>
                                )}
                            </li>
                        ))}
                    </ul>
                    {change.total > shown && (
                        <p className="text-xs text-muted">
                            {shown} of {change.total} shown.
                        </p>
                    )}
                </>
            )}
        </section>
    );
};

const IdentityFloorChangeDialog: React.FC<Props> = ({ changes, busy = false, onConfirm, onCancel }) => (
    <AccessibleDialog
        title={changes.length === 1 ? 'The credential floor would rise' : `The credential floor would rise for ${changes.length} AI Systems`}
        description={
            changes.length === 1 ? (
                <>The AI System is in production: its floor rises at once. Nothing is saved yet.</>
            ) : (
                <>These AI Systems are in production under the group written: each one’s floor rises at once. Nothing is saved yet.</>
            )
        }
        onClose={onCancel}
        busy={busy}
        size="lg"
        testId="identity-floor-change"
        tone="danger"
        footer={
            <>
                <button type="button" onClick={onCancel} disabled={busy} className={BUTTON_SECONDARY}>
                    Cancel
                </button>
                <button type="button" onClick={onConfirm} disabled={busy} className={BUTTON_DANGER}>
                    {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                    Save and raise the floor
                </button>
            </>
        }
    >
        {changes.map((change) => (
            <SystemChange key={change.ai_system_id} change={change} />
        ))}
            <div className="space-y-1 text-sm text-secondary">
                <p>
                    <strong>Bind the agents to proof of possession.</strong> On each agent identity, set the credential binding to “Proof of possession only” and have the agent
                    present a DPoP-bound Brutor token or its X.509-SVID over mutual TLS. Its earlier bearer calls then stop counting against the gate.
                </p>
                <p>
                    <strong>Re-evaluate the lifecycle gate (active → active)</strong> on each AI System’s Lifecycle tab once they do: the transition records the floor it judged.
                </p>
            </div>
    </AccessibleDialog>
);

export default IdentityFloorChangeDialog;
