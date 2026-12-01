/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Resetting another administrator's second factor, for the administrator
 * who lost both the authenticator app and the recovery codes.
 *
 * A tenant administrator's reset waits for a second administrator's approval
 * (dual control): neither the one who asked nor the one being reset. A
 * system administrator's request completes at once. Both take
 * `admin:mfa:reset`. When nobody is left to approve, the operator's
 * break-glass command does it (`python main.py admin-2fa-reset`).
 */

import { useState } from 'react';
import { KeyRound, X } from 'lucide-react';

import type { MfaReset } from '../../lib/gatewayApi/adminUsers';
import { asyncHandler } from '../../lib/asyncSafe';

/** The permission every step of a reset takes. */
export const ADMIN_MFA_RESET = 'admin:mfa:reset';
/** The control plane asks for a reason of at least this many characters. */
export const MIN_REASON = 10;

interface PendingProps {
    resets: readonly MfaReset[];
    busy: string | null;
    onApprove: (reset: MfaReset) => Promise<void>;
    onCancel: (reset: MfaReset) => Promise<void>;
}

/** The resets waiting for a second administrator. */
export function PendingMfaResets({ resets, busy, onApprove, onCancel }: PendingProps) {
    const pending = resets.filter((r) => r.status === 'pending');
    if (pending.length === 0) return null;
    return (
        <div className="bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800 rounded-lg p-4 space-y-3">
            <div className="flex items-center gap-2">
                <KeyRound className="w-4 h-4 text-amber-700" />
                <h3 className="text-sm font-semibold text-amber-900 dark:text-amber-200">
                    Two-factor resets waiting for approval
                </h3>
            </div>
            <ul className="space-y-2">
                {pending.map((reset) => (
                    <li
                        key={reset.id}
                        data-testid={`mfa-reset-${reset.id}`}
                        className="flex flex-wrap items-center justify-between gap-2 text-sm"
                    >
                        <div className="min-w-0">
                            <span className="font-medium text-default">{reset.target_username}</span>
                            <span className="text-secondary"> — asked by {reset.requested_by}</span>
                            <div className="text-xs text-muted">{reset.reason}</div>
                            {reset.expires_at && (
                                <div className="text-xs text-muted">
                                    Ends unapproved at {new Date(reset.expires_at).toLocaleString()}
                                </div>
                            )}
                        </div>
                        <div className="flex gap-2">
                            <button
                                onClick={asyncHandler(() => onApprove(reset), 'click')}
                                disabled={busy === reset.id}
                                className="px-3 py-1.5 bg-primary-600 text-white rounded-md hover:bg-primary-700 disabled:opacity-50"
                            >
                                Approve
                            </button>
                            <button
                                onClick={asyncHandler(() => onCancel(reset), 'click')}
                                disabled={busy === reset.id}
                                className="px-3 py-1.5 border border-strong rounded-md hover:bg-surface-alt text-secondary disabled:opacity-50"
                            >
                                Cancel
                            </button>
                        </div>
                    </li>
                ))}
            </ul>
        </div>
    );
}

interface RequestProps {
    username: string;
    /** The reset completes at once (the asker decides for every tenant); otherwise it waits for approval. */
    completesAtOnce?: boolean;
    submitting: boolean;
    onSubmit: (reason: string) => Promise<void>;
    onClose: () => void;
}

/** Ask for the reset of one administrator's second factor, with the reason. */
export function RequestMfaResetDialog({ username, completesAtOnce, submitting, onSubmit, onClose }: RequestProps) {
    const [reason, setReason] = useState('');
    const enough = reason.trim().length >= MIN_REASON;
    return (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
            <div className="bg-surface rounded-lg p-6 w-full max-w-md space-y-4">
                <div className="flex items-center justify-between">
                    <h3 className="text-lg font-semibold">Reset two-factor authentication</h3>
                    <button onClick={onClose} title="Close" className="text-muted hover:text-default">
                        <X className="w-4 h-4" />
                    </button>
                </div>
                <p className="text-sm text-secondary">
                    "{username}" will lose the second factor and every recovery code, and every session of theirs
                    ends. They set it up again at their next sign-in.{' '}
                    {completesAtOnce
                        ? 'The reset is made at once.'
                        : 'A second administrator must approve the reset before it is made.'}
                </p>
                <textarea
                    value={reason}
                    onChange={(e) => setReason(e.target.value)}
                    rows={3}
                    maxLength={2000}
                    placeholder="Why, and how you checked who is asking"
                    className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-default text-sm"
                />
                <div className="flex justify-end gap-2">
                    <button onClick={onClose} className="px-4 py-2 border border-strong rounded-md text-secondary hover:bg-surface-alt">
                        Close
                    </button>
                    <button
                        onClick={asyncHandler(() => onSubmit(reason.trim()), 'click')}
                        disabled={!enough || submitting}
                        className="px-4 py-2 bg-red-600 text-white rounded-md hover:bg-red-700 disabled:opacity-50"
                    >
                        Request reset
                    </button>
                </div>
            </div>
        </div>
    );
}
