/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The gate exceptions of an AI System.
 *
 * In production an AI System requires workload identity. An exception lowers
 * that floor to `bound_key` for a while: the system's bound API keys meet it,
 * network-attributed, until the exception ends (at most 180 days) or is
 * revoked. Each is granted with a justification, is shown in the gate's
 * evidence and the assurance report, and is kept as evidence when revoked.
 * A high-risk system is never granted one.
 */

import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Loader2, ShieldAlert } from 'lucide-react';

import { useAuth } from '../../hooks/useAuth';
import { isHighRiskTier, type ComplianceFrameworks } from '../../lib/aiAssetTypes';
import { asyncHandler, runBackground } from '../../lib/asyncSafe';
import { errorMessage } from '../../lib/narrow';
import {
    EXCEPTION_JUSTIFICATION_LENGTH,
    EXCEPTION_MAX_DAYS,
    NETWORK_BOUND_RISK,
    exceptionExpiry,
    exceptionRefusal,
    validateExceptionDraft,
    type ExceptionDraft,
    type GateException,
} from '../../lib/identityPolicy';

interface Props {
    aiSystemId: string;
    /** The system's EU AI Act risk tier: a high-risk system is offered no exception. */
    riskTier: string | null | undefined;
    /** The system's compliance profile blocks, read with the tier: Korea's `high_impact` is high risk too. */
    frameworks: ComplianceFrameworks | null | undefined;
    /** `identity_policy:manage`: grant and revoke. */
    canManage: boolean;
}

const when = (iso: string | null): string => (iso ? new Date(iso).toLocaleString() : 'an unknown time');

function stateOf(exception: GateException): string {
    if (exception.revoked_at) return `Revoked by ${exception.revoked_by ?? 'an administrator'} on ${when(exception.revoked_at)}`;
    return exception.active ? 'Active' : 'Ended';
}

const GateExceptionsPanel: React.FC<Props> = ({ aiSystemId, riskTier, frameworks, canManage }) => {
    const { gatewayClient } = useAuth();
    const highRisk = isHighRiskTier(riskTier, frameworks);

    const [items, setItems] = useState<GateException[] | null>(null);
    const [loadError, setLoadError] = useState<string | null>(null);
    const [draft, setDraft] = useState<ExceptionDraft | null>(null);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [revoking, setRevoking] = useState<string | null>(null);

    const load = useCallback(
        () =>
            gatewayClient.fetchGateExceptions(aiSystemId).then(
                (list) => {
                    setItems(list.items);
                    setLoadError(null);
                },
                (err: unknown) => {
                    setItems(null);
                    setLoadError(errorMessage(err, 'The gate exceptions of this AI System could not be read'));
                },
            ),
        [gatewayClient, aiSystemId],
    );

    useEffect(() => {
        runBackground(load(), 'gate exceptions');
    }, [load]);

    const problems = draft ? validateExceptionDraft(draft) : {};
    const hasActive = (items ?? []).some((item) => item.active);

    const grant = async (value: ExceptionDraft) => {
        const expiry = exceptionExpiry(value.expiresAt);
        if (!expiry) return;
        setBusy(true);
        setError(null);
        try {
            await gatewayClient.grantGateException(aiSystemId, { justification: value.justification.trim(), expires_at: expiry.toISOString() });
            setDraft(null);
            await load();
        } catch (err) {
            setError(exceptionRefusal(err) ?? errorMessage(err, 'The exception was not granted'));
        } finally {
            setBusy(false);
        }
    };

    const revoke = async (exception: GateException) => {
        setBusy(true);
        setError(null);
        try {
            await gatewayClient.revokeGateException(aiSystemId, exception.id);
            setRevoking(null);
            await load();
        } catch (err) {
            setError(exceptionRefusal(err) ?? errorMessage(err, 'The exception was not revoked'));
        } finally {
            setBusy(false);
        }
    };

    return (
        <section className="space-y-3" data-testid="gate-exceptions">
            <h3 className="text-sm font-semibold text-default">Exceptions</h3>
            <div className="text-xs text-secondary space-y-1" data-testid="gate-exceptions-explained">
                <p>
                    An exception lowers this AI System&apos;s production floor from workload identity to <code>bound_key</code> until it ends (at most{' '}
                    {EXCEPTION_MAX_DAYS} days): its bound API keys (allowed networks, an expiry within 90 days) meet the floor, and its calls are
                    recorded as network-attributed. Personal keys stay refused. The gate records the exception as evidence, and an Inbox reminder is
                    raised 14 days before it ends.
                </p>
                <p className="text-amber-800">{NETWORK_BOUND_RISK}</p>
            </div>

            {loadError && (
                <p className="text-sm text-red-700" data-testid="gate-exceptions-error">
                    {loadError}
                </p>
            )}
            {error && (
                <div className="flex items-start gap-2 p-3 border border-default rounded-lg bg-surface-alt text-sm text-red-700" data-testid="gate-exceptions-refused">
                    <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
                    <span>{error}</span>
                </div>
            )}

            {items && items.length === 0 && (
                <p className="text-sm text-muted" data-testid="gate-exceptions-none">
                    No exception was ever granted to this AI System.
                </p>
            )}
            {items && items.length > 0 && (
                <ul className="space-y-2">
                    {items.map((exception) => (
                        <li key={exception.id} className="border border-default rounded-lg p-3 text-sm space-y-1" data-testid={`gate-exception-${exception.id}`}>
                            <div className="flex items-center justify-between gap-2">
                                <span className={exception.active ? 'font-medium text-amber-800' : 'text-muted'}>{stateOf(exception)}</span>
                                {canManage && exception.active && (
                                    <span className="flex items-center gap-2">
                                        {revoking === exception.id ? (
                                            <>
                                                <button
                                                    type="button"
                                                    disabled={busy}
                                                    onClick={asyncHandler(() => revoke(exception), 'revoke gate exception')}
                                                    className="px-2 py-1 text-xs bg-red-600 text-white rounded disabled:opacity-50"
                                                >
                                                    Confirm revoke
                                                </button>
                                                <button type="button" onClick={() => setRevoking(null)} className="px-2 py-1 text-xs border border-strong rounded">
                                                    Keep
                                                </button>
                                            </>
                                        ) : (
                                            <button type="button" onClick={() => setRevoking(exception.id)} className="px-2 py-1 text-xs border border-strong rounded text-red-700">
                                                Revoke
                                            </button>
                                        )}
                                    </span>
                                )}
                            </div>
                            <p className="text-default whitespace-pre-wrap">{exception.justification}</p>
                            <p className="text-xs text-muted">
                                Granted by {exception.granted_by} on {when(exception.granted_at)}; {exception.active ? 'ends' : 'ended'} {when(exception.expires_at)}. Level{' '}
                                <code>{exception.granted_level}</code>.
                            </p>
                        </li>
                    ))}
                </ul>
            )}

            {highRisk ? (
                <p className="flex items-start gap-1.5 text-xs text-secondary" data-testid="gate-exceptions-high-risk">
                    <ShieldAlert className="w-3.5 h-3.5 mt-0.5 shrink-0" />
                    A high-risk AI System (risk tier high or unacceptable) is never granted an exception: in production it requires workload identity with
                    proof of possession.
                </p>
            ) : (
                canManage &&
                !hasActive &&
                (draft ? (
                    <div className="border border-default rounded-lg p-3 space-y-3" data-testid="gate-exception-grant">
                        <div>
                            <label htmlFor="gate-exception-justification" className="block text-sm font-medium text-secondary mb-1">
                                Justification
                            </label>
                            <textarea
                                id="gate-exception-justification"
                                rows={3}
                                maxLength={EXCEPTION_JUSTIFICATION_LENGTH.max + 1}
                                value={draft.justification}
                                onChange={(e) => setDraft({ ...draft, justification: e.target.value })}
                                className="w-full px-2 py-1 text-sm border border-strong rounded"
                                placeholder="Why this system cannot use workload identity yet, and what will change"
                            />
                            {problems.justification && <p className="text-xs text-red-700 mt-1">{problems.justification}</p>}
                        </div>
                        <div>
                            <label htmlFor="gate-exception-expires" className="block text-sm font-medium text-secondary mb-1">
                                Ends on
                            </label>
                            <input
                                id="gate-exception-expires"
                                type="date"
                                value={draft.expiresAt}
                                onChange={(e) => setDraft({ ...draft, expiresAt: e.target.value })}
                                className="px-2 py-1 text-sm border border-strong rounded"
                            />
                            {problems.expiresAt && <p className="text-xs text-red-700 mt-1">{problems.expiresAt}</p>}
                        </div>
                        <div className="flex gap-2">
                            <button
                                type="button"
                                disabled={busy || Object.keys(problems).length > 0}
                                onClick={asyncHandler(() => grant(draft), 'grant gate exception')}
                                className="px-3 py-1.5 text-sm bg-primary-600 text-white rounded-lg disabled:opacity-50 flex items-center gap-1.5"
                            >
                                {busy && <Loader2 className="w-4 h-4 animate-spin" />}
                                Grant
                            </button>
                            <button type="button" onClick={() => setDraft(null)} className="px-3 py-1.5 text-sm border border-strong rounded-lg text-secondary">
                                Cancel
                            </button>
                        </div>
                    </div>
                ) : (
                    <button
                        type="button"
                        onClick={() => setDraft({ justification: '', expiresAt: '' })}
                        className="px-3 py-1.5 text-sm border border-strong rounded-lg text-secondary hover:bg-surface-alt"
                    >
                        Grant an exception
                    </button>
                ))
            )}
        </section>
    );
};

export default GateExceptionsPanel;
