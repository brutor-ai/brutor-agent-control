/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Approve a CLI's sign-in (the device sign-in `brutor login` starts).
 *
 * The person types the code their own terminal shows (or follows the link
 * the terminal opened), sees what asked: the client, the host label it gave,
 * the address it started from, its user agent, the scope it asked for and
 * what approving grants. Then approves or denies. A code nobody started at
 * the person's own terminal is someone else's: the page says so before the
 * buttons. The Control Plane audits every decision and every wrong code.
 */

import React, { useEffect, useState } from 'react';
import { AlertTriangle, Check, KeyRound, Loader, Terminal, X } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import { asyncHandler } from '../../lib/asyncSafe';
import { formatUserCode, normaliseUserCode } from '../../lib/deviceSignIn';
import type { DeviceAuthorizationView, DeviceDecision } from '../../lib/gatewayApi/auth';
import { errorMessage } from '../../lib/narrow';

interface Props {
    /** The code the address carried, or ''. */
    initialCode: string;
}

const fmt = (iso: string): string => {
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
};

const ScopeList: React.FC<{ scope: string[] | null; all: string }> = ({ scope, all }) =>
    scope === null ? (
        <span className="text-default">{all}</span>
    ) : scope.length === 0 ? (
        <span className="text-muted">none</span>
    ) : (
        <ul className="flex flex-wrap gap-1">
            {scope.map((p) => (
                <li key={p} className="px-1.5 py-0.5 rounded bg-surface-alt font-mono text-xs text-default">
                    {p}
                </li>
            ))}
        </ul>
    );

const DeviceSignInPage: React.FC<Props> = ({ initialCode }) => {
    const { gatewayClient } = useGateway();
    const [typed, setTyped] = useState(initialCode);
    const [view, setView] = useState<DeviceAuthorizationView | null>(null);
    const [decision, setDecision] = useState<DeviceDecision | null>(null);
    // Busy from the start when the address carried a code: it is looked up at once.
    const [busy, setBusy] = useState(() => normaliseUserCode(initialCode) !== null);
    const [error, setError] = useState<string | null>(null);

    const code = normaliseUserCode(typed);

    const lookUp = async (value: string | null) => {
        if (!gatewayClient || !value) return;
        setBusy(true);
        setError(null);
        setView(null);
        setDecision(null);
        try {
            setView(await gatewayClient.lookUpDeviceSignIn(formatUserCode(value)));
        } catch (e) {
            setError(errorMessage(e, 'No sign-in waits with this code'));
        } finally {
            setBusy(false);
        }
    };

    // Once, for the code the address carried.
    useEffect(() => {
        const first = normaliseUserCode(initialCode);
        if (!gatewayClient || !first) return;
        let cancelled = false;
        gatewayClient
            .lookUpDeviceSignIn(formatUserCode(first))
            .then((found) => {
                if (!cancelled) setView(found);
            })
            .catch((e: unknown) => {
                if (!cancelled) setError(errorMessage(e, 'No sign-in waits with this code'));
            })
            .finally(() => {
                if (!cancelled) setBusy(false);
            });
        return () => {
            cancelled = true;
        };
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    const decide = async (approve: boolean) => {
        if (!gatewayClient || !view) return;
        setBusy(true);
        setError(null);
        try {
            const answer = approve
                ? await gatewayClient.approveDeviceSignIn(view.user_code)
                : await gatewayClient.denyDeviceSignIn(view.user_code);
            setDecision(answer);
            setView(null);
            // The address no longer names a waiting sign-in.
            window.history.replaceState(null, '', '/');
        } catch (e) {
            setError(errorMessage(e, approve ? 'The sign-in could not be approved' : 'The sign-in could not be denied'));
        } finally {
            setBusy(false);
        }
    };

    return (
        <div className="p-6 max-w-3xl space-y-5">
            <div>
                <h2 className="text-2xl font-bold text-default flex items-center gap-2">
                    <Terminal className="w-6 h-6 text-primary-500" />
                    Sign in the Brutor CLI
                </h2>
                <p className="text-sm text-secondary mt-1">
                    Enter the code <code>brutor login</code> shows in your terminal. Approving gives that terminal a
                    CLI session of yours: 8 hours idle and 30 days at most, listed with your sessions and revocable
                    there.
                </p>
            </div>

            <form
                className="flex items-end gap-2"
                onSubmit={(e) => {
                    e.preventDefault();
                    void lookUp(code);
                }}
            >
                <label className="flex flex-col gap-1 text-sm text-secondary">
                    Code
                    <input
                        value={typed}
                        onChange={(e) => setTyped(e.target.value)}
                        placeholder="BCDF-GHJK"
                        autoComplete="off"
                        spellCheck={false}
                        aria-label="Code from your terminal"
                        className="px-3 py-2 border border-strong rounded-md font-mono text-lg tracking-widest uppercase w-56 bg-surface text-default"
                    />
                </label>
                <button
                    type="submit"
                    disabled={!code || busy}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-primary-600 text-white text-sm disabled:opacity-50"
                >
                    {busy ? <Loader className="w-4 h-4 animate-spin" /> : <KeyRound className="w-4 h-4" />}
                    Continue
                </button>
            </form>

            {error && (
                <div role="alert" className="p-3 rounded-md bg-red-50 border border-red-200 text-sm text-red-700">
                    {error}
                </div>
            )}

            {decision && (
                <div role="status" className="p-3 rounded-md border border-default bg-surface text-sm text-default">
                    {decision.status === 'approved'
                        ? `Approved. Your terminal is signed in; you can close this page.`
                        : `Denied. The terminal that started this sign-in gets no session.`}
                </div>
            )}

            {view && (
                <div className="border border-default rounded-lg bg-surface">
                    <div className="p-4 border-b border-default flex items-start gap-2 bg-amber-50">
                        <AlertTriangle className="w-5 h-5 text-amber-600 flex-shrink-0 mt-0.5" />
                        <p className="text-sm text-amber-900">
                            Approve only if your own terminal shows <strong className="font-mono">{view.user_code}</strong>{' '}
                            and you started this sign-in yourself. Never approve a code someone sent you.
                        </p>
                    </div>
                    <dl className="p-4 grid grid-cols-[10rem_1fr] gap-x-4 gap-y-2 text-sm">
                        <dt className="text-muted">Client</dt>
                        <dd className="text-default font-mono text-xs break-all">{view.client ?? 'not given'}</dd>
                        <dt className="text-muted">Host label</dt>
                        <dd className="text-default">{view.host_label ?? 'not given'}</dd>
                        <dt className="text-muted">Address</dt>
                        <dd className="text-default font-mono text-xs">{view.ip_address ?? 'unknown'}</dd>
                        <dt className="text-muted">User agent</dt>
                        <dd className="text-default font-mono text-xs break-all">{view.user_agent ?? 'not given'}</dd>
                        <dt className="text-muted">Asked for</dt>
                        <dd>
                            <ScopeList scope={view.requested_scope} all="Every permission you hold" />
                            {view.read_only && <div className="text-xs text-secondary mt-1">Read-only permissions only</div>}
                        </dd>
                        <dt className="text-muted">Approving grants</dt>
                        <dd>
                            <ScopeList scope={view.granted_scope} all="Every permission you hold" />
                        </dd>
                        {view.not_held.length > 0 && (
                            <>
                                <dt className="text-muted">Left out</dt>
                                <dd>
                                    <div className="text-xs text-secondary mb-1">Asked for, but not yours to grant:</div>
                                    <ScopeList scope={view.not_held} all="" />
                                </dd>
                            </>
                        )}
                        <dt className="text-muted">Expires</dt>
                        <dd className="text-default">{fmt(view.expires_at)}</dd>
                    </dl>
                    <div className="p-4 border-t border-default flex justify-end gap-2">
                        <button
                            type="button"
                            onClick={asyncHandler(() => decide(false), 'click')}
                            disabled={busy}
                            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md border border-red-300 text-red-700 text-sm hover:bg-red-50 disabled:opacity-50"
                        >
                            <X className="w-4 h-4" />
                            Deny
                        </button>
                        <button
                            type="button"
                            onClick={asyncHandler(() => decide(true), 'click')}
                            disabled={busy || (view.granted_scope !== null && view.granted_scope.length === 0)}
                            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-md bg-primary-600 text-white text-sm disabled:opacity-50"
                        >
                            <Check className="w-4 h-4" />
                            Approve
                        </button>
                    </div>
                </div>
            )}
        </div>
    );
};

export default DeviceSignInPage;
