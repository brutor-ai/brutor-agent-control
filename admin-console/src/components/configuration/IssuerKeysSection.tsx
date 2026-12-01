/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings → Keys: the Control Plane's token issuers.
 *
 * Each issuer signs one kind of token with keys of its own: administrators'
 * sessions, what a sign-in hands out before a session, and (Enterprise, with
 * the Portal) end users' portal sessions. The section shows each issuer's
 * keys (staged until its activation, active, retiring until the end of its
 * overlap, retired) and the address of its public JWK Set. With
 * `keyring:manage` it stages a new key, which signs two minutes later, with
 * the default overlap (every token the old key signed keeps working until it
 * expires) or none (they stop at the activation: a key that may be
 * compromised), and ends a key now. Each step asks for a confirmation that
 * says what it does; the Control Plane checks every rule again and records
 * each step in the admin audit log.
 */

import React, { useCallback, useState } from 'react';
import { AlertCircle, Loader2, ShieldAlert, Stamp } from 'lucide-react';

import { useAuth } from '../../hooks/useAuth';
import { useRead } from '../../hooks/useRead';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';
import { asyncHandler } from '../../lib/asyncSafe';
import { refusalMessage } from '../../lib/serverRefusal';
import type { IssuersStatus, TokenIssuer } from '../../lib/gatewayApi/keyring';
import { duration } from '../../lib/keyring';
import ReadFailureNotice from '../common/ReadFailureNotice';

const STATUS_BADGE: Record<string, string> = {
    staged: 'bg-blue-100 text-blue-800',
    active: 'bg-green-100 text-green-800',
    retiring: 'bg-amber-100 text-amber-800',
    retired: 'bg-surface-raised text-secondary',
};

const when = (iso: string | null | undefined): string => (iso ? new Date(iso).toLocaleString() : '—');

type Confirm =
    | { kind: 'stage'; issuer: TokenIssuer; atOnce: boolean }
    | { kind: 'retire'; issuer: TokenIssuer; kid: string }
    | null;

const IssuerKeysSection: React.FC<{ canManage: boolean }> = ({ canManage }) => {
    const { gatewayClient } = useAuth();
    const loader = useCallback((): Promise<IssuersStatus> => gatewayClient.getIssuersStatus(), [gatewayClient]);
    const read = useRead<IssuersStatus>('token-issuers', 'the token issuers', loader);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [notice, setNotice] = useState<string | null>(null);
    const [confirm, setConfirm] = useState<Confirm>(null);

    const run = async (what: () => Promise<unknown>, done: string) => {
        setBusy(true);
        setError(null);
        setNotice(null);
        try {
            await what();
            setNotice(done);
            read.reload();
        } catch (err) {
            setError(refusalMessage(err, 'The issuer keys were not changed'));
        } finally {
            setConfirm(null);
            setBusy(false);
        }
    };

    const act = (c: NonNullable<Confirm>) =>
        c.kind === 'stage'
            ? run(
                  () => gatewayClient.stageIssuerKey(c.issuer.issuer, c.atOnce ? { overlap_secs: 0 } : {}),
                  c.atOnce
                      ? `A new ${c.issuer.issuer} key is staged; the current one stops at its activation.`
                      : `A new ${c.issuer.issuer} key is staged; the current one verifies for ${duration(c.issuer.default_overlap_secs)} after its activation.`,
              )
            : run(() => gatewayClient.retireIssuerKey(c.issuer.issuer, c.kid), `${c.kid} is retired.`);

    return (
        <section className="space-y-4 border-t border-default pt-6" data-testid="issuer-keys">
            <header className="space-y-1">
                <h3 className="flex items-center gap-2 text-base font-semibold text-default">
                    <Stamp className="w-4 h-4" /> Token issuers
                </h3>
                <p className="text-sm text-secondary">
                    Each kind of token has keys of its own (ES256, sealed under the keyring above). A rotation stages a
                    new key, published at once and signing from its activation at least two minutes later, so that every
                    Core Gateway instance holds it first; the old one keeps verifying the tokens it signed for its overlap,
                    then is retired and its private key erased. Whoever verifies a token reads the issuer&apos;s public
                    keys from its JWK Set.
                </p>
            </header>

            {error && (
                <div className="flex items-start gap-2 p-3 border border-red-300 rounded-lg text-sm text-red-800" role="alert">
                    <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" /> <span>{error}</span>
                </div>
            )}
            {notice && <p className="text-sm text-green-800" data-testid="issuer-keys-notice">{notice}</p>}
            {read.failure && <ReadFailureNotice failure={read.failure} onRetry={read.reload} />}
            {read.loading && !read.data ? (
                <p className="flex items-center gap-2 text-sm text-secondary"><Loader2 className="w-4 h-4 animate-spin" /> Loading…</p>
            ) : null}

            {read.data?.issuers.map((issuer) => {
                const staged = issuer.keys.some((k) => k.status === 'staged');
                return (
                <div key={issuer.issuer} className="space-y-2" data-testid={`issuer-${issuer.issuer}`}>
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                        <div>
                            <p className="text-sm font-medium text-default">
                                <code>{issuer.issuer}</code>: {issuer.signs}
                            </p>
                            <p className="text-xs text-secondary">
                                Tokens live up to {duration(issuer.max_token_lifetime_secs)}; JWK Set{' '}
                                <code>{issuer.jwks_uri}</code>
                            </p>
                        </div>
                        {canManage && (
                            <div className="flex gap-2">
                                <button
                                    type="button"
                                    disabled={busy || staged}
                                    title={staged ? 'A key is staged already: it activates first' : ''}
                                    onClick={() => setConfirm({ kind: 'stage', issuer, atOnce: false })}
                                    className="px-3 py-1 text-xs border border-strong rounded disabled:opacity-50"
                                >
                                    Rotate
                                </button>
                                <button
                                    type="button"
                                    disabled={busy || staged}
                                    onClick={() => setConfirm({ kind: 'stage', issuer, atOnce: true })}
                                    className="px-3 py-1 text-xs border border-red-300 text-red-800 rounded disabled:opacity-50"
                                >
                                    Rotate, no overlap
                                </button>
                            </div>
                        )}
                    </div>
                    <div className={TABLE_CONTAINER}>
                        <table className="w-full text-sm">
                            <thead className={TABLE_THEAD}>
                                <tr>
                                    <th className={TABLE_TH}>Key id</th>
                                    <th className={TABLE_TH}>State</th>
                                    <th className={TABLE_TH}>Created</th>
                                    <th className={TABLE_TH}>By</th>
                                    <th className={TABLE_TH}>Signs from</th>
                                    <th className={TABLE_TH}>Verifies until</th>
                                    <th className={TABLE_TH}>Retired</th>
                                    <th className={TABLE_TH} />
                                </tr>
                            </thead>
                            <tbody className={TABLE_TBODY}>
                                {issuer.keys.map((k) => (
                                    <tr key={k.kid} className="border-t border-default" data-testid={`issuer-key-${k.kid}`}>
                                        <td className="p-2 font-mono text-xs break-all">{k.kid}</td>
                                        <td className="p-2">
                                            <span className={`px-2 py-0.5 rounded text-xs ${STATUS_BADGE[k.status] ?? ''}`}>{k.status}</span>
                                        </td>
                                        <td className="p-2">{when(k.created_at)}</td>
                                        <td className="p-2">{k.created_by}</td>
                                        <td className="p-2">{k.status === 'staged' ? when(k.activate_at) : '—'}</td>
                                        <td className="p-2">{when(k.retire_after)}</td>
                                        <td className="p-2">{when(k.retired_at)}</td>
                                        <td className="p-2 text-right">
                                            {canManage && (k.status === 'retiring' || k.status === 'staged' || (k.status === 'active' && staged)) && (
                                                <button
                                                    type="button"
                                                    disabled={busy}
                                                    onClick={() => setConfirm({ kind: 'retire', issuer, kid: k.kid })}
                                                    className="px-2 py-1 text-xs border border-strong rounded disabled:opacity-50"
                                                >
                                                    Retire now
                                                </button>
                                            )}
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                </div>
                );
            })}

            {confirm && (
                <div className="flex items-start gap-2 p-3 border border-amber-300 rounded-lg bg-surface-alt text-sm text-amber-900" role="dialog" data-testid="issuer-keys-confirm">
                    <ShieldAlert className="w-4 h-4 mt-0.5 shrink-0" />
                    <div className="space-y-2">
                        <p>
                            {confirm.kind === 'retire'
                                ? `Retire ${confirm.kid} now? Every ${confirm.issuer.issuer} token it signed stops working at once${
                                      confirm.issuer.keys.some((k) => k.kid === confirm.kid && k.status === 'active')
                                          ? `, and nothing is signed until the staged key's activation${confirm.issuer.issuer === 'admin-session' ? ': nobody can sign in until then' : ''}`
                                          : ''
                                  }. This cannot be undone.`
                                : confirm.atOnce
                                  ? `Rotate ${confirm.issuer.issuer} with no overlap? A new key signs in ${duration(confirm.issuer.activation_delay_min_secs)}, and at that moment every token the current key signed stops working${
                                        confirm.issuer.issuer === 'admin-session' ? ': every administrator, you included, signs in again' : ''
                                    }. Use this for a key that may be compromised (Retire now on the current key then ends it at once). This cannot be undone.`
                                  : `Rotate ${confirm.issuer.issuer}? A new key signs in ${duration(confirm.issuer.activation_delay_min_secs)}; the current one keeps verifying the tokens it signed for ${duration(confirm.issuer.default_overlap_secs)} after that.`}
                        </p>
                        <div className="flex gap-2">
                            <button
                                type="button"
                                disabled={busy}
                                onClick={asyncHandler(() => act(confirm), 'change the issuer keys')}
                                className="px-3 py-1 text-sm rounded bg-amber-700 text-white disabled:opacity-50"
                            >
                                {confirm.kind === 'retire' ? 'Retire' : 'Rotate'}
                            </button>
                            <button type="button" onClick={() => setConfirm(null)} className="px-3 py-1 text-sm border border-strong rounded">
                                Cancel
                            </button>
                        </div>
                    </div>
                </div>
            )}
        </section>
    );
};

export default IssuerKeysSection;
