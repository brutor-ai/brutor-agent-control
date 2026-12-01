/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The tenant's Agent Card signing keys and card trust settings.
 *
 * Shows every key (staged, active, retiring, retired) with its times, the
 * JWK Set partners verify signatures with, the rotation (stage the next
 * key with an overlap for the current one: every signed card is re-signed
 * automatically) and the retirement of a key, and the tenant's rule for
 * unsigned cards (`require_signed_cards`).
 */

import React, { useCallback, useEffect, useState } from 'react';
import { Check, Copy, KeyRound, Link2, Loader2, RefreshCw, RotateCw, ShieldCheck, XCircle } from 'lucide-react';

import { useAuth } from '../../hooks/useAuth';
import InfoBanner from '../common/InfoBanner';
import { useConfirm } from '../common/ConfirmationDialog';
import type { CardKeyStatus, CardSigningKey, TenantA2ASettings, TenantCardKeysResponse } from '../../lib/a2aTypes';
import { formatDate } from './a2aFormatters';
import { asyncHandler, runBackground } from '../../lib/asyncSafe';
import { errorMessage } from '../../lib/narrow';
import { TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';

const DAY = 24 * 3600;

const STATUS_STYLE: Record<CardKeyStatus, string> = {
    active: 'bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-300',
    staged: 'bg-blue-100 text-blue-800 dark:bg-blue-900/30 dark:text-blue-300',
    retiring: 'bg-yellow-100 text-yellow-800 dark:bg-yellow-900/30 dark:text-yellow-300',
    retired: 'bg-gray-100 text-gray-700 dark:bg-gray-800 dark:text-gray-300',
};

/** Whether a key may be retired now: a staged or retiring key, or the
 *  active one while a successor is staged. */
function canRetire(key: CardSigningKey, keys: CardSigningKey[]): boolean {
    if (key.status === 'staged' || key.status === 'retiring') return true;
    return key.status === 'active' && keys.some(k => k.status === 'staged');
}

const A2ATenantKeyTab: React.FC = () => {
    const { gatewayClient, hasPermission } = useAuth();
    const confirm = useConfirm();

    const [data, setData] = useState<TenantCardKeysResponse | null>(null);
    const [settings, setSettings] = useState<TenantA2ASettings | null>(null);
    const [loading, setLoading] = useState(true);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [notice, setNotice] = useState<string | null>(null);
    const [delayMinutes, setDelayMinutes] = useState(2);
    const [overlapDays, setOverlapDays] = useState(7);

    const mayRotate = hasPermission('a2a:tenant_key:rotate');
    const maySetRule = hasPermission('a2a:settings:update');

    const load = useCallback(async () => {
        setError(null);
        try {
            const [keys, rule] = await Promise.all([gatewayClient.getA2ATenantKeys(), gatewayClient.getA2ASettings()]);
            setData(keys);
            setSettings(rule);
            setOverlapDays(Math.round(keys.default_overlap_secs / DAY));
        } catch (e) {
            setError(errorMessage(e, 'Failed to load the signing keys'));
        }
    }, [gatewayClient]);

    useEffect(() => {
        runBackground(load().finally(() => setLoading(false)), 'load');
    }, [load]);

    async function rotate() {
        const ok = await confirm({
            title: 'Rotate the signing key',
            message:
                `A new key is published now and signs from ${delayMinutes} minute(s) on. The current key stays ` +
                `published for ${overlapDays} day(s) after that, then retires. Every signed card and catalog ` +
                'entry is re-signed automatically.',
            confirmLabel: 'Rotate',
            variant: 'warning',
        });
        if (!ok) return;
        setBusy(true);
        setNotice(null);
        try {
            const r = await gatewayClient.rotateA2ATenantKey({
                activation_delay_secs: Math.round(delayMinutes * 60),
                overlap_secs: Math.round(overlapDays * DAY),
            });
            setNotice(
                `Key ${r.staged_kid} staged; it signs from ${formatDate(r.activate_at)}. ` +
                    `${r.resigned_cards} card(s) and ${r.resigned_catalog_entries} catalog entr(ies) re-signed.`,
            );
            await load();
        } catch (e) {
            setError(errorMessage(e, 'Rotation failed'));
        } finally {
            setBusy(false);
        }
    }

    async function retire(key: CardSigningKey) {
        const ok = await confirm({
            title: 'Retire the key now',
            message:
                `Key ${key.kid} leaves the JWK Set now and its private half is erased: a partner holding a card ` +
                'signed only with it can no longer verify it. Signed cards are re-signed with the keys that remain.',
            confirmLabel: 'Retire',
            variant: 'danger',
        });
        if (!ok) return;
        setBusy(true);
        setNotice(null);
        try {
            const r = await gatewayClient.retireA2ATenantKey(key.kid);
            setNotice(`Key ${r.kid} retired; ${r.resigned_cards} card(s) re-signed.`);
            await load();
        } catch (e) {
            setError(errorMessage(e, 'Retirement failed'));
        } finally {
            setBusy(false);
        }
    }

    async function setRule(requireSigned: boolean) {
        setBusy(true);
        try {
            setSettings(await gatewayClient.updateA2ASettings(requireSigned));
        } catch (e) {
            setError(errorMessage(e, 'Saving the rule failed'));
        } finally {
            setBusy(false);
        }
    }

    const staged = data?.keys.some(k => k.status === 'staged') ?? false;

    return (
        <div className="p-6 space-y-6">
            <div className="flex items-center justify-between">
                <div className="flex items-center space-x-3">
                    <div className="p-2.5 rounded-xl bg-primary-100">
                        <KeyRound className="w-7 h-7 text-primary-600" />
                    </div>
                    <div>
                        <h1 className="text-2xl font-bold text-default">Card Signing Keys</h1>
                        <p className="text-sm text-muted">
                            The keys that sign this tenant&apos;s Agent Cards and MCP catalog entries.
                        </p>
                    </div>
                </div>
                <button
                    onClick={asyncHandler(load, 'click')}
                    disabled={busy}
                    className="p-2 text-muted hover:text-secondary hover:bg-surface-raised rounded-lg transition-colors disabled:opacity-50"
                    title="Refresh"
                >
                    <RefreshCw className="w-5 h-5" />
                </button>
            </div>

            <InfoBanner title="How the keys work">
                <p>
                    Partners verify a card&apos;s signature with the keys of the JWK Set below (RFC 7517). Private
                    keys are sealed with the installation keyring and never leave the control plane. A rotation
                    publishes the new key before it signs, keeps the previous key published for the overlap, and
                    re-signs every signed card: each card carries one signature per published key, the current
                    key&apos;s first.
                </p>
            </InfoBanner>

            {error && (
                <InfoBanner variant="error" className="mb-0">
                    <p>{error}</p>
                </InfoBanner>
            )}
            {notice && (
                <InfoBanner className="mb-0">
                    <p>{notice}</p>
                </InfoBanner>
            )}

            {loading ? (
                <div className="flex items-center justify-center py-16">
                    <Loader2 className="w-8 h-8 text-primary-600 animate-spin" />
                </div>
            ) : data ? (
                <>
                    <section className="bg-surface border border-default rounded-lg shadow-sm">
                        <div className="px-5 py-3 border-b border-default flex items-center gap-2 text-sm">
                            <Link2 className="w-4 h-4" />
                            <span className="font-medium text-secondary">JWK Set</span>
                            <CopyText value={data.jwks_path} />
                            <span className="text-muted">({data.jwks.keys.length} key(s) published)</span>
                        </div>
                        <table className="w-full text-sm">
                            <thead className={TABLE_THEAD}>
                                <tr>
                                    <th className={TABLE_TH}>Key id</th>
                                    <th className={TABLE_TH}>State</th>
                                    <th className={TABLE_TH}>Created</th>
                                    <th className={TABLE_TH}>Signs from</th>
                                    <th className={TABLE_TH}>Published until</th>
                                    <th className={TABLE_TH} />
                                </tr>
                            </thead>
                            <tbody className={TABLE_TBODY}>
                                {data.keys.map(key => (
                                    <tr key={key.kid} data-testid={`key-${key.kid}`}>
                                        <td className="px-5 py-2 font-mono text-xs break-all">
                                            {key.kid} <span className="text-muted">({key.algorithm})</span>
                                        </td>
                                        <td className="px-5 py-2">
                                            <span className={`px-2 py-0.5 rounded text-xs font-medium ${STATUS_STYLE[key.status]}`}>
                                                {key.status}
                                            </span>
                                        </td>
                                        <td className="px-5 py-2">{formatDate(key.created_at)}</td>
                                        <td className="px-5 py-2">{key.activate_at ? formatDate(key.activate_at) : '—'}</td>
                                        <td className="px-5 py-2">
                                            {key.status === 'retired'
                                                ? `retired ${formatDate(key.retired_at)}`
                                                : key.retire_after
                                                  ? formatDate(key.retire_after)
                                                  : 'open'}
                                        </td>
                                        <td className="px-5 py-2 text-right">
                                            {mayRotate && canRetire(key, data.keys) && (
                                                <button
                                                    onClick={asyncHandler(() => retire(key), 'retire')}
                                                    disabled={busy}
                                                    className="inline-flex items-center gap-1 text-xs text-red-700 hover:underline disabled:opacity-50"
                                                >
                                                    <XCircle className="w-3.5 h-3.5" /> Retire now
                                                </button>
                                            )}
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </section>

                    {mayRotate && (
                        <section className="bg-surface border border-default rounded-lg shadow-sm p-5 space-y-3">
                            <h2 className="text-sm font-semibold text-default">Rotate</h2>
                            <div className="flex flex-wrap items-end gap-4 text-sm">
                                <label className="flex flex-col gap-1">
                                    <span className="text-secondary">Signs after (minutes)</span>
                                    <input
                                        type="number"
                                        min={data.activation_delay_min_secs / 60}
                                        max={data.activation_delay_max_secs / 60}
                                        value={delayMinutes}
                                        onChange={e => setDelayMinutes(Number(e.target.value))}
                                        className="w-32 px-3 py-2 border border-strong rounded-md bg-surface"
                                    />
                                </label>
                                <label className="flex flex-col gap-1">
                                    <span className="text-secondary">Overlap (days)</span>
                                    <input
                                        type="number"
                                        min={0}
                                        max={data.max_overlap_secs / DAY}
                                        value={overlapDays}
                                        onChange={e => setOverlapDays(Number(e.target.value))}
                                        className="w-32 px-3 py-2 border border-strong rounded-md bg-surface"
                                    />
                                </label>
                                <button
                                    onClick={asyncHandler(rotate, 'rotate')}
                                    disabled={busy || staged}
                                    title={staged ? 'A key is staged already; it activates first' : undefined}
                                    className="inline-flex items-center gap-1.5 px-4 py-2 text-sm font-medium text-white bg-primary-500 hover:bg-primary-600 rounded-lg disabled:opacity-50"
                                >
                                    <RotateCw className="w-4 h-4" /> Rotate key
                                </button>
                            </div>
                            <p className="text-xs text-muted">
                                At least {data.activation_delay_min_secs / 60} minutes, so every partner reads the new
                                key before it signs; an overlap of up to {data.max_overlap_secs / DAY} days (0 ends the
                                previous key at the activation).
                            </p>
                        </section>
                    )}

                    <section className="bg-surface border border-default rounded-lg shadow-sm p-5 space-y-2" data-testid="trust-rule">
                        <h2 className="text-sm font-semibold text-default flex items-center gap-2">
                            <ShieldCheck className="w-4 h-4" /> Unsigned cards
                        </h2>
                        <label className="flex items-center gap-2 text-sm text-secondary">
                            <input
                                type="checkbox"
                                checked={settings?.require_signed_cards ?? false}
                                disabled={busy || !maySetRule}
                                onChange={e => runBackground(setRule(e.target.checked), 'set rule')}
                            />
                            Require a verified signature on every card
                        </label>
                        <p className="text-xs text-muted">
                            Off: the gateway publishes and routes to an unsigned card like a signed one; its trust
                            tier is shown, not enforced. On: the gateway neither publishes nor routes to a card
                            without a verified signature (signed with this tenant&apos;s keys, or a partner card whose
                            signature verified). A card&apos;s own rule, on its Signing tab, overrides this one.
                        </p>
                    </section>
                </>
            ) : null}
        </div>
    );
};

export default A2ATenantKeyTab;

const CopyText: React.FC<{ value: string }> = ({ value }) => {
    const [copied, setCopied] = useState(false);
    function copy() {
        navigator.clipboard?.writeText(value).then(
            () => {
                setCopied(true);
                setTimeout(() => setCopied(false), 1500);
            },
            () => {},
        );
    }
    return (
        <span className="inline-flex items-center gap-1">
            <a href={value} target="_blank" rel="noreferrer" className="font-mono text-xs text-primary-700 hover:underline">
                {value}
            </a>
            <button onClick={copy} className="p-1 text-muted hover:text-secondary rounded" title="Copy to clipboard">
                {copied ? <Check className="w-4 h-4 text-green-600" /> : <Copy className="w-4 h-4" />}
            </button>
        </span>
    );
};
