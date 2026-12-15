/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings → Tenant → Workload Identity: network-bound keys accepted in
 * production.
 *
 * Off by default. While it is on, an AI System in production that is not
 * high risk is served at `bound_key` instead of workload identity, without a
 * gate exception of its own. That weakens attribution, and the panel says so
 * where it is turned on: a network-bound key proves the network, not the
 * workload. Turning it on asks for a confirmation that repeats the risk. The
 * Control Plane records who turned it on and when, and the gate stores the
 * setting as evidence of every move it allows.
 *
 * Writing it needs `identity_policy:manage` on top of the permission the
 * tenant update needs. It is saved alone, as its own field of the tenant
 * update.
 */

import React, { useMemo, useState } from 'react';
import { AlertCircle, ExternalLink, Loader2, ShieldAlert } from 'lucide-react';

import { useAuth } from '../../hooks/useAuth';
import { asyncHandler } from '../../lib/asyncSafe';
import { errorMessage } from '../../lib/narrow';
import { refusalMessage } from '../../lib/serverRefusal';
import {
    BOUND_KEY_MIN_PREFIX,
    IDENTITY_POLICY_MANAGE,
    NETWORK_BOUND_GUARDRAILS,
    NETWORK_BOUND_PREFIX_RANGE,
    NETWORK_BOUND_RISK,
    networkBoundSettingOf,
    validateNetworkBoundSetting,
    type NetworkBoundSetting,
} from '../../lib/identityPolicy';

/** The docs page on bound keys and this setting. */
export const BOUND_KEYS_URL = 'https://docs.brutor.ai/build-demo-system-agent/identity/bound-keys/';

interface Props {
    /** The tenant record as the Control Plane answered it. */
    tenant: unknown;
    /** The setting the tenant now holds, after it was changed. */
    onSaved?: (value: NetworkBoundSetting | null) => void;
}

type Stored = { value: NetworkBoundSetting | null; error: null } | { value: null; error: string };

function readStored(tenant: unknown): Stored {
    try {
        return { value: networkBoundSettingOf(tenant), error: null };
    } catch (err) {
        return { value: null, error: errorMessage(err, 'The setting for network-bound keys in production could not be read.') };
    }
}

/** The message of a coded refusal, or the error's own. */
function refusalText(err: unknown): string {
    return refusalMessage(err, 'The setting was not saved');
}

const TenantNetworkBoundKeysPanel: React.FC<Props> = ({ tenant, onSaved }) => {
    const { gatewayClient, hasPermission } = useAuth();
    const canManage = hasPermission(IDENTITY_POLICY_MANAGE);

    const initial = useMemo(() => readStored(tenant), [tenant]);
    const [stored, setStored] = useState<NetworkBoundSetting | null>(initial.value);
    const [readError, setReadError] = useState<string | null>(initial.error);
    const [ipv4, setIpv4] = useState(String(initial.value?.min_ipv4_prefix_length ?? BOUND_KEY_MIN_PREFIX.ipv4));
    const [ipv6, setIpv6] = useState(String(initial.value?.min_ipv6_prefix_length ?? BOUND_KEY_MIN_PREFIX.ipv6));
    const [confirming, setConfirming] = useState(false);
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState<string | null>(null);

    const lengths = { min_ipv4_prefix_length: Number(ipv4), min_ipv6_prefix_length: Number(ipv6) };
    const lengthsValid = ipv4.trim() !== '' && ipv6.trim() !== '' && validateNetworkBoundSetting(lengths).valid;

    const write = async (value: typeof lengths | null) => {
        setSaving(true);
        setError(null);
        try {
            const now = await gatewayClient.updateTenantNetworkBoundKeys(value);
            setStored(now);
            setReadError(null);
            setConfirming(false);
            setIpv4(String(now?.min_ipv4_prefix_length ?? BOUND_KEY_MIN_PREFIX.ipv4));
            setIpv6(String(now?.min_ipv6_prefix_length ?? BOUND_KEY_MIN_PREFIX.ipv6));
            onSaved?.(now);
        } catch (err) {
            setConfirming(false);
            setError(refusalText(err));
        } finally {
            setSaving(false);
        }
    };

    const lengthInput = (id: string, label: string, value: string, set: (v: string) => void, range: { min: number; max: number }) => (
        <div>
            <label htmlFor={id} className="block text-xs font-medium text-secondary mb-1">
                {label}
            </label>
            <span className="text-sm text-muted">/</span>
            <input
                id={id}
                type="number"
                min={range.min}
                max={range.max}
                value={value}
                onChange={(e) => set(e.target.value)}
                className="w-20 px-2 py-1 text-sm border border-strong rounded"
            />
        </div>
    );

    return (
        <section className="space-y-4 max-w-3xl border-t border-default pt-4" data-testid="network-bound-keys">
            <h3 className="text-sm font-semibold text-default">Network-bound keys accepted in production</h3>

            <p className="text-sm text-secondary" data-testid="network-bound-state">
                {readError
                    ? 'Unknown: the stored setting could not be read.'
                    : stored
                      ? `On since ${stored.enabled_at ? new Date(stored.enabled_at).toLocaleString() : 'an unknown time'}${stored.enabled_by ? ` by ${stored.enabled_by}` : ''}: ` +
                        `each production bound key's networks at least /${stored.min_ipv4_prefix_length} (IPv4) and /${stored.min_ipv6_prefix_length} (IPv6).`
                      : 'Off: an AI System in production requires workload identity, unless it is granted a gate exception.'}
            </p>

            <p className="text-xs text-secondary">
                While this is on, an AI System in production that is not high risk is served at level bound_key instead of workload: its API keys
                bound to allowed networks, with an expiry, meet its floor without an exception of its own. The gate records this setting as evidence.
            </p>

            <div className="flex items-start gap-2 p-3 border border-amber-300 rounded-lg bg-surface-alt text-sm text-amber-900" data-testid="network-bound-risk">
                <ShieldAlert className="w-4 h-4 mt-0.5 shrink-0" />
                <span>
                    <strong>What this weakens.</strong> {NETWORK_BOUND_RISK}
                </span>
            </div>

            <div className="text-xs text-secondary">
                <p className="font-medium text-default mb-1">Guardrails that hold while it is on</p>
                <ol className="list-decimal ml-5 space-y-0.5" data-testid="network-bound-guardrails">
                    {NETWORK_BOUND_GUARDRAILS.map((guardrail) => (
                        <li key={guardrail}>{guardrail}</li>
                    ))}
                </ol>
                <a href={BOUND_KEYS_URL} target="_blank" rel="noopener noreferrer" className="mt-2 inline-flex items-center gap-1 text-primary-600 hover:underline">
                    Bound keys and this setting <ExternalLink className="w-3 h-3" />
                </a>
            </div>

            {(readError ?? error) && (
                <div className="flex items-start gap-2 p-3 border border-default rounded-lg bg-surface-alt text-sm text-red-700" data-testid="network-bound-error">
                    <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
                    <span>{readError ?? error}</span>
                </div>
            )}

            {!canManage ? (
                <p className="text-xs text-muted" data-testid="network-bound-no-manage">
                    Changing this setting needs the <code>{IDENTITY_POLICY_MANAGE}</code> permission.
                </p>
            ) : (
                <div className="space-y-3">
                    <div className="flex items-end gap-4">
                        {lengthInput('network-bound-ipv4', 'Narrowest IPv4 network', ipv4, setIpv4, NETWORK_BOUND_PREFIX_RANGE.ipv4)}
                        {lengthInput('network-bound-ipv6', 'Narrowest IPv6 network', ipv6, setIpv6, NETWORK_BOUND_PREFIX_RANGE.ipv6)}
                    </div>
                    {!lengthsValid && (
                        <p className="text-xs text-red-700" data-testid="network-bound-lengths-problem">
                            Whole numbers from IPv4 /{NETWORK_BOUND_PREFIX_RANGE.ipv4.min} to /{NETWORK_BOUND_PREFIX_RANGE.ipv4.max} and IPv6 /
                            {NETWORK_BOUND_PREFIX_RANGE.ipv6.min} to /{NETWORK_BOUND_PREFIX_RANGE.ipv6.max}: the setting may only be tighter than the defaults.
                        </p>
                    )}
                    <div className="flex items-center gap-2">
                        {stored || readError ? (
                            <>
                                {stored && (
                                    <button
                                        type="button"
                                        disabled={saving || !lengthsValid}
                                        onClick={asyncHandler(() => write(lengths), 'save network-bound key lengths')}
                                        className="px-3 py-1.5 text-sm bg-primary-600 hover:bg-primary-700 text-white rounded-lg disabled:opacity-50"
                                    >
                                        Save lengths
                                    </button>
                                )}
                                <button
                                    type="button"
                                    disabled={saving}
                                    onClick={asyncHandler(() => write(null), 'turn off network-bound keys in production')}
                                    className="px-3 py-1.5 text-sm border border-strong rounded-lg text-secondary hover:bg-surface-alt disabled:opacity-50"
                                >
                                    Turn off
                                </button>
                            </>
                        ) : (
                            <button
                                type="button"
                                disabled={saving || !lengthsValid}
                                onClick={() => setConfirming(true)}
                                className="px-3 py-1.5 text-sm border border-amber-400 rounded-lg text-amber-900 hover:bg-surface-alt disabled:opacity-50"
                            >
                                Turn on…
                            </button>
                        )}
                    </div>
                </div>
            )}

            {confirming && (
                <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-[60]" role="dialog" aria-label="Accept network-bound keys in production">
                    <div className="bg-surface rounded-lg shadow-xl max-w-lg w-full mx-4 p-6 space-y-4">
                        <h3 className="text-lg font-semibold text-default">Accept network-bound keys in production?</h3>
                        <p className="text-sm text-amber-900">{NETWORK_BOUND_RISK}</p>
                        <p className="text-sm text-secondary">
                            Every AI System in production that is not high risk will accept bound keys with networks at least /{lengths.min_ipv4_prefix_length}{' '}
                            (IPv4) and /{lengths.min_ipv6_prefix_length} (IPv6). Your name and the time are recorded, and the gate keeps the setting as evidence.
                        </p>
                        <div className="flex justify-end gap-2">
                            <button type="button" onClick={() => setConfirming(false)} className="px-4 py-2 border border-strong text-secondary rounded-lg text-sm">
                                Cancel
                            </button>
                            <button
                                type="button"
                                disabled={saving}
                                onClick={asyncHandler(() => write(lengths), 'turn on network-bound keys in production')}
                                className="px-4 py-2 bg-amber-600 text-white rounded-lg text-sm disabled:opacity-50 flex items-center gap-1.5"
                            >
                                {saving && <Loader2 className="w-4 h-4 animate-spin" />}
                                Turn on
                            </button>
                        </div>
                    </div>
                </div>
            )}
        </section>
    );
};

export default TenantNetworkBoundKeysPanel;
