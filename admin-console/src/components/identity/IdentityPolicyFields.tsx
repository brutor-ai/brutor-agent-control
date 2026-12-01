/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The eight fields of an identity policy, as a form: a group's own policy
 * (Governance → Identity) and the tenant identity default edit the same
 * fields. Each field shows the problem `fieldError` names for it.
 *
 * The network classes API keys are refused from are off (none chosen) by
 * default. Choosing `cloud` or `other`, which only the cloud IP ranges tell
 * apart, states that the rule fails closed while the ranges are not usable
 * (`rangesUsable`, from the network classification status).
 *
 * The minimum credential level offers what the Control Plane accepts under
 * `floor` (`levelsToOffer`): the group's inherited floor as the server
 * answered it, or null for the tenant default. Choosing `bound_key` shows
 * what it weakens and the guardrails that hold, in the words of the tenant
 * setting for network-bound keys.
 */

import React from 'react';
import { AlertTriangle, ShieldAlert } from 'lucide-react';

import {
    ASSURANCE_LEVELS,
    KEY_REFUSED_CLASSES_MEANING,
    KEY_TTL_RANGE,
    LEVEL_LABELS,
    NETWORK_CLASSES,
    NETWORK_CLASS_LABELS,
    NETWORK_FINDINGS_WORKLOAD_MEANING,
    RANGE_DEPENDENT_CLASSES,
    RANGES_NOT_USABLE_WARNING,
    RANGES_UNKNOWN_WARNING,
    NETWORK_BOUND_GUARDRAILS,
    NETWORK_BOUND_RISK,
    TOKEN_LIFETIME_RANGE,
    levelsToOffer,
    type AssuranceLevel,
    type PolicyField,
} from '../../lib/identityPolicy';
import type { Issuer, PolicyDraft } from './policyDraft';
import { LevelTradeOffs } from './IdentityTradeOffs';

export const PolicyFieldRow: React.FC<{
    label: string;
    /** The test id of the field's problem line. */
    field: string;
    htmlFor?: string;
    error: string | null;
    children: React.ReactNode;
}> = ({ label, field, htmlFor, error, children }) => (
    <div className="space-y-1">
        <label htmlFor={htmlFor} className="block text-xs font-medium text-secondary">
            {label}
        </label>
        {children}
        {error && (
            <p className="text-xs text-red-700" data-testid={`field-error-${field}`}>
                {error}
            </p>
        )}
    </div>
);

interface Props {
    draft: PolicyDraft;
    onChange: (change: Partial<PolicyDraft>) => void;
    fieldError: (field: PolicyField) => string | null;
    /** The tenant's OIDC identity providers. */
    issuers: readonly Issuer[];
    /** Why the identity providers could not be read, if they could not. */
    issuersError?: string | null;
    /** Prefix of the inputs' ids, unique on the page. */
    idPrefix: string;
    /** The lowest level the Control Plane accepts here: the group's inherited floor; null for the tenant default. */
    floor: AssuranceLevel | null;
    /**
     * Whether the gateway can tell cloud from other public networks now
     * (`key_rule.ranges_usable`); null when the status could not be read.
     */
    rangesUsable?: boolean | null;
}

/** The warning beside a refused-classes rule naming cloud or other, unless the ranges are known to be usable. */
export const RangeDependentWarning: React.FC<{ classes: readonly string[]; rangesUsable: boolean | null }> = ({ classes, rangesUsable }) => {
    const named = RANGE_DEPENDENT_CLASSES.filter((cls) => classes.includes(cls));
    if (named.length === 0 || rangesUsable === true) return null;
    return (
        <p className="mt-2 p-2 border border-amber-300 rounded bg-surface-alt text-xs text-amber-900 flex items-start gap-2" role="alert" data-testid="refused-classes-ranges-warning">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>
                {rangesUsable === false ? RANGES_NOT_USABLE_WARNING : RANGES_UNKNOWN_WARNING}
            </span>
        </p>
    );
};

/** What a policy at bound_key weakens, and the guardrails that hold. */
export const BoundKeyTradeOff: React.FC = () => (
    <div className="mt-2 p-3 border border-amber-300 rounded-lg bg-surface-alt text-xs text-amber-900 space-y-1" data-testid="bound-key-trade-off">
        <p className="flex items-start gap-2">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>
                <strong>What bound key weakens.</strong> {NETWORK_BOUND_RISK}
            </span>
        </p>
        <p className="font-medium">Guardrails that hold</p>
        <ol className="list-decimal ml-5 space-y-0.5">
            {NETWORK_BOUND_GUARDRAILS.map((guardrail) => (
                <li key={guardrail}>{guardrail}</li>
            ))}
        </ol>
    </div>
);

const IdentityPolicyFields: React.FC<Props> = ({ draft, onChange, fieldError, issuers, issuersError = null, idPrefix, floor, rangesUsable = null }) => {
    // An issuer the policy names that is not in the list (deleted, or not readable) is still shown, so it can be removed.
    const listed = [
        ...issuers,
        ...(draft.allowed_issuers ?? []).filter((id) => !issuers.some((i) => i.id === id)).map((id) => ({ id, name: id })),
    ];
    return (
        <>
            <PolicyFieldRow label="Mode" htmlFor={`${idPrefix}-mode`} error={fieldError('mode')} field="mode">
                <select
                    id={`${idPrefix}-mode`}
                    value={draft.mode}
                    onChange={(e) => onChange({ mode: e.target.value === 'enforce' ? 'enforce' : 'audit' })}
                    className="px-2 py-1 text-sm border border-strong rounded"
                >
                    <option value="audit">audit: serve, record below policy</option>
                    <option value="enforce">enforce: refuse below policy</option>
                </select>
            </PolicyFieldRow>

            <PolicyFieldRow label="Minimum credential level" htmlFor={`${idPrefix}-level`} error={fieldError('min_assurance')} field="min_assurance">
                <select
                    id={`${idPrefix}-level`}
                    value={draft.min_assurance}
                    onChange={(e) => {
                        const level = ASSURANCE_LEVELS.find((l) => l === e.target.value);
                        if (level) onChange({ min_assurance: level });
                    }}
                    className="px-2 py-1 text-sm border border-strong rounded"
                >
                    {levelsToOffer(floor, draft.min_assurance).map((level) => (
                        <option key={level} value={level}>
                            {LEVEL_LABELS[level]}
                        </option>
                    ))}
                </select>
                {draft.min_assurance === 'bound_key' && <BoundKeyTradeOff />}
                <div className="mt-2">
                    <LevelTradeOffs selected={draft.min_assurance} floor={floor} />
                </div>
            </PolicyFieldRow>

            <PolicyFieldRow label="Personal API keys" htmlFor={`${idPrefix}-user-keys`} error={fieldError('allow_user_keys')} field="allow_user_keys">
                <label className="flex items-center gap-2 text-sm text-secondary">
                    <input
                        id={`${idPrefix}-user-keys`}
                        type="checkbox"
                        checked={draft.allow_user_keys}
                        onChange={(e) => onChange({ allow_user_keys: e.target.checked })}
                    />
                    Accept personal API keys
                </label>
            </PolicyFieldRow>

            <PolicyFieldRow label="Identity providers" error={fieldError('allowed_issuers')} field="allowed_issuers">
                <label className="flex items-center gap-2 text-sm text-secondary">
                    <input
                        type="checkbox"
                        checked={draft.allowed_issuers === null}
                        onChange={(e) => onChange({ allowed_issuers: e.target.checked ? null : [] })}
                    />
                    Any identity provider
                </label>
                {draft.allowed_issuers !== null && (
                    <div className="mt-1 ml-5 space-y-1">
                        {listed.map((issuer) => (
                            <label key={issuer.id} className="flex items-center gap-2 text-sm text-secondary">
                                <input
                                    type="checkbox"
                                    aria-label={issuer.name}
                                    checked={draft.allowed_issuers?.includes(issuer.id) ?? false}
                                    onChange={(e) => {
                                        const current = draft.allowed_issuers ?? [];
                                        onChange({
                                            allowed_issuers: e.target.checked ? [...current, issuer.id] : current.filter((id) => id !== issuer.id),
                                        });
                                    }}
                                />
                                {issuer.name}
                            </label>
                        ))}
                        {issuersError && (
                            <p className="text-xs text-red-700" data-testid="issuers-error">
                                {issuersError}
                            </p>
                        )}
                        {listed.length === 0 && !issuersError && <p className="text-xs text-muted">This tenant has no OIDC identity provider.</p>}
                    </div>
                )}
            </PolicyFieldRow>

            <PolicyFieldRow label="Longest workload token" htmlFor={`${idPrefix}-lifetime`} error={fieldError('max_token_lifetime_s')} field="max_token_lifetime_s">
                <input
                    id={`${idPrefix}-lifetime`}
                    type="number"
                    min={TOKEN_LIFETIME_RANGE.min}
                    max={TOKEN_LIFETIME_RANGE.max}
                    value={draft.max_token_lifetime_s}
                    onChange={(e) => onChange({ max_token_lifetime_s: e.target.value })}
                    className="w-32 px-2 py-1 text-sm border border-strong rounded"
                />
                <span className="ml-2 text-xs text-muted">seconds</span>
            </PolicyFieldRow>

            <PolicyFieldRow label="Longest API key lifetime" htmlFor={`${idPrefix}-key-ttl`} error={fieldError('max_key_ttl_days')} field="max_key_ttl_days">
                <input
                    id={`${idPrefix}-key-ttl`}
                    type="number"
                    min={KEY_TTL_RANGE.min}
                    max={KEY_TTL_RANGE.max}
                    value={draft.max_key_ttl_days}
                    placeholder="no ceiling"
                    onChange={(e) => onChange({ max_key_ttl_days: e.target.value })}
                    className="w-32 px-2 py-1 text-sm border border-strong rounded"
                />
                <span className="ml-2 text-xs text-muted">days</span>
            </PolicyFieldRow>

            <PolicyFieldRow
                label="Network findings for workload credentials"
                htmlFor={`${idPrefix}-include-workload`}
                error={fieldError('network_findings_include_workload')}
                field="network_findings_include_workload"
            >
                <label className="flex items-center gap-2 text-sm text-secondary">
                    <input
                        id={`${idPrefix}-include-workload`}
                        type="checkbox"
                        checked={draft.network_findings_include_workload}
                        onChange={(e) => onChange({ network_findings_include_workload: e.target.checked })}
                    />
                    Include workload credentials
                </label>
                <p className="text-xs text-muted" data-testid="include-workload-meaning">
                    {NETWORK_FINDINGS_WORKLOAD_MEANING}
                </p>
            </PolicyFieldRow>

            <PolicyFieldRow label="Networks API keys are refused from" error={fieldError('key_refused_network_classes')} field="key_refused_network_classes">
                <p className="text-xs text-muted" data-testid="refused-classes-meaning">
                    {KEY_REFUSED_CLASSES_MEANING}
                </p>
                <div className="mt-1 grid grid-cols-2 gap-1" role="group" aria-label="Network classes API keys are refused from">
                    {NETWORK_CLASSES.map((cls) => (
                        <label key={cls} className="flex items-center gap-2 text-sm text-secondary">
                            <input
                                type="checkbox"
                                aria-label={NETWORK_CLASS_LABELS[cls]}
                                checked={draft.key_refused_network_classes.includes(cls)}
                                onChange={(e) =>
                                    onChange({
                                        key_refused_network_classes: e.target.checked
                                            ? [...draft.key_refused_network_classes.filter((c) => c !== cls), cls]
                                            : draft.key_refused_network_classes.filter((c) => c !== cls),
                                    })
                                }
                            />
                            {NETWORK_CLASS_LABELS[cls]} <code className="text-xs text-muted">{cls}</code>
                        </label>
                    ))}
                </div>
                <RangeDependentWarning classes={draft.key_refused_network_classes} rangesUsable={rangesUsable} />
            </PolicyFieldRow>
        </>
    );
};

export default IdentityPolicyFields;
