/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The workload issuer part of the identity provider form: the kind, the
 * fields only some kinds have (the SPIFFE trust domain, the AWS server id,
 * the lifetime ceiling), and the trade-offs of every kind.
 */

import React from 'react';
import { AlertCircle, RefreshCw } from 'lucide-react';

import { NOT_A_WORKLOAD_ISSUER, WORKLOAD_KINDS, WORKLOAD_PRESETS, workloadKindOf, type WorkloadKind } from '../../lib/workloadPresets';
import { PresetTradeOffs } from '../identity/IdentityTradeOffs';
import { TextField } from './IdPFormFields';

interface WorkloadPresetFieldsProps {
    /** The kind as the form holds it: '' for none. */
    kind: string;
    spiffeTrustDomain: string;
    maxTokenLifetime: string;
    awsServerId: string;
    errors: Record<string, string>;
    onKindChange: (kind: WorkloadKind | null) => void;
    onChange: (e: React.ChangeEvent<HTMLInputElement>) => void;
    onGenerateServerId: () => void;
    /** Why Generate cannot run yet (the tenant it names is still being read), or null. */
    generateServerIdPending?: string | null;
    /** A note beside the server id: why it may not name the tenant. */
    serverIdNote?: string | null;
    /** The kinds that cannot be chosen here (a stored provider cannot change protocol). */
    disabledKinds: readonly WorkloadKind[];
    /** The kind cannot be changed at all. */
    locked: boolean;
    /** The tenant has an address of its own, and the server id is its host. */
    atOwnAddress?: boolean;
}

const WorkloadPresetFields: React.FC<WorkloadPresetFieldsProps> = ({
    kind,
    spiffeTrustDomain,
    maxTokenLifetime,
    awsServerId,
    errors,
    onKindChange,
    onChange,
    onGenerateServerId,
    generateServerIdPending,
    serverIdNote,
    disabledKinds,
    locked,
    atOwnAddress = false,
}) => {
    const chosen = workloadKindOf({ workload_kind: kind });
    const preset = chosen ? WORKLOAD_PRESETS[chosen] : null;
    return (
        <div className="mb-4 space-y-3" data-testid="idp-workload-preset">
            <div>
                <label htmlFor="idp-workload-kind" className="block text-sm font-medium text-secondary mb-1">
                    Workload issuer
                </label>
                <select
                    id="idp-workload-kind"
                    name="workload_kind"
                    value={kind}
                    disabled={locked}
                    onChange={(e) => onKindChange(workloadKindOf({ workload_kind: e.target.value }))}
                    className="w-full px-3 py-2 border border-strong rounded-md focus:outline-none focus:ring-2 focus:ring-blue-500 disabled:opacity-60"
                >
                    <option value="">{NOT_A_WORKLOAD_ISSUER}</option>
                    {WORKLOAD_KINDS.map((k) => (
                        <option key={k} value={k} disabled={disabledKinds.includes(k)}>
                            {WORKLOAD_PRESETS[k].label}
                        </option>
                    ))}
                </select>
                <p className="text-xs text-muted mt-1">
                    Agents authenticate with a provider only when it is a workload issuer of a kind. A provider for single sign-on or MCP OAuth is not one.
                </p>
            </div>

            {preset?.needsTrustDomain && (
                <TextField
                    label="SPIFFE trust domain"
                    name="spiffe_trust_domain"
                    value={spiffeTrustDomain}
                    onChange={onChange}
                    errors={errors}
                    required
                    placeholder="example.org"
                    helpText="Every agent subject of this provider is a SPIFFE ID in this trust domain."
                />
            )}

            {preset?.needsServerId && (
                <div>
                    <label htmlFor="idp-aws-server-id" className="block text-sm font-medium text-secondary mb-1">
                        Server id <span className="text-red-500">*</span>
                    </label>
                    <div className="flex items-center gap-2">
                        <input
                            id="idp-aws-server-id"
                            name="aws_server_id"
                            value={awsServerId}
                            onChange={onChange}
                            className={`w-full px-3 py-2 border rounded-md font-mono text-sm focus:outline-none focus:ring-2 focus:ring-blue-500 ${errors.aws_server_id ? 'border-red-500' : 'border-strong'}`}
                        />
                        {!atOwnAddress && (
                        <button
                            type="button"
                            onClick={onGenerateServerId}
                            disabled={!!generateServerIdPending}
                            title={generateServerIdPending ?? undefined}
                            className="px-3 py-2 text-sm border border-strong rounded-md text-secondary hover:bg-surface-alt flex items-center gap-1 whitespace-nowrap disabled:opacity-50"
                        >
                            <RefreshCw className="w-3.5 h-3.5" /> Generate
                        </button>
                        )}
                    </div>
                    <p className="text-xs text-muted mt-1">
                        Agents sign it into their request as the X-Brutor-Server-Id header, so a request signed for another server is refused.
                        {atOwnAddress && ' It is the host of your own gateway. Leave it empty and it is filled in; no other value is accepted.'}
                    </p>
                    {serverIdNote && !atOwnAddress && <p className="text-xs text-amber-700 mt-1" data-testid="idp-server-id-note">{serverIdNote}</p>}
                    {errors.aws_server_id && (
                        <div className="flex items-center gap-1 mt-1 text-red-500 text-sm">
                            <AlertCircle size={14} />
                            <span>{errors.aws_server_id}</span>
                        </div>
                    )}
                </div>
            )}

            {preset && preset.lifetimeMax !== null && (
                <TextField
                    label="Longest token lifetime (seconds)"
                    name="max_token_lifetime_s"
                    type="number"
                    value={maxTokenLifetime}
                    onChange={onChange}
                    errors={errors}
                    placeholder={String(preset.lifetimeMax)}
                    helpText={`A token whose lifetime (exp − iat) is longer is refused. 60 to ${preset.lifetimeMax}; empty for the default of 3600.`}
                />
            )}

            <PresetTradeOffs selected={chosen} />
        </div>
    );
};

export default WorkloadPresetFields;
