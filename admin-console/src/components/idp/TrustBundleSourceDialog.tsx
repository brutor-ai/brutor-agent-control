/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Add or change one trust bundle source of a SPIFFE identity provider.
 *
 * - `https_web`: a SPIFFE bundle endpoint verified by WebPKI (the URL).
 * - `https_spiffe`: an endpoint verified by its own X.509-SVID (the URL and
 *   the SPIFFE ID it must present). In the provider's own trust domain it
 *   needs a bootstrap PEM until its first bundle; in another trust domain
 *   that domain's provider verifies it, and a bootstrap PEM is refused (the
 *   field is not shown, the reason is).
 * - `pem`: the authorities as PEM, never refreshed.
 *
 * A stored PEM is never answered (only its authorities): on a stored source
 * the PEM fields replace it when filled and keep it when left empty. A
 * source's kind does not change. The Control Plane's refusal is shown at the
 * field it names. PEM fields are not autofilled, remembered or
 * spell-checked; a private key is refused before anything is sent.
 */

import React, { useState } from 'react';
import { Loader2 } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import { asyncHandler } from '../../lib/asyncSafe';
import { refusalMessage, serverRefusal } from '../../lib/serverRefusal';
import type { ApiRequestBody } from '../../lib/api/controlPlaneTypes';
import {
    BOOTSTRAP_FORBIDDEN_REASON,
    BOOTSTRAP_REQUIRED_REASON,
    SOURCE_KINDS,
    SOURCE_KIND_HINTS,
    SOURCE_KIND_LABELS,
    bootstrapRule,
    refusalField,
    trustBundleRefusalSentence,
    type Authority,
    type TrustBundleSource,
    type TrustBundleSourceKind,
} from '../../lib/trustBundles';
import AccessibleDialog, { BUTTON_PRIMARY, BUTTON_SECONDARY, FIELD } from './AccessibleDialog';

interface Props {
    idpId: string;
    /** The provider's trust domain: decides the bootstrap PEM rule. */
    trustDomain: string | null;
    /** The stored source to change; null adds one. */
    source: TrustBundleSource | null;
    onClose: () => void;
    onSaved: () => void;
}

const URL_SHAPE = /^https:\/\/[^\s?#@]+$/;

/** What is wrong with a PEM before it is sent, or null. */
function pemProblem(pem: string, what: string): string | null {
    if (pem.includes('PRIVATE KEY')) return `The ${what} holds a private key. Never paste a private key: only the authorities’ certificates.`;
    if (!pem.includes('-----BEGIN CERTIFICATE-----')) return `The ${what} must hold at least one CERTIFICATE block.`;
    return null;
}

export const AuthorityList: React.FC<{ authorities: readonly Authority[]; testId?: string }> = ({ authorities, testId }) => (
    <ul className="space-y-0.5 text-xs" data-testid={testId}>
        {authorities.map((a) => (
            <li key={a.sha256} className="text-secondary">
                <span className="text-default">{a.subject || '(no subject)'}</span> · <code className="font-mono break-all">{a.sha256}</code>
                {a.not_after && <> · until {a.not_after}</>}
            </li>
        ))}
    </ul>
);

const PEM_INPUT_PROPS = { autoComplete: 'off', spellCheck: false, autoCorrect: 'off', autoCapitalize: 'off', rows: 5 } as const;

const TrustBundleSourceDialog: React.FC<Props> = ({ idpId, trustDomain, source, onClose, onSaved }) => {
    const { gatewayClient } = useGateway();
    const isEdit = source !== null;
    const [kind, setKind] = useState<TrustBundleSourceKind>(source?.kind ?? 'https_spiffe');
    const [label, setLabel] = useState(source?.label ?? '');
    const [url, setUrl] = useState(source?.url ?? '');
    const [endpointId, setEndpointId] = useState(source?.endpoint_spiffe_id ?? '');
    const [bootstrap, setBootstrap] = useState('');
    const [pem, setPem] = useState('');
    const [saving, setSaving] = useState(false);
    const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
    const [failure, setFailure] = useState<string | null>(null);

    const rule = kind === 'https_spiffe' ? bootstrapRule(endpointId, trustDomain) : null;
    const hasStoredBootstrap = (source?.bootstrap_summary?.length ?? 0) > 0;

    const problem = ((): string | null => {
        const trimmed = label.trim();
        if (trimmed.length === 0 || trimmed.length > 100) return 'The label is 1 to 100 characters.';
        if (kind !== 'pem' && !URL_SHAPE.test(url.trim())) return 'The URL must be an https URL without a query, a fragment or a user part.';
        if (kind === 'https_spiffe' && rule?.kind === 'unknown') return 'The endpoint SPIFFE ID must be a SPIFFE ID with a path, such as spiffe://example.org/spire/server.';
        if (rule?.kind === 'required') {
            if (bootstrap.trim()) return pemProblem(bootstrap, 'bootstrap PEM');
            if (!hasStoredBootstrap) return BOOTSTRAP_REQUIRED_REASON;
        }
        if (kind === 'pem') {
            if (pem.trim()) return pemProblem(pem, 'PEM');
            if (!isEdit) return 'Paste the trust domain’s authorities as PEM.';
        }
        return null;
    })();

    const createBody = (): ApiRequestBody<'/v1/admin/idps/{idp_id}/trust-bundle-sources', 'post'> => ({
        kind,
        label: label.trim(),
        ...(kind !== 'pem' ? { url: url.trim() } : {}),
        ...(kind === 'https_spiffe' ? { endpoint_spiffe_id: endpointId.trim() } : {}),
        ...(rule?.kind === 'required' && bootstrap.trim() ? { bootstrap_pem: bootstrap.trim() } : {}),
        ...(kind === 'pem' ? { pem: pem.trim() } : {}),
    });

    const updateBody = (stored: TrustBundleSource): ApiRequestBody<'/v1/admin/idps/{idp_id}/trust-bundle-sources/{source_id}', 'patch'> => ({
        ...(label.trim() !== stored.label ? { label: label.trim() } : {}),
        ...(kind !== 'pem' && url.trim() !== (stored.url ?? '') ? { url: url.trim() } : {}),
        ...(kind === 'https_spiffe' && endpointId.trim() !== (stored.endpoint_spiffe_id ?? '') ? { endpoint_spiffe_id: endpointId.trim() } : {}),
        ...(rule?.kind === 'required' && bootstrap.trim() ? { bootstrap_pem: bootstrap.trim() } : {}),
        // Moved to another trust domain: its stored bootstrap is no longer taken.
        ...(rule?.kind === 'forbidden' && hasStoredBootstrap ? { bootstrap_pem: null } : {}),
        ...(kind === 'pem' && pem.trim() ? { pem: pem.trim() } : {}),
    });

    const save = async () => {
        if (!gatewayClient || problem) return;
        setSaving(true);
        setFailure(null);
        setFieldErrors({});
        try {
            if (source) {
                const changes = updateBody(source);
                if (Object.keys(changes).length > 0) await gatewayClient.updateTrustBundleSource(idpId, source.id, changes);
            } else {
                await gatewayClient.createTrustBundleSource(idpId, createBody());
            }
            setBootstrap('');
            setPem('');
            onSaved();
        } catch (error) {
            const refusal = serverRefusal(error);
            const sentence = refusal ? trustBundleRefusalSentence(refusal) : refusalMessage(error, 'The source was not saved.');
            const field = refusalField(refusal);
            if (field && ['label', 'url', 'endpoint_spiffe_id', 'bootstrap_pem', 'pem'].includes(field)) setFieldErrors({ [field]: sentence });
            else setFailure(sentence);
        } finally {
            setSaving(false);
        }
    };

    const fieldError = (field: string) =>
        fieldErrors[field] ? (
            <p className="mt-1 text-xs text-red-700" data-testid={`source-field-error-${field}`} role="alert">
                {fieldErrors[field]}
            </p>
        ) : null;

    return (
        <AccessibleDialog
            title={isEdit ? `Edit the source ${source.label}` : 'Add a trust bundle source'}
            description={trustDomain ? `Trust domain ${trustDomain}` : undefined}
            onClose={onClose}
            busy={saving}
            size="lg"
            testId="trust-source-dialog"
            footer={
                <>
                    <button type="button" onClick={onClose} disabled={saving} className={BUTTON_SECONDARY}>
                        Cancel
                    </button>
                    <button type="button" onClick={asyncHandler(save, 'save trust bundle source')} disabled={saving || problem !== null} className={BUTTON_PRIMARY}>
                        {saving && <Loader2 className="h-4 w-4 animate-spin" />}
                        {isEdit ? 'Save source' : 'Add source'}
                    </button>
                </>
            }
        >
            {isEdit ? (
                <p className="text-sm text-secondary">
                    Kind: <span className="text-default">{SOURCE_KIND_LABELS[kind]}</span> (a source’s kind does not change: remove it and add another).
                </p>
            ) : (
                <fieldset className="space-y-2">
                    <legend className="mb-1 text-sm font-medium text-secondary">Kind</legend>
                    {SOURCE_KINDS.map((k) => (
                        <label key={k} className="flex items-start gap-2 text-sm">
                            <input type="radio" name="trust-source-kind" value={k} checked={kind === k} onChange={() => setKind(k)} className="mt-1" />
                            <span>
                                <span className="text-default">{SOURCE_KIND_LABELS[k]}</span>
                                <span className="block text-xs text-muted">{SOURCE_KIND_HINTS[k]}</span>
                            </span>
                        </label>
                    ))}
                </fieldset>
            )}

            <div>
                <label htmlFor="trust-source-label" className="mb-1 block text-sm font-medium text-secondary">
                    Label
                </label>
                <input id="trust-source-label" value={label} onChange={(e) => setLabel(e.target.value)} maxLength={100} className={FIELD} placeholder="SPIRE server" />
                {fieldError('label')}
            </div>

            {kind !== 'pem' && (
                <div>
                    <label htmlFor="trust-source-url" className="mb-1 block text-sm font-medium text-secondary">
                        URL
                    </label>
                    <input id="trust-source-url" value={url} onChange={(e) => setUrl(e.target.value)} className={`${FIELD} font-mono`} placeholder="https://spire-server:8443" autoComplete="off" />
                    <p className="mt-1 text-xs text-muted">Fetched by the gateway through its outbound policy (the host must be allowed), 10 s timeout, no redirects, at most 1 MiB.</p>
                    {fieldError('url')}
                </div>
            )}

            {kind === 'https_spiffe' && (
                <div>
                    <label htmlFor="trust-source-endpoint" className="mb-1 block text-sm font-medium text-secondary">
                        Endpoint SPIFFE ID
                    </label>
                    <input
                        id="trust-source-endpoint"
                        value={endpointId}
                        onChange={(e) => setEndpointId(e.target.value)}
                        className={`${FIELD} font-mono`}
                        placeholder={trustDomain ? `spiffe://${trustDomain}/spire/server` : 'spiffe://example.org/spire/server'}
                        autoComplete="off"
                    />
                    <p className="mt-1 text-xs text-muted">The endpoint’s certificate must name exactly this SPIFFE ID; no host name is checked.</p>
                    {fieldError('endpoint_spiffe_id')}
                    {rule && rule.kind !== 'unknown' && (
                        <p className="mt-2 text-xs text-secondary" data-testid="bootstrap-rule">
                            {rule.kind === 'required' ? BOOTSTRAP_REQUIRED_REASON : BOOTSTRAP_FORBIDDEN_REASON(rule.trustDomain)}
                        </p>
                    )}
                </div>
            )}

            {rule?.kind === 'required' && (
                <div>
                    {hasStoredBootstrap && source?.bootstrap_summary && (
                        <div className="mb-2">
                            <p className="text-xs text-muted">Stored bootstrap authorities (the PEM itself is never shown):</p>
                            <AuthorityList authorities={source.bootstrap_summary} testId="bootstrap-summary" />
                        </div>
                    )}
                    <label htmlFor="trust-source-bootstrap" className="mb-1 block text-sm font-medium text-secondary">
                        Bootstrap PEM{hasStoredBootstrap ? ' (leave empty to keep the stored one)' : ''}
                    </label>
                    <textarea id="trust-source-bootstrap" value={bootstrap} onChange={(e) => setBootstrap(e.target.value)} {...PEM_INPUT_PROPS} className={`${FIELD} font-mono text-xs`} placeholder="-----BEGIN CERTIFICATE-----" />
                    {fieldError('bootstrap_pem')}
                </div>
            )}

            {kind === 'pem' && (
                <div>
                    {source?.pem_summary && (
                        <div className="mb-2">
                            <p className="text-xs text-muted">Stored authorities:</p>
                            <AuthorityList authorities={source.pem_summary} testId="pem-summary" />
                        </div>
                    )}
                    <label htmlFor="trust-source-pem" className="mb-1 block text-sm font-medium text-secondary">
                        {isEdit ? 'PEM (leave empty to keep the stored one)' : 'PEM'}
                    </label>
                    <textarea id="trust-source-pem" value={pem} onChange={(e) => setPem(e.target.value)} {...PEM_INPUT_PROPS} className={`${FIELD} font-mono text-xs`} placeholder="-----BEGIN CERTIFICATE-----" />
                    <p className="mt-1 text-xs text-muted">1 to 50 CA certificates; nothing else but whitespace. An expired authority is refused.</p>
                    {fieldError('pem')}
                </div>
            )}

            {problem && (label || url || endpointId || bootstrap || pem) && (
                <p className="text-xs text-amber-800 dark:text-amber-200" data-testid="source-problem">
                    {problem}
                </p>
            )}
            {failure && (
                <p className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-800 dark:border-red-900 dark:bg-red-950/40 dark:text-red-200" role="alert">
                    {failure}
                </p>
            )}
        </AccessibleDialog>
    );
};

export default TrustBundleSourceDialog;
