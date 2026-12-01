/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The trust bundle of a SPIFFE identity provider: the operator's tool when
 * its trust domain is in trouble.
 *
 * What the gateway serves (from the status route, as one replica sees it):
 * the trust domain's state (`ok`, `degraded`, `grace` with when it goes
 * stale, `stale`, `error`, `distrusted` with who, when and why,
 * `awaiting_fetch`, `not_loaded`), each source's state and how its endpoint
 * was verified, the merged X.509 and JWT authorities with how many sources
 * publish each and any key id conflict, the revocation caches, and the
 * number of certificate denials.
 *
 * What the Control Plane holds: the sources (added, changed and removed
 * here), the grace of the endpoint sources, the quorum, the certificate
 * revocation mode. And the two emergency actions: Distrust now and
 * Re-trust.
 *
 * Reading takes `idp:server:read`; every change `idp:server:update`.
 */

import React, { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Loader2, Pencil, Plus, RefreshCw, ShieldOff, ShieldCheck, Trash2 } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import { useAuth } from '../../hooks/useAuth';
import { asyncHandler, runBackground } from '../../lib/asyncSafe';
import { errorMessage } from '../../lib/narrow';
import { refusalMessage, serverRefusal } from '../../lib/serverRefusal';
import type { ApiRequestBody } from '../../lib/api/controlPlaneTypes';
import {
    GRACE_ZERO_MEANING,
    IDP_SERVER_UPDATE,
    MAX_SOURCES,
    REVOCATION_MODES,
    REVOCATION_MODE_CONSEQUENCES,
    REVOCATION_MODE_LABELS,
    SOURCE_KIND_LABELS,
    VERIFIED_WITH_LABELS,
    graceParts,
    graceSeconds,
    idpTrustOf,
    lastErrorText,
    staleAtOf,
    statusDetailText,
    trustBundleRefusalSentence,
    type CertificateRevocationMode,
    type IdpTrust,
    type TrustBundleSource,
    type TrustBundleStatus,
} from '../../lib/trustBundles';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';
import AccessibleDialog, { BUTTON_DANGER, BUTTON_PRIMARY, BUTTON_SECONDARY, FIELD } from './AccessibleDialog';
import BundleStateBadge from './BundleStateBadge';
import TrustBundleSourceDialog from './TrustBundleSourceDialog';
import { DistrustDialog, RetrustDialog } from './TrustBundleIncidentDialogs';

interface Props {
    idp: { id: string; name: string };
    onClose: () => void;
}

interface Draft {
    hours: string;
    minutes: string;
    quorum: string;
    mode: CertificateRevocationMode;
}

type Open = { kind: 'add' } | { kind: 'edit'; source: TrustBundleSource } | { kind: 'remove'; source: TrustBundleSource } | { kind: 'distrust' } | { kind: 'retrust' } | null;

const draftOf = (trust: IdpTrust): Draft => {
    const { hours, minutes } = graceParts(trust.grace_s);
    return { hours: String(hours), minutes: String(minutes), quorum: String(trust.quorum), mode: trust.revocation_mode };
};

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function failureOf(error: unknown, fallback: string): string {
    const refusal = serverRefusal(error);
    return refusal ? trustBundleRefusalSentence(refusal) : refusalMessage(error, fallback);
}

const H3: React.FC<{ children: React.ReactNode }> = ({ children }) => <h3 className="text-sm font-semibold text-default">{children}</h3>;

const TrustBundlePanel: React.FC<Props> = ({ idp, onClose }) => {
    const { gatewayClient } = useGateway();
    const { hasPermission } = useAuth();
    const canUpdate = hasPermission(IDP_SERVER_UPDATE);

    const [trust, setTrust] = useState<IdpTrust | null>(null);
    const [loadError, setLoadError] = useState<string | null>(null);
    const [status, setStatus] = useState<TrustBundleStatus | null>(null);
    const [statusError, setStatusError] = useState<string | null>(null);
    const [draft, setDraft] = useState<Draft | null>(null);
    const [saving, setSaving] = useState(false);
    const [settingsError, setSettingsError] = useState<string | null>(null);
    const [notice, setNotice] = useState<string | null>(null);
    const [open, setOpen] = useState<Open>(null);
    const [removing, setRemoving] = useState(false);
    const [removeError, setRemoveError] = useState<string | null>(null);

    // Every state is set once an answer is in, none before the first await.
    const load = useCallback(async () => {
        if (!gatewayClient) return;
        let read: IdpTrust;
        try {
            const answer = await gatewayClient.fetchIdPConfig(idp.id);
            read = idpTrustOf(answer.idp);
        } catch (error) {
            setLoadError(errorMessage(error, 'Failed to load the identity provider'));
            return;
        }
        setTrust(read);
        setDraft(draftOf(read));
        setLoadError(null);
        // A provider without a source is reported too: not loaded, and why.
        try {
            setStatus(await gatewayClient.fetchTrustBundleStatus(idp.id));
            setStatusError(null);
        } catch (error) {
            setStatus(null);
            setStatusError(failureOf(error, 'The trust bundle status could not be read.'));
        }
    }, [gatewayClient, idp.id]);

    useEffect(() => {
        // Deferred to the next microtask: no state is set while the effect runs.
        runBackground(Promise.resolve().then(load), 'trust bundle');
    }, [load]);

    const distrusted = trust?.distrust !== null && trust?.distrust !== undefined;
    const sourceCount = trust?.sources.length ?? 0;
    const maxQuorum = Math.max(1, sourceCount);

    const settingsProblem = ((): string | null => {
        if (!draft) return null;
        const hours = Number(draft.hours);
        const minutes = Number(draft.minutes);
        if (draft.hours === '' || draft.minutes === '' || graceSeconds(hours, minutes) === null) return 'The grace is 0 to 24 hours (minutes 0 to 59).';
        const quorum = Number(draft.quorum);
        if (!Number.isInteger(quorum) || quorum < 1 || quorum > maxQuorum) {
            return `The quorum is at least 1 and at most ${maxQuorum}${sourceCount > 0 ? ' (the number of sources)' : ''}.`;
        }
        return null;
    })();

    const changes = ((): ApiRequestBody<'/v1/admin/idps/{idp_id}', 'patch'> => {
        if (!draft || !trust || settingsProblem) return {};
        const grace = graceSeconds(Number(draft.hours), Number(draft.minutes));
        return {
            ...(grace !== null && grace !== trust.grace_s ? { trust_bundle_grace_s: grace } : {}),
            ...(Number(draft.quorum) !== trust.quorum ? { trust_bundle_quorum: Number(draft.quorum) } : {}),
            ...(draft.mode !== trust.revocation_mode ? { certificate_revocation_mode: draft.mode } : {}),
        };
    })();
    const dirty = Object.keys(changes).length > 0;

    const saveSettings = async () => {
        if (!gatewayClient || !dirty || settingsProblem) return;
        setSaving(true);
        setSettingsError(null);
        setNotice(null);
        try {
            await gatewayClient.updateIdPTrustSettings(idp.id, changes);
            setNotice('Settings saved. Every gateway replica applies them at its next load (within 30 seconds).');
            await load();
        } catch (error) {
            setSettingsError(failureOf(error, 'The settings were not saved.'));
        } finally {
            setSaving(false);
        }
    };

    const remove = async (source: TrustBundleSource) => {
        if (!gatewayClient) return;
        setRemoving(true);
        setRemoveError(null);
        try {
            await gatewayClient.deleteTrustBundleSource(idp.id, source.id);
            setOpen(null);
            setNotice(`The source ${source.label} was removed.`);
            await load();
        } catch (error) {
            setRemoveError(failureOf(error, 'The source was not removed.'));
        } finally {
            setRemoving(false);
        }
    };

    const afterChange = (text: string) => {
        setOpen(null);
        setNotice(text);
        runBackground(load(), 'trust bundle');
    };

    const edit = (change: Partial<Draft>) => {
        setDraft((current) => (current ? { ...current, ...change } : current));
        setSettingsError(null);
        setNotice(null);
    };

    const sourceStatus = (id: string) => status?.sources.find((s) => s.id === id) ?? null;
    const distrust = status?.distrust ?? trust?.distrust ?? null;
    const whyNoSourceChange = distrusted ? 'Sources cannot change while the trust domain is distrusted: the re-trust carries their material.' : null;

    return (
        <>
            <AccessibleDialog
                title={`Trust bundle: ${idp.name}`}
                description={trust?.trust_domain ? <>Trust domain <code className="font-mono">{trust.trust_domain}</code></> : undefined}
                onClose={onClose}
                size="xl"
                testId="trust-bundle-panel"
                footer={
                    <button type="button" onClick={onClose} className={BUTTON_SECONDARY}>
                        Close
                    </button>
                }
            >
                {loadError && (
                    <p className="text-sm text-red-700" role="alert">
                        {loadError}
                    </p>
                )}
                {!trust && !loadError && (
                    <div className="flex items-center gap-2 text-sm text-muted">
                        <Loader2 className="h-4 w-4 animate-spin" /> Loading the trust bundle…
                    </div>
                )}
                {notice && (
                    <p className="text-sm text-green-700 dark:text-green-300" role="status" data-testid="trust-notice">
                        {notice}
                    </p>
                )}

                {trust && draft && (
                    <>
                        {/* What the gateway serves */}
                        <section className="space-y-2">
                            <div className="flex flex-wrap items-center gap-3">
                                <H3>State</H3>
                                {status ? (
                                    <BundleStateBadge state={status.state} rawState={status.raw_state} staleAt={staleAtOf(status)} distrust={status.distrust} testId="trust-state" />
                                ) : distrusted ? (
                                    <BundleStateBadge state="distrusted" distrust={trust.distrust} testId="trust-state" />
                                ) : null}
                                <button type="button" onClick={asyncHandler(load, 'refresh trust bundle')} className="ml-auto flex items-center gap-1 rounded-md border border-strong px-2 py-1 text-xs text-secondary hover:bg-surface-alt">
                                    <RefreshCw className="h-3.5 w-3.5" /> Refresh
                                </button>
                                {canUpdate && !distrusted && sourceCount > 0 && (
                                    <button type="button" onClick={() => setOpen({ kind: 'distrust' })} className={BUTTON_DANGER}>
                                        <ShieldOff className="h-4 w-4" /> Distrust now
                                    </button>
                                )}
                                {canUpdate && distrusted && (
                                    <button type="button" onClick={() => setOpen({ kind: 'retrust' })} className={BUTTON_PRIMARY}>
                                        <ShieldCheck className="h-4 w-4" /> Re-trust…
                                    </button>
                                )}
                            </div>
                            {status?.detail && (
                                <p className="text-sm text-secondary" data-testid="trust-state-detail">
                                    {statusDetailText(status.detail)}
                                </p>
                            )}
                            {status && (
                                <p className="text-xs text-muted" data-testid="trust-replica">
                                    As seen by one gateway instance ({status.instance_id ?? 'unnamed'}). The fleet view is in the metrics: brutor_trust_bundle_state per identity provider.
                                </p>
                            )}
                            {statusError && (
                                <p className="flex items-start gap-2 rounded-md border border-amber-200 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-100" data-testid="trust-status-error">
                                    <AlertTriangle className="mt-0.5 h-4 w-4 flex-shrink-0" />
                                    {statusError}
                                </p>
                            )}
                            {distrust && (
                                <p className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-900 dark:border-red-900 dark:bg-red-950/40 dark:text-red-100" data-testid="trust-distrust">
                                    Distrusted by <strong>{distrust.by}</strong> at <time dateTime={distrust.at}>{distrust.at}</time>: {distrust.reason || '(no reason recorded)'}. Every credential of this trust domain is refused.
                                </p>
                            )}
                            {!distrust && (status?.retrusted_at ?? trust.retrusted_at) && (
                                <p className="text-xs text-secondary">Last re-trusted at {status?.retrusted_at ?? trust.retrusted_at}.</p>
                            )}
                        </section>

                        {/* Sources */}
                        <section className="space-y-2">
                            <div className="flex items-center justify-between">
                                <H3>Trust bundle sources ({sourceCount} of at most {MAX_SOURCES})</H3>
                                {canUpdate && (
                                    <button
                                        type="button"
                                        onClick={() => setOpen({ kind: 'add' })}
                                        disabled={distrusted || sourceCount >= MAX_SOURCES}
                                        title={whyNoSourceChange ?? (sourceCount >= MAX_SOURCES ? `A trust domain has at most ${MAX_SOURCES} sources.` : undefined)}
                                        className="flex items-center gap-1 rounded-md border border-strong px-2 py-1 text-xs text-secondary hover:bg-surface-alt disabled:cursor-not-allowed disabled:opacity-50"
                                    >
                                        <Plus className="h-3.5 w-3.5" /> Add source
                                    </button>
                                )}
                            </div>
                            {sourceCount === 0 ? (
                                <p className="text-sm text-muted">No source yet. Add the SPIFFE bundle endpoint of the trust domain, or its authorities as PEM.</p>
                            ) : (
                                <div className={TABLE_CONTAINER}>
                                    <table className="w-full text-sm" data-testid="trust-sources">
                                        <thead className={TABLE_THEAD}>
                                            <tr>
                                                <th className={TABLE_TH}>Source</th>
                                                <th className={TABLE_TH}>Where</th>
                                                <th className={TABLE_TH}>State</th>
                                                <th className={TABLE_TH}>Refresh</th>
                                                {canUpdate && <th className={`${TABLE_TH} text-right`}>Actions</th>}
                                            </tr>
                                        </thead>
                                        <tbody className={TABLE_TBODY}>
                                            {trust.sources.map((source) => {
                                                const s = sourceStatus(source.id);
                                                const pemCount = source.pem_summary?.length ?? 0;
                                                return (
                                                    <tr key={source.id} data-testid={`trust-source-${source.id}`}>
                                                        <td className="px-4 py-2 align-top">
                                                            <div className="text-default">{source.label}</div>
                                                            <div className="text-xs text-muted">{SOURCE_KIND_LABELS[source.kind]}</div>
                                                        </td>
                                                        <td className="px-4 py-2 align-top text-xs">
                                                            {source.url && <div className="font-mono break-all text-secondary">{source.url}</div>}
                                                            {source.endpoint_spiffe_id && <div className="font-mono break-all text-muted">presents {source.endpoint_spiffe_id}</div>}
                                                            {source.kind === 'pem' && <div className="text-secondary">PEM: {plural(pemCount, 'authority', 'authorities')}</div>}
                                                            {source.bootstrap_summary && source.bootstrap_summary.length > 0 && (
                                                                <div className="text-muted">bootstrap: {plural(source.bootstrap_summary.length, 'authority', 'authorities')}</div>
                                                            )}
                                                        </td>
                                                        <td className="px-4 py-2 align-top text-xs space-y-1">
                                                            {s ? (
                                                                <BundleStateBadge state={s.state} rawState={s.raw_state} staleAt={s.stale_after} testId={`source-state-${source.id}`} />
                                                            ) : (
                                                                <span className="text-muted" data-testid={`source-state-${source.id}`}>
                                                                    {status ? 'not reported' : 'unknown'}
                                                                </span>
                                                            )}
                                                            {s?.verified_with && <div className="text-muted">verified with {VERIFIED_WITH_LABELS[s.verified_with] ?? s.verified_with}</div>}
                                                            {s?.last_error && <div className="text-red-700 dark:text-red-300">last error: {lastErrorText(s.last_error)}</div>}
                                                            {s && s.dropped_expired.length > 0 && <div className="text-amber-800 dark:text-amber-200">{plural(s.dropped_expired.length, 'expired authority', 'expired authorities')} dropped</div>}
                                                        </td>
                                                        <td className="px-4 py-2 align-top text-xs text-secondary">
                                                            {source.kind === 'pem' ? (
                                                                'never (a PEM is not refreshed)'
                                                            ) : s ? (
                                                                <>
                                                                    <div>last success {s.last_success_at ?? 'never'}</div>
                                                                    {s.first_failure_at && <div>failing since {s.first_failure_at}</div>}
                                                                    {s.stale_after && <div>stale at {s.stale_after}</div>}
                                                                    {s.snapshot_at && <div className="text-muted">snapshot of {s.snapshot_at}</div>}
                                                                </>
                                                            ) : (
                                                                '—'
                                                            )}
                                                        </td>
                                                        {canUpdate && (
                                                            <td className="px-4 py-2 align-top text-right">
                                                                <div className="flex justify-end gap-1">
                                                                    <button
                                                                        type="button"
                                                                        onClick={() => setOpen({ kind: 'edit', source })}
                                                                        disabled={distrusted}
                                                                        title={whyNoSourceChange ?? 'Edit'}
                                                                        aria-label={`Edit ${source.label}`}
                                                                        className="rounded p-1 text-secondary hover:bg-surface-raised disabled:opacity-50"
                                                                    >
                                                                        <Pencil className="h-4 w-4" />
                                                                    </button>
                                                                    <button
                                                                        type="button"
                                                                        onClick={() => {
                                                                            setRemoveError(null);
                                                                            setOpen({ kind: 'remove', source });
                                                                        }}
                                                                        disabled={distrusted}
                                                                        title={whyNoSourceChange ?? 'Remove'}
                                                                        aria-label={`Remove ${source.label}`}
                                                                        className="rounded p-1 text-red-600 hover:bg-red-50 disabled:opacity-50"
                                                                    >
                                                                        <Trash2 className="h-4 w-4" />
                                                                    </button>
                                                                </div>
                                                            </td>
                                                        )}
                                                    </tr>
                                                );
                                            })}
                                        </tbody>
                                    </table>
                                </div>
                            )}
                        </section>

                        {/* Settings */}
                        <section className="space-y-3 rounded-md border border-default p-3" data-testid="trust-settings">
                            <H3>Settings</H3>
                            <div className="grid gap-4 md:grid-cols-2">
                                <fieldset>
                                    <legend className="mb-1 text-sm font-medium text-secondary">Grace</legend>
                                    <div className="flex items-center gap-2">
                                        <input type="number" min={0} max={24} aria-label="Grace hours" value={draft.hours} disabled={!canUpdate} onChange={(e) => edit({ hours: e.target.value })} className={`${FIELD} w-20`} />
                                        <span className="text-sm text-secondary">h</span>
                                        <input type="number" min={0} max={59} aria-label="Grace minutes" value={draft.minutes} disabled={!canUpdate} onChange={(e) => edit({ minutes: e.target.value })} className={`${FIELD} w-20`} />
                                        <span className="text-sm text-secondary">min</span>
                                    </div>
                                    <p className="mt-1 text-xs text-muted">
                                        How long an endpoint source keeps serving its last good bundle after its first failed refresh (0 to 24 hours). PEM sources are never refreshed: the grace does not apply to them.
                                    </p>
                                    {draft.hours !== '' && draft.minutes !== '' && Number(draft.hours) === 0 && Number(draft.minutes) === 0 && (
                                        <p className="mt-1 text-xs text-amber-800 dark:text-amber-200" data-testid="trust-grace-zero">
                                            {GRACE_ZERO_MEANING}
                                        </p>
                                    )}
                                </fieldset>
                                <div>
                                    <label htmlFor="trust-quorum" className="mb-1 block text-sm font-medium text-secondary">
                                        Quorum
                                    </label>
                                    <input id="trust-quorum" type="number" min={1} max={maxQuorum} value={draft.quorum} disabled={!canUpdate} onChange={(e) => edit({ quorum: e.target.value })} className={`${FIELD} w-24`} />
                                    <p className="mt-1 text-xs text-muted" data-testid="trust-quorum-meaning">
                                        an authority is trusted when at least {draft.quorum || '?'} source{draft.quorum === '1' ? '' : 's'} publish it. Above 1, a single compromised source cannot add an authority.
                                    </p>
                                </div>
                            </div>
                            <fieldset>
                                <legend className="mb-1 text-sm font-medium text-secondary">Certificate revocation</legend>
                                <div className="space-y-2">
                                    {REVOCATION_MODES.map((mode) => (
                                        <label key={mode} className="flex items-start gap-2 text-sm">
                                            <input type="radio" name={`revocation-${idp.id}`} value={mode} checked={draft.mode === mode} disabled={!canUpdate} onChange={() => edit({ mode })} className="mt-1" />
                                            <span>
                                                <span className="text-default">{REVOCATION_MODE_LABELS[mode]}</span>
                                                <span className="block text-xs text-muted" data-testid={`revocation-consequence-${mode}`}>
                                                    {REVOCATION_MODE_CONSEQUENCES[mode]}
                                                </span>
                                            </span>
                                        </label>
                                    ))}
                                </div>
                            </fieldset>
                            {settingsProblem && (
                                <p className="text-xs text-amber-800 dark:text-amber-200" data-testid="trust-settings-problem">
                                    {settingsProblem}
                                </p>
                            )}
                            {settingsError && (
                                <p className="text-sm text-red-700" role="alert" data-testid="trust-settings-error">
                                    {settingsError}
                                </p>
                            )}
                            {canUpdate ? (
                                <div className="flex justify-end">
                                    <button type="button" onClick={asyncHandler(saveSettings, 'save trust settings')} disabled={saving || !dirty || settingsProblem !== null} className={BUTTON_PRIMARY}>
                                        {saving && <Loader2 className="h-4 w-4 animate-spin" />}
                                        Save settings
                                    </button>
                                </div>
                            ) : (
                                <p className="text-xs text-muted">Changing these needs the {IDP_SERVER_UPDATE} permission.</p>
                            )}
                        </section>

                        {/* Merged authorities */}
                        {status && (
                            <section className="space-y-2">
                                <H3>Trusted authorities (merged from the serving sources)</H3>
                                {status.authorities.length === 0 ? (
                                    <p className="text-sm text-muted" data-testid="trust-authorities">
                                        No X.509 authority is trusted now: no certificate of this trust domain authenticates.
                                    </p>
                                ) : (
                                    <div className={TABLE_CONTAINER}>
                                        <table className="w-full text-sm" data-testid="trust-authorities">
                                            <thead className={TABLE_THEAD}>
                                                <tr>
                                                    <th className={TABLE_TH}>Subject</th>
                                                    <th className={TABLE_TH}>SHA-256</th>
                                                    <th className={TABLE_TH}>Not after</th>
                                                    <th className={TABLE_TH}>Published by</th>
                                                </tr>
                                            </thead>
                                            <tbody className={TABLE_TBODY}>
                                                {status.authorities.map((a) => (
                                                    <tr key={a.sha256}>
                                                        <td className="px-4 py-2 text-default">{a.subject || '(no subject)'}</td>
                                                        <td className="px-4 py-2 font-mono text-xs break-all text-secondary">{a.sha256}</td>
                                                        <td className="px-4 py-2 text-xs text-secondary">{a.not_after ?? '—'}</td>
                                                        <td className="px-4 py-2 text-xs text-secondary">{a.sources === null ? '—' : `${a.sources} of ${sourceCount} sources`}</td>
                                                    </tr>
                                                ))}
                                            </tbody>
                                        </table>
                                    </div>
                                )}
                                {status.jwt_authorities.length > 0 && (
                                    <div data-testid="trust-jwt-authorities">
                                        <p className="text-xs font-medium text-secondary">JWT-SVID authorities</p>
                                        <ul className="space-y-0.5 text-xs text-secondary">
                                            {status.jwt_authorities.map((j) => (
                                                <li key={`${j.kid}|${j.thumbprint ?? ''}`}>
                                                    <code className="font-mono">{j.kid}</code> {j.kty ?? ''} {j.alg ?? ''}
                                                    {j.thumbprint && <> · thumbprint <code className="font-mono break-all">{j.thumbprint}</code></>}
                                                    {j.sources !== null && <> · {j.sources} of {sourceCount} sources</>}
                                                </li>
                                            ))}
                                        </ul>
                                    </div>
                                )}
                                {status.jwt_kid_conflicts.length > 0 && (
                                    <p className="text-xs text-red-700 dark:text-red-300" data-testid="trust-kid-conflicts">
                                        Key ids published with different keys by serving sources verify nothing: {status.jwt_kid_conflicts.join(', ')}.
                                    </p>
                                )}
                            </section>
                        )}

                        {/* Revocation and denials */}
                        {status && (
                            <section className="space-y-1 text-xs text-secondary" data-testid="trust-revocation">
                                <H3>Revocation</H3>
                                <p>Mode in force: {status.revocation?.mode ?? trust.revocation_mode}.</p>
                                {status.revocation && status.revocation.crls.length > 0 && (
                                    <ul className="space-y-0.5">
                                        {status.revocation.crls.map((crl) => (
                                            <li key={crl.url}>
                                                CRL <code className="font-mono break-all">{crl.url}</code>
                                                {crl.entries !== null && <> · {plural(crl.entries, 'entry', 'entries')}</>}
                                                {crl.next_update && <> · next update {crl.next_update}</>}
                                                {crl.last_error && <span className="text-red-700 dark:text-red-300"> · last error: {lastErrorText(crl.last_error)}</span>}
                                            </li>
                                        ))}
                                    </ul>
                                )}
                                {status.revocation?.ocsp && (
                                    <p>
                                        OCSP: {plural(status.revocation.ocsp.responders ?? 0, 'responder')}, {status.revocation.ocsp.cached_responses ?? 0} cached responses
                                        {status.revocation.ocsp.last_error && <span className="text-red-700 dark:text-red-300"> · last error: {lastErrorText(status.revocation.ocsp.last_error)}</span>}
                                    </p>
                                )}
                                <p>
                                    Certificates denied in this tenant: <span data-testid="trust-denials">{status.denials ?? '—'}</span> (managed on each agent identity).
                                </p>
                            </section>
                        )}
                    </>
                )}
            </AccessibleDialog>

            {trust && open?.kind === 'add' && (
                <TrustBundleSourceDialog idpId={idp.id} trustDomain={trust.trust_domain} source={null} onClose={() => setOpen(null)} onSaved={() => afterChange('Source added. The gateway loads it within 30 seconds.')} />
            )}
            {trust && open?.kind === 'edit' && (
                <TrustBundleSourceDialog idpId={idp.id} trustDomain={trust.trust_domain} source={open.source} onClose={() => setOpen(null)} onSaved={() => afterChange('Source saved. The gateway reloads it from scratch within 30 seconds.')} />
            )}
            {open?.kind === 'remove' && (
                <AccessibleDialog
                    title={`Remove the source ${open.source.label}`}
                    description="The gateway stops using its authorities at its next load."
                    onClose={() => setOpen(null)}
                    busy={removing}
                    footer={
                        <>
                            <button type="button" onClick={() => setOpen(null)} disabled={removing} className={BUTTON_SECONDARY}>
                                Cancel
                            </button>
                            <button type="button" onClick={asyncHandler(() => remove(open.source), 'remove trust bundle source')} disabled={removing} className={BUTTON_DANGER}>
                                {removing && <Loader2 className="h-4 w-4 animate-spin" />}
                                Remove
                            </button>
                        </>
                    }
                >
                    <p className="text-sm text-secondary">
                        An authority only this source publishes stops being trusted, and with a quorum above 1 fewer sources can agree. Removing the last source while agents bound to mutual TLS use this provider, or leaving fewer sources than the quorum, is refused.
                    </p>
                    {removeError && (
                        <p className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-800 dark:border-red-900 dark:bg-red-950/40 dark:text-red-200" role="alert">
                            {removeError}
                        </p>
                    )}
                </AccessibleDialog>
            )}
            {trust && open?.kind === 'distrust' && (
                <DistrustDialog
                    idpId={idp.id}
                    trustDomain={trust.trust_domain ?? idp.name}
                    onClose={() => setOpen(null)}
                    onDone={(within) => afterChange(`Distrusted. Every gateway replica refuses every credential of this trust domain within ${within} seconds.`)}
                />
            )}
            {trust && open?.kind === 'retrust' && (
                <RetrustDialog trust={trust} onClose={() => setOpen(null)} onDone={() => afterChange('Re-trusted. The trust domain is awaiting fetch: the gateway refuses it until enough sources load a bundle.')} />
            )}
        </>
    );
};

export default TrustBundlePanel;
