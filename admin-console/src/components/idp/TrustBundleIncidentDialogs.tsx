/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The two emergency actions on a trust domain.
 *
 * **Distrust now** refuses every credential of the trust domain (X.509-SVIDs
 * and JWT-SVIDs of every source) on every gateway instance within 30
 * seconds: the gateway discards the bundles and stops fetching. It works
 * with the gateway down (it is the Control Plane's record; instances apply it
 * on notification or within their 30-second poll). It needs a reason, which
 * is recorded with who distrusted it and when.
 *
 * **Re-trust** is an explicit statement of which authorities are trusted
 * again: the trust domain typed, the PEM of every PEM source and the
 * bootstrap PEM of every https_spiffe source in the provider's own trust
 * domain. Until enough sources have loaded a bundle after the re-trust, the
 * gateway keeps refusing (awaiting fetch).
 */

import React, { useState } from 'react';
import { Loader2 } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import { asyncHandler } from '../../lib/asyncSafe';
import { getNumber, getRecord } from '../../lib/narrow';
import { refusalMessage, serverRefusal } from '../../lib/serverRefusal';
import { retrustMaterial, trustBundleRefusalSentence, type IdpTrust } from '../../lib/trustBundles';
import AccessibleDialog, { BUTTON_DANGER, BUTTON_PRIMARY, BUTTON_SECONDARY, FIELD } from './AccessibleDialog';

const REASON_MAX = 500;

function failureOf(error: unknown, fallback: string): string {
    const refusal = serverRefusal(error);
    return refusal ? trustBundleRefusalSentence(refusal) : refusalMessage(error, fallback);
}

const Alert: React.FC<{ text: string }> = ({ text }) => (
    <p className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-800 dark:border-red-900 dark:bg-red-950/40 dark:text-red-200" role="alert">
        {text}
    </p>
);

interface DistrustProps {
    idpId: string;
    trustDomain: string;
    onClose: () => void;
    /** Called with the seconds within which every instance applies it. */
    onDone: (effectiveWithinS: number) => void;
}

export const DistrustDialog: React.FC<DistrustProps> = ({ idpId, trustDomain, onClose, onDone }) => {
    const { gatewayClient } = useGateway();
    const [reason, setReason] = useState('');
    const [busy, setBusy] = useState(false);
    const [failure, setFailure] = useState<string | null>(null);
    const trimmed = reason.trim();

    const confirm = async () => {
        if (!gatewayClient || trimmed.length === 0 || trimmed.length > REASON_MAX) return;
        setBusy(true);
        setFailure(null);
        try {
            const answer = await gatewayClient.distrustTrustBundle(idpId, trimmed);
            onDone(getNumber(getRecord(answer, 'distrust'), 'effective_within_s') ?? 30);
        } catch (error) {
            setFailure(failureOf(error, 'The trust domain was not distrusted.'));
        } finally {
            setBusy(false);
        }
    };

    return (
        <AccessibleDialog
            title={`Distrust ${trustDomain} now`}
            description="An emergency action: use it when an authority of this trust domain can no longer be trusted (a leaked CA key, a compromised SPIRE server)."
            tone="danger"
            onClose={onClose}
            busy={busy}
            testId="distrust-dialog"
            footer={
                <>
                    <button type="button" onClick={onClose} disabled={busy} className={BUTTON_SECONDARY}>
                        Cancel
                    </button>
                    <button type="button" onClick={asyncHandler(confirm, 'distrust trust domain')} disabled={busy || trimmed.length === 0 || trimmed.length > REASON_MAX} className={BUTTON_DANGER} title={trimmed ? undefined : 'A reason is required'}>
                        {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                        Distrust now
                    </button>
                </>
            }
        >
            <p className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-900 dark:border-red-900 dark:bg-red-950/40 dark:text-red-100" data-testid="distrust-consequence">
                <strong>every agent of this trust domain is refused within 30 seconds</strong>: its X.509-SVIDs and JWT-SVIDs, direct and forwarded,
                on every gateway instance and on open connections. The gateway discards the trust domain’s bundles and stops fetching them. It stays
                distrusted until it is re-trusted with its authorities restated.
            </p>
            <div>
                <label htmlFor="distrust-reason" className="mb-1 block text-sm font-medium text-secondary">
                    Reason <span className="text-red-600">*</span>
                </label>
                <textarea id="distrust-reason" value={reason} onChange={(e) => setReason(e.target.value)} rows={3} maxLength={REASON_MAX} className={FIELD} placeholder="e.g. SPIRE upstream CA key exposed" />
                <p className="mt-1 text-xs text-muted">Recorded in the audit trail and on the Inbox item, with who distrusted the trust domain and when. 1 to {REASON_MAX} characters.</p>
            </div>
            {failure && <Alert text={failure} />}
        </AccessibleDialog>
    );
};

interface RetrustProps {
    trust: IdpTrust;
    onClose: () => void;
    onDone: () => void;
}

export const RetrustDialog: React.FC<RetrustProps> = ({ trust, onClose, onDone }) => {
    const { gatewayClient } = useGateway();
    const material = retrustMaterial(trust);
    const [typed, setTyped] = useState('');
    const [pems, setPems] = useState<Record<string, string>>({});
    const [busy, setBusy] = useState(false);
    const [failure, setFailure] = useState<string | null>(null);
    const trustDomain = trust.trust_domain ?? '';

    const missing = material.filter((m) => !(pems[m.source.id] ?? '').includes('-----BEGIN CERTIFICATE-----'));
    const withKey = material.filter((m) => (pems[m.source.id] ?? '').includes('PRIVATE KEY'));
    const ready = trustDomain !== '' && typed.trim() === trustDomain && missing.length === 0 && withKey.length === 0;

    const confirm = async () => {
        if (!gatewayClient || !ready) return;
        setBusy(true);
        setFailure(null);
        try {
            await gatewayClient.retrustTrustBundle(
                trust.idp_id,
                typed.trim(),
                material.map((m) => ({ id: m.source.id, [m.field]: (pems[m.source.id] ?? '').trim() })),
            );
            setPems({});
            onDone();
        } catch (error) {
            setFailure(failureOf(error, 'The trust domain was not re-trusted.'));
        } finally {
            setBusy(false);
        }
    };

    return (
        <AccessibleDialog
            title={`Re-trust ${trustDomain}`}
            description="Say again which authorities are trusted: the gateway then fetches every endpoint afresh."
            onClose={onClose}
            busy={busy}
            size="lg"
            testId="retrust-dialog"
            footer={
                <>
                    <button type="button" onClick={onClose} disabled={busy} className={BUTTON_SECONDARY}>
                        Cancel
                    </button>
                    <button type="button" onClick={asyncHandler(confirm, 're-trust trust domain')} disabled={busy || !ready} className={BUTTON_PRIMARY}>
                        {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                        Re-trust
                    </button>
                </>
            }
        >
            <p className="text-sm text-secondary">
                {trust.distrust ? (
                    <>
                        Distrusted by {trust.distrust.by} at {trust.distrust.at}: {trust.distrust.reason}.{' '}
                    </>
                ) : null}
                After the re-trust the trust domain is <strong>awaiting fetch</strong>: each gateway instance keeps refusing it until at least {trust.quorum}{' '}
                source{trust.quorum === 1 ? '' : 's'} have loaded a bundle after the re-trust. Bundles loaded before it are never used again.
            </p>
            {material.length > 0 ? (
                <div className="space-y-3">
                    <p className="text-sm text-secondary">The material of these sources is replaced; the other sources are fetched afresh and take none.</p>
                    {material.map((m) => {
                        const fieldId = `retrust-${m.source.id}`;
                        const label = m.field === 'pem' ? `New PEM for ${m.source.label}` : `New bootstrap PEM for ${m.source.label}`;
                        return (
                            <div key={m.source.id}>
                                <label htmlFor={fieldId} className="mb-1 block text-sm font-medium text-secondary">
                                    {label}
                                </label>
                                <textarea
                                    id={fieldId}
                                    value={pems[m.source.id] ?? ''}
                                    onChange={(e) => setPems((current) => ({ ...current, [m.source.id]: e.target.value }))}
                                    autoComplete="off"
                                    spellCheck={false}
                                    rows={4}
                                    className={`${FIELD} font-mono text-xs`}
                                    placeholder="-----BEGIN CERTIFICATE-----"
                                />
                            </div>
                        );
                    })}
                </div>
            ) : (
                <p className="text-sm text-secondary">Every source of this trust domain is an endpoint that is fetched afresh: no material is needed.</p>
            )}
            {withKey.length > 0 && (
                <p className="text-xs text-amber-800 dark:text-amber-200" data-testid="retrust-private-key">
                    A field holds a private key. Never paste a private key: only the authorities’ certificates.
                </p>
            )}
            <div>
                <label htmlFor="retrust-confirm" className="mb-1 block text-sm font-medium text-secondary">
                    Type the trust domain to confirm: <code className="font-mono">{trustDomain}</code>
                </label>
                <input id="retrust-confirm" value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} className={`${FIELD} font-mono`} />
            </div>
            {failure && <Alert text={failure} />}
        </AccessibleDialog>
    );
};
