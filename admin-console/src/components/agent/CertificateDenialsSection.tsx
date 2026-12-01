/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The certificates denied for an agent identity: each by its leaf's
 * `x5t#S256`, with its SPIFFE ID and expiry when it was denied from the
 * certificate, the reason, who denied it and when. A denied certificate is
 * refused on its next request on every gateway instance (within 30 seconds),
 * on open connections too.
 *
 * **Deny a certificate** takes the leaf as PEM (the Control Plane computes
 * its thumbprint and checks that its SPIFFE ID is this agent's subject) or
 * its thumbprint, and a reason. **Remove** lets the certificate authenticate
 * again. A denial is per certificate: the agent's next SVID has another
 * thumbprint; to stop the agent, revoke or suspend the identity. Changing
 * the list takes `agent_identity:write`. Denials of expired certificates are
 * swept a week after their expiry.
 */

import React, { useCallback, useEffect, useState } from 'react';
import { Loader2, Plus, Trash2 } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import { useAuth } from '../../hooks/useAuth';
import { asyncHandler, runBackground } from '../../lib/asyncSafe';
import { refusalMessage, serverRefusal } from '../../lib/serverRefusal';
import { AGENT_IDENTITY_WRITE, REASON_MAX, denialDraftProblem, denialRefusalSentence, type CertificateDenial } from '../../lib/certificateDenials';
import AccessibleDialog, { BUTTON_DANGER, BUTTON_SECONDARY, FIELD } from '../idp/AccessibleDialog';

interface Props {
    agent: { id: string; name: string };
}

function failureOf(error: unknown, fallback: string): string {
    const refusal = serverRefusal(error);
    return refusal ? denialRefusalSentence(refusal) : refusalMessage(error, fallback);
}

const Alert: React.FC<{ text: string }> = ({ text }) => (
    <p className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-800 dark:border-red-900 dark:bg-red-950/40 dark:text-red-200" role="alert">
        {text}
    </p>
);

const DenyDialog: React.FC<{ agent: Props['agent']; onClose: () => void; onDone: () => void }> = ({ agent, onClose, onDone }) => {
    const { gatewayClient } = useGateway();
    const [by, setBy] = useState<'pem' | 'x5t'>('pem');
    const [pem, setPem] = useState('');
    const [x5t, setX5t] = useState('');
    const [reason, setReason] = useState('');
    const [busy, setBusy] = useState(false);
    const [failure, setFailure] = useState<string | null>(null);
    const problem = denialDraftProblem({ by, pem, x5t, reason });
    const touched = (by === 'pem' ? pem : x5t) !== '' || reason !== '';

    const deny = async () => {
        if (!gatewayClient || problem) return;
        setBusy(true);
        setFailure(null);
        try {
            await gatewayClient.createCertificateDenial(agent.id, by === 'pem' ? { certificate_pem: pem.trim(), reason: reason.trim() } : { x5t_s256: x5t.trim(), reason: reason.trim() });
            setPem('');
            onDone();
        } catch (error) {
            setFailure(failureOf(error, 'The certificate was not denied.'));
        } finally {
            setBusy(false);
        }
    };

    return (
        <AccessibleDialog
            title={`Deny a certificate of ${agent.name}`}
            description="The certificate is refused on its next request on every gateway instance, within 30 seconds, on open connections too."
            tone="danger"
            onClose={onClose}
            busy={busy}
            size="lg"
            footer={
                <>
                    <button type="button" onClick={onClose} disabled={busy} className={BUTTON_SECONDARY}>
                        Cancel
                    </button>
                    <button type="button" onClick={asyncHandler(deny, 'deny certificate')} disabled={busy || problem !== null} className={BUTTON_DANGER}>
                        {busy && <Loader2 className="h-4 w-4 animate-spin" />}
                        Deny
                    </button>
                </>
            }
        >
            <fieldset className="flex gap-4 text-sm">
                <legend className="sr-only">Identify the certificate</legend>
                <label className="flex items-center gap-1.5">
                    <input type="radio" name="deny-by" checked={by === 'pem'} onChange={() => setBy('pem')} /> By certificate (PEM)
                </label>
                <label className="flex items-center gap-1.5">
                    <input type="radio" name="deny-by" checked={by === 'x5t'} onChange={() => setBy('x5t')} /> By thumbprint
                </label>
            </fieldset>
            {by === 'pem' ? (
                <div>
                    <label htmlFor="deny-pem" className="mb-1 block text-sm font-medium text-secondary">
                        Certificate (PEM)
                    </label>
                    <textarea id="deny-pem" value={pem} onChange={(e) => setPem(e.target.value)} rows={5} autoComplete="off" spellCheck={false} className={`${FIELD} font-mono text-xs`} placeholder="-----BEGIN CERTIFICATE-----" />
                    <p className="mt-1 text-xs text-muted">One leaf certificate. Its SPIFFE ID must be this agent’s subject; its expiry is recorded, and the denial is swept a week after it.</p>
                </div>
            ) : (
                <div>
                    <label htmlFor="deny-x5t" className="mb-1 block text-sm font-medium text-secondary">
                        Thumbprint (x5t#S256)
                    </label>
                    <input id="deny-x5t" value={x5t} onChange={(e) => setX5t(e.target.value)} autoComplete="off" spellCheck={false} className={`${FIELD} font-mono`} placeholder="43 base64url characters" />
                    <p className="mt-1 text-xs text-muted">The base64url SHA-256 of the leaf’s DER, as “Verify a certificate” shows it. A denial by thumbprint is kept until it is removed.</p>
                </div>
            )}
            <div>
                <label htmlFor="deny-reason" className="mb-1 block text-sm font-medium text-secondary">
                    Reason <span className="text-red-600">*</span>
                </label>
                <textarea id="deny-reason" value={reason} onChange={(e) => setReason(e.target.value)} rows={2} maxLength={REASON_MAX} className={FIELD} />
            </div>
            {problem && touched && (
                <p className="text-xs text-amber-800 dark:text-amber-200" data-testid="denial-problem">
                    {problem}
                </p>
            )}
            {failure && <Alert text={failure} />}
        </AccessibleDialog>
    );
};

const CertificateDenialsSection: React.FC<Props> = ({ agent }) => {
    const { gatewayClient } = useGateway();
    const { hasPermission } = useAuth();
    const canWrite = hasPermission(AGENT_IDENTITY_WRITE);
    const [denials, setDenials] = useState<CertificateDenial[] | null>(null);
    const [total, setTotal] = useState(0);
    const [error, setError] = useState<string | null>(null);
    const [adding, setAdding] = useState(false);
    const [removing, setRemoving] = useState<CertificateDenial | null>(null);
    const [removeBusy, setRemoveBusy] = useState(false);
    const [removeError, setRemoveError] = useState<string | null>(null);

    const load = useCallback(
        () =>
            gatewayClient
                ? gatewayClient.listCertificateDenials(agent.id).then(
                      (list) => {
                          setDenials(list.denials);
                          setTotal(list.total);
                          setError(null);
                      },
                      (err: unknown) => setError(failureOf(err, 'Failed to load the certificate denials of this agent')),
                  )
                : Promise.resolve(),
        [gatewayClient, agent.id],
    );

    useEffect(() => {
        runBackground(load(), 'certificate denials');
    }, [load]);

    const remove = async (denial: CertificateDenial) => {
        if (!gatewayClient) return;
        setRemoveBusy(true);
        setRemoveError(null);
        try {
            await gatewayClient.deleteCertificateDenial(agent.id, denial.id);
            setRemoving(null);
            await load();
        } catch (err) {
            setRemoveError(failureOf(err, 'The denial was not removed.'));
        } finally {
            setRemoveBusy(false);
        }
    };

    return (
        <section className="space-y-2" data-testid="certificate-denials">
            <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-default">Certificate denials</h3>
                {canWrite && (
                    <button type="button" onClick={() => setAdding(true)} className="flex items-center gap-1 rounded border border-strong px-2 py-1 text-xs text-secondary hover:bg-surface-alt">
                        <Plus className="h-3.5 w-3.5" /> Deny a certificate…
                    </button>
                )}
            </div>
            <p className="text-xs text-muted">
                A denied X.509-SVID is refused on its next request. A denial is per certificate: to stop the agent itself, revoke or suspend this identity.
            </p>
            {error && <p className="text-xs text-red-700">{error}</p>}
            {denials && denials.length === 0 && <p className="text-xs text-muted">No certificate of this agent is denied.</p>}
            {denials && denials.length > 0 && (
                <ul className="divide-y divide-default rounded-lg border border-default">
                    {denials.map((d) => (
                        <li key={d.id} className="flex items-start justify-between gap-3 px-3 py-2 text-xs" data-testid={`denial-${d.id}`}>
                            <div className="min-w-0 space-y-0.5">
                                <code className="block font-mono break-all text-default">{d.x5t_s256}</code>
                                {d.spiffe_id && <div className="font-mono break-all text-muted">{d.spiffe_id}</div>}
                                <div className="text-secondary">{d.reason}</div>
                                <div className="text-muted">
                                    denied{d.created_by ? ` by ${d.created_by}` : ''}
                                    {d.created_at ? ` at ${d.created_at}` : ''}
                                    {d.not_after ? ` · certificate valid until ${d.not_after}` : ' · kept until removed'}
                                </div>
                            </div>
                            {canWrite && (
                                <button
                                    type="button"
                                    onClick={() => {
                                        setRemoveError(null);
                                        setRemoving(d);
                                    }}
                                    aria-label={`Remove the denial ${d.x5t_s256}`}
                                    className="flex flex-shrink-0 items-center gap-1 rounded border border-strong px-2 py-1 text-red-600 hover:bg-red-50"
                                >
                                    <Trash2 className="h-3 w-3" /> Remove
                                </button>
                            )}
                        </li>
                    ))}
                </ul>
            )}
            {denials && total > denials.length && <p className="text-xs text-muted">Showing {denials.length} of {total}.</p>}

            {adding && (
                <DenyDialog
                    agent={agent}
                    onClose={() => setAdding(false)}
                    onDone={() => {
                        setAdding(false);
                        runBackground(load(), 'certificate denials');
                    }}
                />
            )}
            {removing && (
                <AccessibleDialog
                    title="Remove this denial"
                    description={<code className="font-mono break-all">{removing.x5t_s256}</code>}
                    onClose={() => setRemoving(null)}
                    busy={removeBusy}
                    footer={
                        <>
                            <button type="button" onClick={() => setRemoving(null)} disabled={removeBusy} className={BUTTON_SECONDARY}>
                                Cancel
                            </button>
                            <button type="button" onClick={asyncHandler(() => remove(removing), 'remove certificate denial')} disabled={removeBusy} className={BUTTON_DANGER}>
                                {removeBusy && <Loader2 className="h-4 w-4 animate-spin" />}
                                Remove
                            </button>
                        </>
                    }
                >
                    <p className="text-sm text-secondary">
                        The certificate authenticates again on every gateway instance within 30 seconds, unless something else refuses it (its expiry, revocation, a distrust, the agent’s own standing).
                    </p>
                    {removeError && <Alert text={removeError} />}
                </AccessibleDialog>
            )}
        </section>
    );
};

export default CertificateDenialsSection;
