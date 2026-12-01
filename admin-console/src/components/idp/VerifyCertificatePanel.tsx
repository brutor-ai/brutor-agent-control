/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "Verify a certificate": paste an X.509-SVID chain (PEM) and see what the
 * gateway makes of it: each check in order (format, chain size, the
 * X509-SVID profile, the SPIFFE ID, the lifetime, the trust domain, the
 * distrust, the bundle, the chain, the validity, the deny list, revocation,
 * the agent, its credential binding, the acting group, the policy), the
 * certificate's SPIFFE ID, lifetime and full `x5t#S256`, and the verdict.
 * Nothing is recorded: the gateway verifies it without side effects.
 *
 * A certificate is public: this checks the chain and the mapping to an
 * agent, not possession of its key. From the result, an administrator with
 * `agent_identity:write` can deny the certificate (by its thumbprint) for the
 * agent it names.
 *
 * The chain lives in its field only, is not autofilled, remembered or
 * spell-checked, and is emptied once the answer is in; a failure is shown by
 * what the server said, never by the error's own text.
 */

import React, { useState } from 'react';
import { CheckCircle2, CircleSlash, FileBadge, Loader2, ShieldOff, XCircle } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import { useAuth } from '../../hooks/useAuth';
import AISystemPicker, { type PickedAISystem } from '../ai-systems/AISystemPicker';
import { asyncHandler } from '../../lib/asyncSafe';
import { errorKind } from '../../lib/narrow';
import { refusalMessage, serverRefusal } from '../../lib/serverRefusal';
import { GatewayAPIError } from '../../lib/gatewayApi/base';
import { AGENT_IDENTITY_WRITE, REASON_MAX, denialRefusalSentence } from '../../lib/certificateDenials';
import { BINDING_LABELS, isCredentialBinding } from '../../lib/credentialBinding';
import { CERTIFICATE_CHECK_LABELS, trustBundleRefusalSentence, type CertificateCheck, type VerifyCertificateResult } from '../../lib/trustBundles';
import AccessibleDialog, { BUTTON_DANGER, BUTTON_PRIMARY, BUTTON_SECONDARY, FIELD } from './AccessibleDialog';

interface Props {
    idp: { id: string; name: string };
    onClose: () => void;
}

const StatusIcon: React.FC<{ status: CertificateCheck['status'] }> = ({ status }) =>
    status === 'pass' ? (
        <CheckCircle2 className="h-4 w-4 flex-shrink-0 text-green-600" aria-label="pass" />
    ) : status === 'fail' ? (
        <XCircle className="h-4 w-4 flex-shrink-0 text-red-600" aria-label="fail" />
    ) : (
        <CircleSlash className="h-4 w-4 flex-shrink-0 text-muted" aria-label="skipped" />
    );

/** The server's words for a failure, never the error's own text (which could repeat the request). */
function failureText(error: unknown, fallback: string, sentence: (r: NonNullable<ReturnType<typeof serverRefusal>>) => string): string {
    const coded = serverRefusal(error);
    if (coded) return sentence(coded);
    if (error instanceof GatewayAPIError) return refusalMessage(error.details ?? null, fallback);
    return fallback;
}

const VerifyCertificatePanel: React.FC<Props> = ({ idp, onClose }) => {
    const { gatewayClient } = useGateway();
    const { hasPermission } = useAuth();
    const canDeny = hasPermission(AGENT_IDENTITY_WRITE);
    const [pem, setPem] = useState('');
    const [aiSystem, setAiSystem] = useState<PickedAISystem | null>(null);
    const [verifying, setVerifying] = useState(false);
    const [result, setResult] = useState<VerifyCertificateResult | null>(null);
    const [failure, setFailure] = useState<string | null>(null);
    const [denying, setDenying] = useState(false);
    const [reason, setReason] = useState('');
    const [denyBusy, setDenyBusy] = useState(false);
    const [denyFailure, setDenyFailure] = useState<string | null>(null);
    const [denied, setDenied] = useState(false);

    const privateKey = pem.includes('PRIVATE KEY');

    const verify = async () => {
        if (!gatewayClient || !pem.trim() || privateKey) return;
        setVerifying(true);
        setFailure(null);
        setResult(null);
        setDenying(false);
        setDenied(false);
        try {
            setResult(await gatewayClient.verifyIdpCertificate(idp.id, { certificate_pem: pem.trim(), resource_group_id: aiSystem?.id ?? null }));
        } catch (error) {
            console.error('Certificate verification failed:', errorKind(error));
            setFailure(failureText(error, 'The certificate could not be verified.', trustBundleRefusalSentence));
        } finally {
            setPem('');
            setVerifying(false);
        }
    };

    const deny = async () => {
        if (!gatewayClient || !result?.agent || !result.x5t_s256) return;
        const trimmed = reason.trim();
        if (trimmed.length === 0 || trimmed.length > REASON_MAX) return;
        setDenyBusy(true);
        setDenyFailure(null);
        try {
            await gatewayClient.createCertificateDenial(result.agent.id, { x5t_s256: result.x5t_s256, reason: trimmed });
            setDenied(true);
            setDenying(false);
            setReason('');
        } catch (error) {
            setDenyFailure(failureText(error, 'The certificate was not denied.', denialRefusalSentence));
        } finally {
            setDenyBusy(false);
        }
    };

    const close = () => {
        setPem('');
        onClose();
    };

    return (
        <AccessibleDialog
            title="Verify a certificate"
            description={`${idp.name}: what the gateway makes of a client certificate, checked as at authentication. Nothing is recorded.`}
            onClose={close}
            busy={verifying}
            size="lg"
            testId="verify-certificate-panel"
            footer={
                <>
                    <button type="button" onClick={close} className={BUTTON_SECONDARY}>
                        Close
                    </button>
                    <button type="button" onClick={asyncHandler(verify, 'verify certificate')} disabled={verifying || !pem.trim() || privateKey} className={BUTTON_PRIMARY}>
                        {verifying ? <Loader2 className="h-4 w-4 animate-spin" /> : <FileBadge className="h-4 w-4" />}
                        Verify
                    </button>
                </>
            }
        >
            <div>
                <label htmlFor="verify-cert-input" className="mb-1 block text-sm font-medium text-secondary">
                    Certificate chain (PEM: the leaf first, then any intermediates)
                </label>
                <textarea
                    id="verify-cert-input"
                    value={pem}
                    onChange={(e) => setPem(e.target.value)}
                    autoComplete="off"
                    spellCheck={false}
                    autoCorrect="off"
                    autoCapitalize="off"
                    rows={6}
                    className={`${FIELD} font-mono text-xs`}
                    placeholder="-----BEGIN CERTIFICATE-----"
                />
                <p className="mt-1 text-xs text-muted">At most 64 KiB. Kept only until the answer is in. Never paste the private key.</p>
                {privateKey && (
                    <p className="mt-1 text-xs text-red-700" data-testid="verify-cert-private-key">
                        This holds a private key: remove it. Only the certificates are verified.
                    </p>
                )}
            </div>
            <div>
                <label htmlFor="verify-cert-system" className="mb-1 block text-sm font-medium text-secondary">
                    AI System (optional)
                </label>
                <AISystemPicker id="verify-cert-system" value={aiSystem} onChange={setAiSystem} />
                <p className="mt-1 text-xs text-muted">The certificate is judged against this system’s identity policy. Without one, the acting group is resolved as the gateway would.</p>
            </div>

            {failure && (
                <p className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-800 dark:border-red-900 dark:bg-red-950/40 dark:text-red-200" role="alert">
                    {failure}
                </p>
            )}

            {result && (
                <div className="space-y-3">
                    <p className={`text-sm font-medium ${result.verified ? 'text-green-700' : 'text-red-700'}`} data-testid="verify-cert-outcome">
                        {result.verified ? 'Verified' : 'Not verified'}
                    </p>
                    <ol className="divide-y divide-default rounded-md border border-default" data-testid="verify-cert-checks">
                        {result.checks.map((c) => (
                            <li key={c.check} className="flex items-start gap-2 px-3 py-1.5 text-sm" data-testid={`verify-cert-check-${c.check}`} data-status={c.status}>
                                <StatusIcon status={c.status} />
                                <span className="w-44 flex-shrink-0 text-default">{CERTIFICATE_CHECK_LABELS[c.check] ?? c.check}</span>
                                <span className="break-all text-xs text-secondary">{c.detail ?? (c.status === 'skipped' ? 'skipped' : '')}</span>
                            </li>
                        ))}
                    </ol>
                    {result.certificate && (
                        <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-sm" data-testid="verify-cert-certificate">
                            <div className="col-span-2">
                                <dt className="text-xs text-muted">SPIFFE ID</dt>
                                <dd className="font-mono break-all text-default">{result.certificate.spiffe_id ?? 'none'}</dd>
                            </div>
                            <div>
                                <dt className="text-xs text-muted">Valid</dt>
                                <dd className="text-default">
                                    {result.certificate.not_before ?? '?'} → {result.certificate.not_after ?? '?'}
                                </dd>
                            </div>
                            <div>
                                <dt className="text-xs text-muted">Lifetime</dt>
                                <dd className="text-default">{result.certificate.lifetime_s !== null ? `${result.certificate.lifetime_s} s` : '—'}</dd>
                            </div>
                        </dl>
                    )}
                    {result.x5t_s256 && (
                        <div>
                            <p className="text-xs text-muted">Thumbprint (x5t#S256)</p>
                            <code className="block font-mono text-xs break-all text-default" data-testid="verify-cert-x5t">
                                {result.x5t_s256}
                            </code>
                        </div>
                    )}
                    <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
                        <div data-testid="verify-cert-agent">
                            <dt className="text-xs text-muted">Agent</dt>
                            <dd className="text-default">{result.agent ? `${result.agent.name}${result.agent.stands ? '' : ' (does not stand: revoked, suspended or expired)'}` : 'none named'}</dd>
                        </div>
                        <div data-testid="verify-cert-binding">
                            <dt className="text-xs text-muted">Credential binding</dt>
                            <dd className="text-default">{result.credential_binding ? (isCredentialBinding(result.credential_binding) ? BINDING_LABELS[result.credential_binding] : result.credential_binding) : '—'}</dd>
                        </div>
                        <div>
                            <dt className="text-xs text-muted">Acting group</dt>
                            <dd className="text-default">{result.acting_group?.name ?? 'none'}</dd>
                        </div>
                        <div>
                            <dt className="text-xs text-muted">Level · verdict</dt>
                            <dd className="text-default">
                                {result.level ?? 'none'} ·{' '}
                                {result.verdict ? `${result.verdict.outcome}${result.verdict.reason ? ` (${result.verdict.reason})` : ''}${result.verdict.required ? `; requires ${result.verdict.required}` : ''}` : 'none'}
                            </dd>
                        </div>
                    </dl>
                    {result.note && (
                        <p className="text-xs text-secondary" data-testid="verify-cert-note">
                            {result.note}
                        </p>
                    )}

                    {denied && (
                        <p className="text-sm text-green-700 dark:text-green-300" role="status" data-testid="verify-cert-denied">
                            Denied. The certificate is refused on its next request on every gateway instance (within 30 seconds), on open connections too.
                        </p>
                    )}
                    {canDeny && result.agent && result.x5t_s256 && !denied && !denying && (
                        <button type="button" onClick={() => setDenying(true)} className="flex items-center gap-1 rounded-md border border-red-300 px-3 py-1.5 text-sm text-red-700 hover:bg-red-50">
                            <ShieldOff className="h-4 w-4" /> Deny this certificate…
                        </button>
                    )}
                    {denying && result.agent && (
                        <div className="space-y-2 rounded-md border border-red-200 p-3 dark:border-red-900" data-testid="verify-cert-deny">
                            <p className="text-sm text-secondary">
                                Deny this certificate of <strong>{result.agent.name}</strong>: it is refused on its next request. The agent’s next certificate has another thumbprint; to stop the agent itself, revoke or suspend its identity.
                            </p>
                            <label htmlFor="verify-cert-deny-reason" className="block text-sm font-medium text-secondary">
                                Reason <span className="text-red-600">*</span>
                            </label>
                            <textarea id="verify-cert-deny-reason" value={reason} onChange={(e) => setReason(e.target.value)} rows={2} maxLength={REASON_MAX} className={FIELD} />
                            {denyFailure && (
                                <p className="text-sm text-red-700" role="alert">
                                    {denyFailure}
                                </p>
                            )}
                            <div className="flex justify-end gap-2">
                                <button type="button" onClick={() => setDenying(false)} disabled={denyBusy} className={BUTTON_SECONDARY}>
                                    Cancel
                                </button>
                                <button type="button" onClick={asyncHandler(deny, 'deny certificate')} disabled={denyBusy || reason.trim().length === 0} className={BUTTON_DANGER}>
                                    {denyBusy && <Loader2 className="h-4 w-4 animate-spin" />}
                                    Deny
                                </button>
                            </div>
                        </div>
                    )}
                </div>
            )}
        </AccessibleDialog>
    );
};

export default VerifyCertificatePanel;
