/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "Verify a token": paste a workload token (or, for an AWS IAM issuer, the
 * signed request an agent sends to the token exchange) and see what the
 * gateway makes of it: each check in order, the agent it names, the acting
 * group, the credential level and the verdict. Nothing is recorded: the
 * gateway verifies it without side effects.
 *
 * The token is a credential. It lives in the field's state only: the field
 * has no name (no form autofill), is not remembered or spell-checked, and is
 * emptied once the answer is in and when the panel closes. Nothing of it is
 * written to browser storage, the URL, the console or the clipboard, and a
 * failure is shown by what the server said, never by the error's own text.
 */

import React, { useState } from 'react';
import { CheckCircle2, CircleSlash, Loader2, ShieldCheck, X, XCircle } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import AISystemPicker, { type PickedAISystem } from '../ai-systems/AISystemPicker';
import { asyncHandler } from '../../lib/asyncSafe';
import { errorKind } from '../../lib/narrow';
import { refusalMessage, serverRefusal } from '../../lib/serverRefusal';
import { GatewayAPIError } from '../../lib/gatewayApi/base';
import {
    identityRefusalSentence,
    isExchangeOnly,
    workloadKindOf,
    type VerifyCheck,
    type VerifyTokenResult,
} from '../../lib/workloadPresets';

interface VerifyTokenPanelProps {
    idp: { id: string; name: string; workload_kind?: string | null };
    onClose: () => void;
}

const CHECK_LABELS: Record<string, string> = {
    format: 'Format',
    idp: 'Identity provider',
    issuer: 'Issuer',
    key: 'Signing key',
    algorithm: 'Algorithm',
    signature: 'Signature',
    audience: 'Audience',
    expiry: 'Expiry',
    not_before: 'Not before',
    issued_at: 'Issued at',
    lifetime: 'Lifetime',
    subject: 'Subject',
    spiffe_id: 'SPIFFE ID',
    trust_domain: 'Trust domain',
    aws_request: 'AWS request',
    aws_sts: 'AWS STS',
    aws_principal: 'AWS principal',
    agent: 'Agent',
    required_claims: 'Pinned claims',
    acting_group: 'Acting group',
    policy: 'Identity policy',
};

const StatusIcon: React.FC<{ status: VerifyCheck['status'] }> = ({ status }) =>
    status === 'pass' ? (
        <CheckCircle2 className="w-4 h-4 text-green-600 flex-shrink-0" aria-label="pass" />
    ) : status === 'fail' ? (
        <XCircle className="w-4 h-4 text-red-600 flex-shrink-0" aria-label="fail" />
    ) : (
        <CircleSlash className="w-4 h-4 text-muted flex-shrink-0" aria-label="skipped" />
    );

/** What to show for a failed verification: the server's words, never the error's own text (which could carry the request). */
function failureText(error: unknown): string {
    const coded = serverRefusal(error);
    if (coded) return identityRefusalSentence(coded);
    if (error instanceof GatewayAPIError) return refusalMessage(error.details ?? null, 'The token could not be verified.');
    return 'The token could not be verified.';
}

const VerifyTokenPanel: React.FC<VerifyTokenPanelProps> = ({ idp, onClose }) => {
    const { gatewayClient } = useGateway();
    const [token, setToken] = useState('');
    const [aiSystem, setAiSystem] = useState<PickedAISystem | null>(null);
    const [verifying, setVerifying] = useState(false);
    const [result, setResult] = useState<VerifyTokenResult | null>(null);
    const [failure, setFailure] = useState<string | null>(null);
    const kind = workloadKindOf(idp);

    const verify = async () => {
        if (!gatewayClient || !token.trim()) return;
        setVerifying(true);
        setFailure(null);
        setResult(null);
        try {
            setResult(await gatewayClient.verifyIdpToken(idp.id, { token: token.trim(), resource_group_id: aiSystem?.id ?? null }));
        } catch (error) {
            console.error('Token verification failed:', errorKind(error));
            setFailure(failureText(error));
        } finally {
            // The token is not kept once it has been verified.
            setToken('');
            setVerifying(false);
        }
    };

    const close = () => {
        setToken('');
        onClose();
    };

    return (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50 p-4">
            <div className="bg-surface rounded-lg shadow-xl max-w-3xl w-full max-h-[90vh] flex flex-col" role="dialog" aria-labelledby="verify-token-title">
                <div className="flex items-center justify-between px-6 py-4 border-b flex-shrink-0">
                    <div className="flex items-center space-x-3">
                        <ShieldCheck className="w-6 h-6 text-primary-600" />
                        <div>
                            <h3 id="verify-token-title" className="text-lg font-semibold text-default">Verify a token</h3>
                            <p className="text-sm text-secondary">{idp.name}: what the gateway makes of a token, checked as at authentication. Nothing is recorded.</p>
                        </div>
                    </div>
                    <button onClick={close} aria-label="Close the panel" className="p-2 hover:bg-surface-raised rounded-md transition-colors">
                        <X className="w-5 h-5 text-muted" />
                    </button>
                </div>

                <div className="scroll-region p-6 space-y-4">
                    <div>
                        <label htmlFor="verify-token-input" className="block text-sm font-medium text-secondary mb-1">
                            Token{kind === 'aws_iam' ? ' (the signed request the agent sends to the token exchange)' : ''}
                        </label>
                        <textarea
                            id="verify-token-input"
                            value={token}
                            onChange={(e) => setToken(e.target.value)}
                            autoComplete="off"
                            spellCheck={false}
                            autoCorrect="off"
                            autoCapitalize="off"
                            rows={4}
                            className="w-full px-3 py-2 border border-strong rounded-md font-mono text-xs focus:outline-none focus:ring-2 focus:ring-blue-500"
                            placeholder="eyJ…"
                        />
                        <p className="text-xs text-muted mt-1">Kept only until the answer is in: the field is then emptied, and nothing of the token is stored.</p>
                    </div>
                    <div>
                        <label htmlFor="verify-token-system" className="block text-sm font-medium text-secondary mb-1">
                            AI System (optional)
                        </label>
                        <AISystemPicker id="verify-token-system" value={aiSystem} onChange={setAiSystem} />
                        <p className="text-xs text-muted mt-1">
                            The token is judged against this system&apos;s identity policy. Without one, the acting group is resolved as the gateway would.
                        </p>
                    </div>

                    {failure && (
                        <div className="p-3 rounded-md bg-red-50 border border-red-200 text-sm text-red-800" role="alert">
                            {failure}
                        </div>
                    )}

                    {result && (
                        <div className="space-y-3">
                            <p className={`text-sm font-medium ${result.verified ? 'text-green-700' : 'text-red-700'}`} data-testid="verify-outcome">
                                {result.verified ? 'Verified' : 'Not verified'}
                            </p>
                            {result.usableOn && (
                                <p className="text-xs text-secondary" data-testid="verify-usable-on">
                                    {result.usableOn === 'token_exchange_only'
                                        ? 'Usable at the token exchange only: the agent trades it for a short-lived gateway token.'
                                        : 'Usable on governed routes.'}
                                </p>
                            )}
                            {isExchangeOnly(kind) && !result.usableOn && (
                                <p className="text-xs text-secondary">Tokens of this provider are accepted only by the token exchange.</p>
                            )}
                            <ol className="border border-default rounded-md divide-y divide-default" data-testid="verify-checks">
                                {result.checks.map((c) => (
                                    <li key={c.check} className="flex items-start gap-2 px-3 py-1.5 text-sm" data-testid={`verify-check-${c.check}`} data-status={c.status}>
                                        <StatusIcon status={c.status} />
                                        <span className="w-36 flex-shrink-0 text-default">{CHECK_LABELS[c.check] ?? c.check}</span>
                                        <span className="text-xs text-secondary break-all">{c.detail ?? (c.status === 'skipped' ? 'skipped' : '')}</span>
                                    </li>
                                ))}
                            </ol>
                            <dl className="grid grid-cols-2 gap-x-4 gap-y-2 text-sm">
                                <div data-testid="verify-agent">
                                    <dt className="text-xs text-muted">Agent</dt>
                                    <dd className="text-default">
                                        {result.agent ? `${result.agent.name}${result.agent.stands ? '' : ' (does not stand: revoked, suspended or expired)'}` : 'none named'}
                                    </dd>
                                </div>
                                <div data-testid="verify-acting-group">
                                    <dt className="text-xs text-muted">Acting group</dt>
                                    <dd className="text-default">{result.actingGroup?.name ?? 'none'}</dd>
                                </div>
                                <div data-testid="verify-level">
                                    <dt className="text-xs text-muted">Credential level</dt>
                                    <dd className="text-default">{result.level ?? 'none'}</dd>
                                </div>
                                <div data-testid="verify-verdict">
                                    <dt className="text-xs text-muted">Verdict</dt>
                                    <dd className="text-default">
                                        {result.verdict
                                            ? `${result.verdict.outcome}${result.verdict.reason ? ` (${result.verdict.reason})` : ''}${result.verdict.required ? `; requires ${result.verdict.required}` : ''}`
                                            : 'none'}
                                    </dd>
                                </div>
                            </dl>
                            {result.claims && (
                                <dl className="text-xs grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 font-mono" data-testid="verify-claims">
                                    {Object.entries(result.claims).map(([name, value]) => (
                                        <React.Fragment key={name}>
                                            <dt className="text-muted">{name}</dt>
                                            <dd className="text-default break-all">{Array.isArray(value) ? value.join(', ') : String(value)}</dd>
                                        </React.Fragment>
                                    ))}
                                </dl>
                            )}
                        </div>
                    )}
                </div>

                <div className="px-6 py-4 bg-surface-alt border-t flex justify-end gap-2 rounded-b-lg flex-shrink-0">
                    <button onClick={close} className="px-4 py-2 text-sm border border-strong rounded-md text-secondary">
                        Close
                    </button>
                    <button
                        onClick={asyncHandler(verify, 'click')}
                        disabled={verifying || !token.trim()}
                        className="px-4 py-2 text-sm text-white bg-primary-600 rounded-md hover:bg-primary-700 disabled:opacity-50 flex items-center gap-2"
                    >
                        {verifying && <Loader2 className="w-4 h-4 animate-spin" />}
                        Verify
                    </button>
                </div>
            </div>
        </div>
    );
};

export default VerifyTokenPanel;
