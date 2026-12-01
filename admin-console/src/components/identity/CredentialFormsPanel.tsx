/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The credential forms of an AI System, on its identity view: what this
 * installation offers the tenant (and why a form is not offered: the token
 * exchange has no signing key, the gateway runs no mutual-TLS listener, the
 * forwarded-certificate self-test has not passed, the gateway could not be
 * asked) and, for each agent of the system, which forms it can present and
 * why not (its credential binding, its issuer, the issuer's trust bundle,
 * pinned claims). With the level the system requires in production, this is
 * what turns the lifecycle gate's "level cannot be presented" into the
 * setting to change.
 */

import React, { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Loader2, XCircle } from 'lucide-react';

import { useAuth } from '../../hooks/useAuth';
import { runBackground } from '../../lib/asyncSafe';
import { refusalMessage } from '../../lib/serverRefusal';
import { BINDING_LABELS } from '../../lib/credentialBinding';
import { ASSURANCE_LEVELS, LEVEL_LABELS } from '../../lib/identityPolicy';
import { SELF_TEST_TEXT, agentFormReasonText, notOfferedText, type CredentialForms } from '../../lib/credentialForms';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';
import LevelBadge from './LevelBadge';

const CapabilitiesLine: React.FC<{ forms: CredentialForms }> = ({ forms }) => {
    const c = forms.capabilities;
    if (!c) {
        return (
            <p className="text-xs text-amber-800 dark:text-amber-200" data-testid="forms-capabilities">
                The gateway could not be asked what it runs: no certificate form is offered until it answers.
            </p>
        );
    }
    const parts = [
        c.mtls_listener ? `Mutual-TLS listener${c.mtls_public_url ? ` at ${c.mtls_public_url}` : ''}` : 'No mutual-TLS listener',
        c.forwarded_client_cert === 'off'
            ? 'no forwarded client certificate'
            : `forwarded client certificates (${c.forwarded_client_cert}), self-test ${SELF_TEST_TEXT[c.forwarded_self_test] ?? c.forwarded_self_test}`,
        c.dpop ? 'DPoP accepted' : 'DPoP not accepted',
    ];
    return (
        <p className="text-xs text-secondary" data-testid="forms-capabilities">
            Gateway{c.replica_id ? ` (replica ${c.replica_id})` : ''}: {parts.join('; ')}.
        </p>
    );
};

const CredentialFormsPanel: React.FC<{ aiSystemId: string }> = ({ aiSystemId }) => {
    const { gatewayClient } = useAuth();
    const [forms, setForms] = useState<CredentialForms | null>(null);
    const [error, setError] = useState<string | null>(null);

    const load = useCallback(
        () =>
            gatewayClient
                ? gatewayClient.fetchCredentialForms(aiSystemId).then(
                      (read) => {
                          setForms(read);
                          setError(null);
                      },
                      (err: unknown) => setError(refusalMessage(err, 'Failed to load the credential forms of this AI System')),
                  )
                : Promise.resolve(),
        [gatewayClient, aiSystemId],
    );

    useEffect(() => {
        runBackground(load(), 'credential forms');
    }, [load]);

    const required = forms?.required ?? null;
    const atRequired = (form: string) => {
        const offer = forms?.forms.find((f) => f.form === form);
        return !!offer && !!required && offer.offered && ASSURANCE_LEVELS.indexOf(offer.level) >= ASSURANCE_LEVELS.indexOf(required);
    };
    const able = forms ? forms.agents.filter((a) => a.forms.some((f) => f.presentable && atRequired(f.form))).length : 0;

    return (
        <section className="space-y-2" data-testid="credential-forms">
            <h3 className="text-sm font-semibold text-default">Credential forms</h3>
            {error && (
                <p className="text-sm text-red-700" data-testid="forms-error">
                    {error}
                </p>
            )}
            {!forms && !error && (
                <p className="flex items-center gap-2 text-xs text-muted">
                    <Loader2 className="h-3.5 w-3.5 animate-spin" /> Loading…
                </p>
            )}
            {forms && (
                <>
                    <CapabilitiesLine forms={forms} />
                    {required && (
                        <p className="text-sm text-secondary" data-testid="forms-required">
                            {forms.stage ? `In ${forms.stage}, ` : ''}this system requires {LEVEL_LABELS[required]}: {able} of {forms.total} agents can present{' '}
                            {LEVEL_LABELS[required]}.
                            {able < forms.total && ' The others are listed with why not: change their credential binding, their issuer or its trust bundle.'}
                        </p>
                    )}
                    <ul className="space-y-1 text-sm">
                        {forms.forms.map((f) => (
                            <li key={f.form} className="flex flex-wrap items-center gap-2" data-testid={`forms-offer-${f.form}`}>
                                {f.offered ? <CheckCircle2 className="h-4 w-4 text-green-600" aria-hidden="true" /> : <XCircle className="h-4 w-4 text-muted" aria-hidden="true" />}
                                <span className="text-default">{f.label}</span>
                                <LevelBadge level={f.level} />
                                <span className="text-xs text-secondary">{f.offered ? 'Offered' : `Not offered: ${notOfferedText(f, forms.capabilities)}`}</span>
                            </li>
                        ))}
                    </ul>
                    {forms.agents.length > 0 && (
                        <div className={TABLE_CONTAINER}>
                            <table className="w-full text-sm" data-testid="forms-agents">
                                <thead className={TABLE_THEAD}>
                                    <tr>
                                        <th className={TABLE_TH}>Agent</th>
                                        <th className={TABLE_TH}>Binding</th>
                                        <th className={TABLE_TH}>Forms it can present, and why not</th>
                                    </tr>
                                </thead>
                                <tbody className={TABLE_TBODY}>
                                    {forms.agents.map((a) => (
                                        <tr key={a.agent_id} data-testid={`forms-agent-${a.agent_id}`}>
                                            <td className="px-3 py-2 align-top text-default">{a.name}</td>
                                            <td className="px-3 py-2 align-top text-xs text-secondary">{BINDING_LABELS[a.credential_binding]}</td>
                                            <td className="px-3 py-2 align-top">
                                                <ul className="space-y-0.5 text-xs">
                                                    {a.forms.map((v) => {
                                                        const label = forms.forms.find((f) => f.form === v.form)?.label ?? v.form;
                                                        return (
                                                            <li key={v.form} data-testid={`forms-agent-${a.agent_id}-${v.form}`} data-presentable={v.presentable ? 'true' : 'false'} className={v.presentable ? 'text-default' : 'text-secondary'}>
                                                                {v.presentable ? '✓' : '✗'} {label}
                                                                {!v.presentable && v.reasons.length > 0 && <>: {agentFormReasonText(v.reasons)}</>}
                                                            </li>
                                                        );
                                                    })}
                                                </ul>
                                            </td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    )}
                </>
            )}
        </section>
    );
};

export default CredentialFormsPanel;
