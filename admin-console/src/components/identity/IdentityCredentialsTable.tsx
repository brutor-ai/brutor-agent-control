/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The credentials that reached an AI System in a window, each with its kind,
 * level, calls (below policy and refused), its distinct client networks, the
 * network class of its latest call and when it was last seen.
 *
 * Short-lived credentials are grouped as the Control Plane counts them: an
 * agent's X.509-SVIDs once per SPIFFE ID (`x509:<spiffe_id>`) with the
 * number of certificates seen, Brutor tokens once per credential they were
 * exchanged from with the number of tokens. For an agent that presented
 * certificates, the number of its denied certificates is shown (counted by
 * the Control Plane on the item; managed on the agent identity).
 */

import React from 'react';

import { ago } from '../../lib/relativeTime';
import { KIND_LABELS, credentialKey, networkClassText, type IdentityCredential, type IdentityCredentialList } from '../../lib/identityPolicy';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';
import LevelBadge from './LevelBadge';

const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? '' : 's'}`;

/** The SPIFFE ID of a grouped X.509-SVID reference, or null. */
function spiffeIdOf(c: IdentityCredential): string | null {
    if (c.credential_kind !== 'x509_svid' || !c.credential_ref?.startsWith('x509:')) return null;
    return c.credential_ref.slice('x509:'.length).split('#')[0];
}

function nameOf(c: IdentityCredential): string {
    return spiffeIdOf(c) ?? c.api_key_name ?? c.agent_id ?? c.credential_ref ?? KIND_LABELS[c.credential_kind];
}

/** What a grouped row stands for: how many certificates or tokens. */
function countOf(c: IdentityCredential): string | null {
    if (c.credential_kind === 'x509_svid' && c.certificate_count !== null) return plural(c.certificate_count, 'certificate');
    if (c.credential_kind === 'brutor_token' && c.token_count !== null) return plural(c.token_count, 'token');
    return null;
}

const IdentityCredentialsTable: React.FC<{ credentials: IdentityCredentialList; days: number }> = ({ credentials, days }) => (
        <div className={TABLE_CONTAINER}>
            <table className="w-full text-sm" data-testid="identity-credentials">
                <thead className={TABLE_THEAD}>
                    <tr>
                        <th className={TABLE_TH}>Credential</th>
                        <th className={TABLE_TH}>Kind</th>
                        <th className={TABLE_TH}>Level</th>
                        <th className={`${TABLE_TH} text-right`}>Calls (below policy / refused)</th>
                        <th className={`${TABLE_TH} text-right`}>Networks</th>
                        <th className={TABLE_TH}>Last network class</th>
                        <th className={TABLE_TH}>Last seen</th>
                    </tr>
                </thead>
                <tbody className={TABLE_TBODY}>
                    {credentials.items.map((c) => {
                        const count = countOf(c);
                        // Counted by the Control Plane in the list's one query: no call per agent.
                        const deniedCount = c.credential_kind === 'x509_svid' ? c.certificate_denial_count : null;
                        return (
                            <tr key={credentialKey(c)} data-testid={`credential-${c.credential_ref ?? 'no-reference'}`}>
                                <td className="px-3 py-2">
                                    <div className={spiffeIdOf(c) ? 'font-mono text-default break-all' : 'text-default'}>{nameOf(c)}</div>
                                    <div className="text-xs text-muted font-mono break-all">{c.credential_ref ?? 'no reference'}</div>
                                    {count && <div className="text-xs text-secondary">{count} in the last {days} days</div>}
                                    {deniedCount !== null && deniedCount > 0 && c.agent_id && (
                                        <div className="text-xs text-red-700 dark:text-red-300" data-testid={`credential-denials-${c.agent_id}`}>
                                            {plural(deniedCount, 'certificate')} denied (see the agent identity)
                                        </div>
                                    )}
                                </td>
                                <td className="px-3 py-2 text-secondary">{KIND_LABELS[c.credential_kind]}</td>
                                <td className="px-3 py-2">
                                    <LevelBadge level={c.credential_assurance} />
                                </td>
                                <td className="px-3 py-2 text-right text-secondary">
                                    {c.calls} ({c.below_policy_calls} / {c.refused_calls})
                                </td>
                                <td className="px-3 py-2 text-right text-secondary" data-testid={`credential-networks-${c.credential_ref ?? 'no-reference'}`}>
                                    {c.networks}
                                </td>
                                <td className="px-3 py-2 text-secondary" data-testid={`credential-last-class-${c.credential_ref ?? 'no-reference'}`}>
                                    {c.last_network_class ? networkClassText(c.last_network_class) : '—'}
                                </td>
                                <td className="px-3 py-2 text-secondary">{c.last_seen ? <time dateTime={c.last_seen} title={c.last_seen}>{ago(c.last_seen)}</time> : '—'}</td>
                            </tr>
                        );
                    })}
                </tbody>
            </table>
        </div>
);

export default IdentityCredentialsTable;
