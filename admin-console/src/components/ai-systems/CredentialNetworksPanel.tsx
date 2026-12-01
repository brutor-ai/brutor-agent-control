/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Governance → Identity → Networks: where an AI System's credentials were
 * used from.
 *
 * The Core Gateway records, per credential, every network (the /24 or /48
 * of the client address, never the address) with its class and label, and
 * every client (product and major version from the user agent) it was used
 * by. The identity detector raises its findings from them. The panel lists
 * each credential (API keys always; workload credentials too, the detector
 * watching them when the policy includes them) with its networks, newest
 * first, and its clients, counts the system's open identity findings, and,
 * where the production floor is lowered to network-bound keys, states that
 * the network findings cannot be switched off.
 */

import React, { useCallback, useEffect, useState } from 'react';

import { useAuth } from '../../hooks/useAuth';
import { runBackground } from '../../lib/asyncSafe';
import { errorMessage } from '../../lib/narrow';
import { ago } from '../../lib/relativeTime';
import {
    IDENTITY_FINDINGS,
    IDENTITY_FINDING_LABELS,
    NETWORK_FINDINGS_GUARDRAIL_STATEMENT,
    networkClassText,
    type CredentialSightings,
    type CredentialSightingsList,
    type IdentitySummary,
} from '../../lib/identityPolicy';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';

interface Props {
    aiSystemId: string;
    /** The system's identity summary (its open findings and whether the floor is lowered), when read. */
    summary: IdentitySummary | null;
    /** The window, in days. */
    days: number;
}

function Seen({ iso }: { iso: string | null }) {
    return iso ? (
        <time dateTime={iso} title={iso}>
            {ago(iso)}
        </time>
    ) : (
        <>—</>
    );
}

const classText = networkClassText;

function credentialName(item: CredentialSightings): string {
    if (item.credential_class === 'key') return item.api_key_name ?? item.api_key_id ?? item.credential_ref;
    return item.agent_identity_id ? `Agent identity ${item.agent_identity_id}` : item.credential_ref;
}

function credentialKind(item: CredentialSightings): string {
    if (item.credential_class === 'workload') return 'workload credential';
    return item.bound ? 'API key, bound to networks' : 'API key, not bound';
}

const CredentialNetworksPanel: React.FC<Props> = ({ aiSystemId, summary, days }) => {
    const { gatewayClient } = useAuth();
    const [list, setList] = useState<CredentialSightingsList | null>(null);
    const [error, setError] = useState<string | null>(null);

    const load = useCallback(
        () =>
            gatewayClient.fetchIdentityNetworks(aiSystemId, { days }).then(
                (answer) => {
                    setList(answer);
                    setError(null);
                },
                (err: unknown) => setError(errorMessage(err, 'Failed to load where the credentials of this AI System were used from')),
            ),
        [gatewayClient, aiSystemId, days],
    );

    useEffect(() => {
        runBackground(load(), 'credential networks');
    }, [load]);

    return (
        <section className="space-y-2 text-sm" data-testid="identity-networks-panel">
            <h3 className="text-sm font-semibold text-default">Networks</h3>
            <p className="text-xs text-muted">
                Where each credential of this AI System was used from in the last {days} days: the network (a /24 or /48, never the
                address), its class and label, and the clients that used it.
            </p>
            {summary && (
                <div className="space-y-1" data-testid="identity-network-findings">
                    <p className="text-secondary">
                        {summary.networks.distinct} distinct {summary.networks.distinct === 1 ? 'network' : 'networks'}
                        {Object.keys(summary.networks.by_class).length > 0 &&
                            ` (${Object.entries(summary.networks.by_class)
                                .map(([cls, n]) => `${classText(cls)}: ${n}`)
                                .join(', ')})`}
                        .
                    </p>
                    <p className="text-secondary">
                        Open identity findings:{' '}
                        {IDENTITY_FINDINGS.map((finding) => `${IDENTITY_FINDING_LABELS[finding]}: ${summary.open_findings[finding]}`).join(' · ')}
                        {` · Partner findings: ${summary.open_findings.external}`}. They are in the Assurance Inbox.
                    </p>
                    {summary.network_findings_guarded && (
                        <p className="text-amber-800" data-testid="identity-network-findings-always-on">
                            {NETWORK_FINDINGS_GUARDRAIL_STATEMENT}
                        </p>
                    )}
                </div>
            )}
            {error && <p className="text-sm text-red-700">{error}</p>}
            {list && list.items.length === 0 && (
                <p className="text-muted" data-testid="identity-networks-empty">
                    No credential of this AI System was used in the last {days} days.
                </p>
            )}
            {list && list.items.length > 0 && (
                <div className={TABLE_CONTAINER}>
                    <table className="w-full text-sm" data-testid="identity-networks">
                        <thead className={TABLE_THEAD}>
                            <tr>
                                <th className={TABLE_TH}>Credential</th>
                                <th className={TABLE_TH}>Network</th>
                                <th className={TABLE_TH}>Class</th>
                                <th className={TABLE_TH}>Label</th>
                                <th className={`${TABLE_TH} text-right`}>Calls</th>
                                <th className={TABLE_TH}>First seen</th>
                                <th className={TABLE_TH}>Last seen</th>
                            </tr>
                        </thead>
                        <tbody className={TABLE_TBODY}>
                            {list.items.map((item) => {
                                const rows = item.networks.length > 0 ? item.networks : [null];
                                return (
                                    <React.Fragment key={item.credential_ref}>
                                        {rows.map((network, i) => (
                                            <tr key={network?.source_network ?? 'none'} data-testid={i === 0 ? `identity-networks-${item.credential_ref}` : undefined}>
                                                <td className="px-3 py-2 align-top">
                                                    {i === 0 && (
                                                        <>
                                                            <div className="text-default">{credentialName(item)}</div>
                                                            <div className="text-xs text-muted">
                                                                {credentialKind(item)}
                                                                {item.client_labels.length > 0 && (
                                                                    <>
                                                                        {' · clients: '}
                                                                        {item.client_labels.map((c) => (
                                                                            <span key={c.client_label} className="font-mono" title={`${c.calls} calls, last ${c.last_seen ?? 'unknown'}`}>
                                                                                {c.client_label}{' '}
                                                                            </span>
                                                                        ))}
                                                                    </>
                                                                )}
                                                            </div>
                                                            {(item.networks_total > item.networks.length || item.client_labels_total > item.client_labels.length) && (
                                                                <div className="text-xs text-muted" data-testid={`identity-networks-more-${item.credential_ref}`}>
                                                                    {`Showing the newest ${item.networks.length} of ${item.networks_total} networks, ${item.client_labels.length} of ${item.client_labels_total} clients`}
                                                                </div>
                                                            )}
                                                        </>
                                                    )}
                                                </td>
                                                {network ? (
                                                    <>
                                                        <td className="px-3 py-2 font-mono">{network.source_network}</td>
                                                        <td className="px-3 py-2 text-secondary">
                                                            {classText(network.network_class)}
                                                            {network.expected && <span className="ml-1 text-xs text-muted">(expected)</span>}
                                                        </td>
                                                        <td className="px-3 py-2 text-secondary font-mono">{network.network_label ?? '—'}</td>
                                                        <td className="px-3 py-2 text-right text-secondary">{network.calls}</td>
                                                        <td className="px-3 py-2 text-secondary"><Seen iso={network.first_seen} /></td>
                                                        <td className="px-3 py-2 text-secondary"><Seen iso={network.last_seen} /></td>
                                                    </>
                                                ) : (
                                                    <td className="px-3 py-2 text-muted" colSpan={6}>
                                                        No network recorded (calls without a client address).
                                                    </td>
                                                )}
                                            </tr>
                                        ))}
                                    </React.Fragment>
                                );
                            })}
                        </tbody>
                    </table>
                </div>
            )}
            {list && list.total > list.items.length && (
                <p className="text-xs text-muted">Showing the {list.items.length} most recently used credentials of {list.total}.</p>
            )}
        </section>
    );
};

export default CredentialNetworksPanel;
