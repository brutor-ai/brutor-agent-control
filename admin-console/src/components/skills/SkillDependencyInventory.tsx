/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A version's dependency inventory: what its files declare and lock (parsed,
 * never executed), each dependency with its pinned and hashed flags, the
 * counts, whether every manifest was read, and the publisher trust status.
 * The skill runner never installs a skill's dependencies: this is inventory,
 * not something Brutor fetches.
 */

import React, { useEffect, useState } from 'react';
import { AlertTriangle, Loader2 } from 'lucide-react';
import { useGateway } from '../../hooks/useGateway';
import { errorMessage } from '../../lib/narrow';
import {
    MANIFEST_STATUS_WORDS,
    VERIFICATION_HELP,
    VERIFICATION_LABELS,
    completenessSentence,
    dependencyFlags,
    manifestIncomplete,
    type DependencyInventory,
} from '../../lib/skillProvenance';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';

const FLAG_STYLE: Record<string, string> = {
    unpinned: 'bg-amber-100 text-amber-800',
    unhashed: 'bg-yellow-50 text-yellow-800',
};

const SkillDependencyInventory: React.FC<{ skillId: string }> = ({ skillId }) => {
    const { gatewayClient } = useGateway();
    const [inventory, setInventory] = useState<DependencyInventory | null>(null);
    const [error, setError] = useState('');

    useEffect(() => {
        let cancelled = false;
        gatewayClient.getAgentSkillDependencyInventory(skillId).then(
            (i) => {
                if (cancelled) return;
                setInventory(i);
                setError('');
            },
            (err: unknown) => {
                if (!cancelled) setError(errorMessage(err, 'Failed to load the dependency inventory'));
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, skillId]);

    return (
        <section className="space-y-3" data-testid="skill-inventory">
            <h4 className="text-sm font-semibold text-default">Dependency inventory</h4>
            {!inventory && !error && <Loader2 className="w-5 h-5 text-primary-600 animate-spin" />}
            {error && <p className="text-sm text-red-700" data-testid="skill-inventory-error">{error}</p>}
            {inventory && (
                <>
                    <div className="flex flex-wrap gap-2 text-xs" data-testid="skill-inventory-summary">
                        <span className="px-2 py-1 rounded bg-surface-alt">{inventory.dependency_count} dependenc{inventory.dependency_count === 1 ? 'y' : 'ies'}</span>
                        <span className={`px-2 py-1 rounded ${inventory.unpinned_count > 0 ? FLAG_STYLE.unpinned : 'bg-surface-alt'}`} data-testid="skill-inventory-unpinned">{inventory.unpinned_count} unpinned</span>
                        <span className={`px-2 py-1 rounded ${inventory.unhashed_count > 0 ? FLAG_STYLE.unhashed : 'bg-surface-alt'}`} data-testid="skill-inventory-unhashed">{inventory.unhashed_count} unhashed</span>
                        <span className="px-2 py-1 rounded bg-surface-alt" data-testid="skill-inventory-trust" title={VERIFICATION_HELP}>
                            Publisher trust: {VERIFICATION_LABELS[inventory.publisher_trust] ?? inventory.publisher_trust}
                        </span>
                    </div>
                    {inventory.signature_files.length > 0 && (
                        <p className="text-xs text-muted" data-testid="skill-inventory-signatures">
                            Signature or attestation files found ({inventory.signature_files.join(', ')}). They are not verified in this release: the publisher stays unverified.
                        </p>
                    )}
                    <p className={`text-xs flex items-start gap-1.5 ${inventory.complete ? 'text-muted' : 'text-amber-800'}`} data-testid="skill-inventory-completeness">
                        {!inventory.complete && <AlertTriangle className="w-3.5 h-3.5 mt-0.5 shrink-0" aria-hidden="true" />}
                        <span>{completenessSentence(inventory)}</span>
                    </p>
                    {!inventory.stored && (
                        <p className="text-xs text-muted" data-testid="skill-inventory-unstored">
                            A draft&apos;s inventory is computed and not stored: validate the version to bind it to its content hash.
                        </p>
                    )}

                    <div className="space-y-1" data-testid="skill-inventory-manifests">
                        <h5 className="text-xs font-semibold text-default">Manifests</h5>
                        {inventory.manifests.length === 0 ? (
                            <p className="text-xs text-muted">No dependency manifest in this version&apos;s files.</p>
                        ) : (
                            <ul className="space-y-0.5">
                                {inventory.manifests.map((m) => (
                                    <li key={m.path} className="text-xs flex flex-wrap gap-2" data-testid="skill-inventory-manifest">
                                        <code className="font-mono">{m.path}</code>
                                        <span className="text-muted">{m.kind}</span>
                                        <span className={manifestIncomplete(m) ? 'text-amber-800' : 'text-muted'}>{MANIFEST_STATUS_WORDS[m.status]}</span>
                                        {m.error && <span className="font-mono text-red-700">{m.error}</span>}
                                        {m.flags.length > 0 && <span className="text-muted">{m.flags.join(', ')}</span>}
                                    </li>
                                ))}
                            </ul>
                        )}
                    </div>

                    {inventory.dependencies.length > 0 && (
                        <div className={`overflow-x-auto ${TABLE_CONTAINER}`}>
                            <table className="min-w-full text-xs">
                                <thead className={TABLE_THEAD}>
                                    <tr>
                                        <th className={TABLE_TH}>Package</th>
                                        <th className={TABLE_TH}>Spec</th>
                                        <th className={TABLE_TH}>Scope</th>
                                        <th className={TABLE_TH}>Locked by</th>
                                        <th className={TABLE_TH}>File</th>
                                        <th className={TABLE_TH}>Flags</th>
                                    </tr>
                                </thead>
                                <tbody className={TABLE_TBODY}>
                                    {inventory.dependencies.map((d, i) => (
                                        <tr key={`${d.ecosystem}-${d.name}-${d.source_file ?? ''}-${d.line ?? ''}-${i}`} data-testid="skill-inventory-dependency">
                                            <td className="px-4 py-3 font-mono">{d.name} <span className="text-muted">({d.ecosystem})</span></td>
                                            <td className="px-4 py-3 font-mono">{d.version_spec ?? ''}</td>
                                            <td className="px-4 py-3">{d.scope}</td>
                                            <td className="px-4 py-3 font-mono break-all">{d.locked_by ?? ''}</td>
                                            <td className="px-4 py-3 font-mono break-all">{d.source_file ?? ''}{d.line != null ? `:${d.line}` : ''}</td>
                                            <td className="px-4 py-3 space-x-1">
                                                {dependencyFlags(d).map((f) => (
                                                    <span key={f} className={`px-1.5 py-0.5 rounded ${FLAG_STYLE[f] ?? 'bg-gray-100 text-gray-700'}`} data-testid={`dependency-flag-${f.split(' ')[0]}`}>{f}</span>
                                                ))}
                                            </td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    )}
                    <p className="text-xs text-muted">
                        The files are parsed, never executed, and nothing of a URL is kept (only its kind). The skill runner never installs a skill&apos;s dependencies: a declared dependency is
                        inventory, and the admission policy&apos;s dependency check (off by default) decides whether an unpinned or unhashed one blocks publication.
                    </p>
                </>
            )}
        </section>
    );
};

export default SkillDependencyInventory;
