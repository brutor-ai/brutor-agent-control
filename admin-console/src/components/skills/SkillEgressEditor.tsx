/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState } from 'react';
import { Globe, Plus, Trash2, ShieldOff } from 'lucide-react';
import type { SkillEgressRule } from '../../lib/agentSkillTypes';
import { rowsToRules, toRows, type EgressRow as Row } from '../../lib/skillEgress';
import { asyncHandler } from '../../lib/asyncSafe';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';
import { RoleButton } from '../common/RoleButton';

/**
 * A skill version's egress allow-list: where its scripts may connect.
 *
 * The default is an empty list, which allows no network at all. Each row
 * allows one destination (a DNS host, `*.example.com` for every name below
 * it, or a network in CIDR form) on the ports it lists. The Control Plane
 * validates the list and stores it canonical; this editor only shapes it:
 * an internationalised host name is turned into its `xn--` form, as the
 * Control Plane expects. Read-only once the version is not a draft (the
 * list is part of the version's content). Private destinations are
 * operator-only: the operator declares the private networks and names skills
 * may reach for the installation (BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS,
 * read by the Control Plane and the skill runner), and the Control Plane
 * refuses a rule that reaches a private destination outside them, saying so.
 */

interface Props {
    rules: SkillEgressRule[] | undefined;
    readOnly: boolean;
    saving?: boolean;
    /** Save the list (draft) or, in create mode, keep it for the create call. */
    onSave?: (rules: SkillEgressRule[]) => Promise<void> | void;
    saveLabel?: string;
}

const SkillEgressEditor: React.FC<Props> = ({ rules, readOnly, saving, onSave, saveLabel = 'Save network access' }) => {
    // Initialised from `rules`; the panel remounts the editor (its `key`)
    // when the skill or its saved list changes.
    const [rows, setRows] = useState<Row[]>(() => toRows(rules));
    const [error, setError] = useState<string | null>(null);
    const [dirty, setDirty] = useState(false);

    const change = (i: number, patch: Partial<Row>) => {
        setRows((prev) => prev.map((r, j) => (j === i ? { ...r, ...patch } : r)));
        setDirty(true);
    };

    const save = async () => {
        const result = rowsToRules(rows);
        if ('error' in result) {
            setError(result.error);
            return;
        }
        setError(null);
        await onSave?.(result.rules);
        setDirty(false);
    };

    return (
        <div className="space-y-3" data-testid="skill-egress-editor">
            <p className="text-sm text-secondary">
                Where this version&apos;s scripts may connect. With no rule they have no network at all.
                The skill runner sends every connection through its egress proxy, which allows only these
                destinations.
            </p>
            <p className="text-xs text-secondary" data-testid="skill-egress-operator-only">
                A rule may name any public destination. Private destinations (such as 10.0.0.0/8, fd00::/8
                or *.svc.cluster.local) are operator-only: a rule reaches one only inside the private networks
                and names the operator declared for this installation with{' '}
                <code className="font-mono">BRUTOR_SKILL_RUNNER_EGRESS_PRIVATE_NETWORKS</code>: a rule
                outside them is refused, and by default none is declared. A name reaches a private address
                only when the operator declared the name and the address lies in a declared network; a cloud
                metadata address only when the operator declared exactly that address; loopback never.
            </p>
            {rows.length === 0 ? (
                <div className="flex items-center space-x-2 px-3 py-2 text-sm text-secondary bg-surface-alt border border-default rounded-md">
                    <ShieldOff className="w-4 h-4" />
                    <span>No network: the scripts of this version cannot connect anywhere.</span>
                </div>
            ) : (
                <div className={TABLE_CONTAINER}>
                <table className="w-full text-sm">
                    <thead className={TABLE_THEAD}>
                        <tr>
                            <th className={`${TABLE_TH} w-28`}>Kind</th>
                            <th className={TABLE_TH}>Host or network</th>
                            <th className={`${TABLE_TH} w-40`}>Ports</th>
                            <th className={`${TABLE_TH} w-8`} />
                        </tr>
                    </thead>
                    <tbody className={TABLE_TBODY}>
                        {rows.map((row, i) => (
                            <tr key={i}>
                                <td className="px-4 py-2">
                                    <select
                                        aria-label={`Kind of rule ${i + 1}`}
                                        value={row.kind}
                                        disabled={readOnly}
                                        onChange={(e) => change(i, { kind: e.target.value as Row['kind'] })}
                                        className="w-full px-2 py-1.5 border border-strong rounded-md bg-input"
                                    >
                                        <option value="host">Host</option>
                                        <option value="cidr">Network</option>
                                    </select>
                                </td>
                                <td className="px-4 py-2">
                                    <input
                                        aria-label={`Host or network of rule ${i + 1}`}
                                        value={row.value}
                                        disabled={readOnly}
                                        onChange={(e) => change(i, { value: e.target.value })}
                                        placeholder={row.kind === 'host' ? 'api.example.com or *.example.com' : '8.8.4.0/24'}
                                        className="w-full px-2 py-1.5 font-mono border border-strong rounded-md bg-input"
                                    />
                                </td>
                                <td className="px-4 py-2">
                                    <input
                                        aria-label={`Ports of rule ${i + 1}`}
                                        value={row.ports}
                                        disabled={readOnly}
                                        onChange={(e) => change(i, { ports: e.target.value })}
                                        placeholder="443"
                                        className="w-full px-2 py-1.5 font-mono border border-strong rounded-md bg-input"
                                    />
                                </td>
                                <td className="px-4 py-2">
                                    {!readOnly && (
                                        <button
                                            type="button"
                                            aria-label={`Remove rule ${i + 1}`}
                                            onClick={() => { setRows((prev) => prev.filter((_, j) => j !== i)); setDirty(true); }}
                                            className="p-1 text-muted hover:text-red-600"
                                        >
                                            <Trash2 className="w-4 h-4" />
                                        </button>
                                    )}
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
                </div>
            )}
            {error && <p role="alert" className="text-sm text-red-600">{error}</p>}
            {!readOnly && (
                <div className="flex items-center justify-between pt-2">
                    <button
                        type="button"
                        onClick={() => { setRows((prev) => [...prev, { kind: 'host', value: '', ports: '443' }]); setDirty(true); }}
                        className="px-3 py-1.5 text-xs font-medium text-primary-700 bg-primary-50 hover:bg-primary-100 rounded-md flex items-center space-x-1"
                    >
                        <Plus className="w-3.5 h-3.5" /><span>Add destination</span>
                    </button>
                    {onSave && (
                        <RoleButton needs="agent_skill:update"
                            type="button"
                            onClick={asyncHandler(save, 'click')}
                            disabled={saving || !dirty}
                            className="px-4 py-2 text-sm font-medium bg-primary text-white rounded-md hover:bg-primary-600 disabled:opacity-50 flex items-center space-x-1"
                        >
                            <Globe className="w-4 h-4" /><span>{saving ? 'Saving…' : saveLabel}</span>
                        </RoleButton>
                    )}
                </div>
            )}
        </div>
    );
};

export default SkillEgressEditor;
