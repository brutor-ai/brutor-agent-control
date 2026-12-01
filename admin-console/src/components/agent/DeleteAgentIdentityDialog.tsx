/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Deleting an agent identity, confirmed by typing its name.
 *
 * The dialog says what a delete does before it is made: the identity is kept
 * as a tombstone (runs, releases, approval history, holds and evidence go on
 * naming it), its grants and resource-group memberships are removed, its API
 * keys are revoked, and the gateways stop authenticating it at once. A delete
 * the Control Plane refuses because runs or holds of the identity are open
 * (`agent_identity_in_use`) stays in the dialog, with what refused it.
 */

import React, { useState } from 'react';
import { Loader2, Trash2, X } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import type { AgentIdentity } from '../../lib/agentIdentityTypes';
import { asyncHandler } from '../../lib/asyncSafe';
import { getArray } from '../../lib/narrow';
import { refusalMessage, serverRefusal } from '../../lib/serverRefusal';

/** The Control Plane's refusal of a delete under open runs or holds. */
export const AGENT_IDENTITY_IN_USE = 'agent_identity_in_use';

interface Props {
    agent: AgentIdentity;
    onClose: () => void;
    /** After the delete: what went with the identity. */
    onDeleted: (summary: string) => void;
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

interface Refused {
    message: string;
    runs: string[];
    holds: string[];
}

const strings = (value: readonly unknown[] | undefined) => (value ?? []).filter((v): v is string => typeof v === 'string');

const DeleteAgentIdentityDialog: React.FC<Props> = ({ agent, onClose, onDeleted }) => {
    const { gatewayClient } = useGateway();
    const [typed, setTyped] = useState('');
    const [deleting, setDeleting] = useState(false);
    const [refused, setRefused] = useState<Refused | null>(null);

    const remove = async () => {
        if (!gatewayClient || typed !== agent.name) return;
        setDeleting(true);
        setRefused(null);
        try {
            const done = await gatewayClient.deleteAgentIdentity(agent.id);
            onDeleted(
                `${plural(done.grants_removed, 'grant', 'grants')} and ${plural(done.memberships_removed, 'membership', 'memberships')} removed, ` +
                    `${plural(done.api_keys_revoked.length, 'API key', 'API keys')} revoked.`,
            );
        } catch (err) {
            const coded = serverRefusal(err);
            setRefused({
                message: refusalMessage(err, 'The identity could not be deleted.'),
                runs: coded?.code === AGENT_IDENTITY_IN_USE ? strings(getArray(coded.context, 'open_runs')) : [],
                holds: coded?.code === AGENT_IDENTITY_IN_USE ? strings(getArray(coded.context, 'pending_approvals')) : [],
            });
        } finally {
            setDeleting(false);
        }
    };

    return (
        <div className="fixed inset-0 bg-black/50 z-50 flex items-center justify-center p-4">
            <div className="bg-surface rounded-xl shadow-2xl w-full max-w-lg" role="dialog" aria-labelledby="delete-agent-title">
                <div className="flex items-center justify-between px-6 py-4 border-b border-default">
                    <h2 id="delete-agent-title" className="text-lg font-semibold text-default flex items-center gap-2">
                        <Trash2 className="w-5 h-5 text-red-600" /> Delete agent identity {agent.name}
                    </h2>
                    <button onClick={onClose} aria-label="Close" className="p-2 text-muted hover:text-secondary hover:bg-surface-raised rounded-lg">
                        <X className="w-5 h-5" />
                    </button>
                </div>
                <div className="px-6 py-5 space-y-3 text-sm text-secondary">
                    <ul className="list-disc ml-5 space-y-1">
                        <li>The identity is kept as a tombstone: its runs, releases, approval history, holds and evidence go on naming it, and it can no longer be changed.</li>
                        <li>Its grants and resource-group memberships are removed; the audit entry keeps what they were.</li>
                        <li>Its API keys are revoked, and the gateways stop authenticating it at once.</li>
                        <li>Its name and workload subject can be given to a new identity.</li>
                    </ul>
                    <p>To stop it without deleting it, revoke it instead. A delete is refused while a run of it is in flight or an approval hold of it is pending.</p>
                    <div>
                        <label htmlFor="delete-agent-confirm" className="block text-xs font-medium text-secondary mb-1">
                            Type {agent.name} to confirm
                        </label>
                        <input
                            id="delete-agent-confirm"
                            value={typed}
                            onChange={(e) => setTyped(e.target.value)}
                            autoComplete="off"
                            className="w-full border border-strong rounded-lg px-3 py-2 bg-surface text-sm font-mono"
                        />
                    </div>
                    {refused && (
                        <div className="p-3 rounded-lg bg-red-50 border border-red-200 text-red-800 space-y-1" role="alert" data-testid="agent-delete-refusal">
                            <p>{refused.message}</p>
                            {refused.runs.length > 0 && <p>Runs in flight: {refused.runs.join(', ')}</p>}
                            {refused.holds.length > 0 && <p>Pending approval holds: {refused.holds.join(', ')}</p>}
                        </div>
                    )}
                </div>
                <div className="px-6 py-4 border-t border-default flex justify-end gap-2">
                    <button onClick={onClose} disabled={deleting} className="px-4 py-2 text-sm border border-strong rounded-lg text-secondary disabled:opacity-50">
                        Cancel
                    </button>
                    <button
                        onClick={asyncHandler(remove, 'delete agent identity')}
                        disabled={deleting || typed !== agent.name}
                        className="flex items-center gap-2 px-4 py-2 text-sm text-white bg-red-600 hover:bg-red-700 rounded-lg disabled:opacity-50"
                    >
                        {deleting && <Loader2 className="w-4 h-4 animate-spin" />}
                        Delete identity
                    </button>
                </div>
            </div>
        </div>
    );
};

export default DeleteAgentIdentityDialog;
