/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Revoke a skill version: a withdrawal that is final. The reason is required
 * (it is shown to operators and on every refusal) and the version's name and
 * number are typed to confirm. Revocation needs `agent_skill:update`.
 */

import React, { useState } from 'react';
import { Loader2, ShieldX, X } from 'lucide-react';
import toast from 'react-hot-toast';
import { useGateway } from '../../hooks/useGateway';
import { errorMessage } from '../../lib/narrow';
import { serverRefusal } from '../../lib/serverRefusal';
import type { AgentSkillConfig } from '../../lib/agentSkillTypes';
import { REVOCATION_REASON_MAX_LENGTH, lifecycleRefusalWords, type RevokeResult } from '../../lib/skillLifecycle';

interface Props {
    skillId: string;
    name: string;
    version: string;
    onClose: () => void;
    /** The version is revoked: the caller reloads what it shows. */
    onRevoked: (result: RevokeResult<AgentSkillConfig>) => void;
}

/** What a person types to confirm: `name v1.2.3`. */
const revokeConfirmation = (name: string, version: string): string => `${name} v${version}`;

const SkillRevokeDialog: React.FC<Props> = ({ skillId, name, version, onClose, onRevoked }) => {
    const { gatewayClient } = useGateway();
    const [reason, setReason] = useState('');
    const [typed, setTyped] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const expected = revokeConfirmation(name, version);
    const ready = reason.trim().length > 0 && typed.trim() === expected;

    const revoke = async () => {
        setBusy(true);
        setError('');
        try {
            const result = await gatewayClient.revokeAgentSkill(skillId, reason.trim());
            const e = result.revocation;
            toast.success(
                `${expected} is revoked`
                + (e.cancelled_execution_ids.length ? `; ${e.cancelled_execution_ids.length} execution(s) cancelled` : '')
                + (e.voided_approval_ids.length ? `; ${e.voided_approval_ids.length} approval(s) voided` : ''),
            );
            onRevoked(result);
        } catch (err) {
            const refusal = serverRefusal(err);
            setError(lifecycleRefusalWords(refusal?.code, refusal?.message, errorMessage(err, 'The revocation failed')));
        } finally {
            setBusy(false);
        }
    };

    return (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-[60] p-4" role="dialog" aria-label={`Revoke ${expected}`}>
            <div className="bg-surface rounded-xl shadow-xl w-full max-w-lg" data-testid="skill-revoke">
                <div className="flex items-center justify-between px-6 py-4 border-b border-default">
                    <h2 className="text-lg font-semibold text-default flex items-center gap-2"><ShieldX className="w-5 h-5 text-red-700" />Revoke {expected}</h2>
                    <button onClick={onClose} aria-label="Close" className="p-1 text-muted hover:text-default"><X className="w-5 h-5" /></button>
                </div>
                <div className="px-6 py-4 space-y-3">
                    <div className="p-3 rounded-lg border border-red-300 bg-red-50 text-xs text-red-900 space-y-1" data-testid="skill-revoke-final">
                        <p className="font-semibold">This is final and cannot be undone.</p>
                        <p>
                            The gateway refuses this version everywhere from now on: the catalog, load, read, render, run, execution by id, A2A, the Portal export and the runner.
                            Its running and waiting executions are cancelled, and its held approvals become void. A revoked version never changes status again and is not deleted: the record
                            and the reason stay as audit history.
                        </p>
                        <p>
                            Pins and the active selection that name it stay: the name is unavailable where they apply until you move them to another published version.
                        </p>
                    </div>
                    <label className="block text-xs text-secondary space-y-1">
                        <span className="block font-medium text-default">Reason (required)</span>
                        <textarea
                            value={reason}
                            onChange={(e) => setReason(e.target.value)}
                            maxLength={REVOCATION_REASON_MAX_LENGTH}
                            rows={3}
                            placeholder="Why is this version withdrawn? Operators see it on every refusal."
                            className="w-full px-2 py-1.5 text-sm border border-strong rounded bg-surface"
                            data-testid="skill-revoke-reason"
                        />
                    </label>
                    <label className="block text-xs text-secondary space-y-1">
                        <span className="block font-medium text-default">Type <code className="font-mono">{expected}</code> to confirm</span>
                        <input
                            value={typed}
                            onChange={(e) => setTyped(e.target.value)}
                            className="w-full px-2 py-1.5 text-sm border border-strong rounded bg-surface"
                            autoComplete="off"
                            data-testid="skill-revoke-confirm"
                        />
                    </label>
                    {error && <p className="text-xs text-red-700" role="alert" data-testid="skill-revoke-error">{error}</p>}
                </div>
                <div className="flex justify-end gap-2 px-6 py-4 border-t border-default bg-surface-alt rounded-b-xl">
                    <button onClick={onClose} className="px-4 py-2 text-sm text-secondary bg-surface border border-strong rounded-lg">Cancel</button>
                    <button
                        onClick={() => void revoke()}
                        disabled={!ready || busy}
                        className="px-4 py-2 text-sm font-medium text-white bg-red-700 hover:bg-red-800 rounded-lg disabled:opacity-50 flex items-center gap-1.5"
                        data-testid="skill-revoke-submit"
                    >
                        {busy && <Loader2 className="w-4 h-4 animate-spin" />}Revoke permanently
                    </button>
                </div>
            </div>
        </div>
    );
};

export default SkillRevokeDialog;
