/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * An AI System's run timeouts: how long a run may be idle before it is
 * closed as abandoned (default 24 hours), and how long a dispatched A2A step
 * waits for its task's terminal state before its history event is final
 * (default 1 hour; 1 minute to 24 hours). An emptied field restores the
 * default.
 */

import { useState } from 'react';

import { useAuth } from '../../../hooks/useAuth';
import { errorMessage } from '../../../lib/narrow';
import { a2aPendingFromMinutes, A2A_PENDING_DEFAULT_SECONDS, secondsText } from '../../../lib/runPolicies';
import { RoleButton } from '../../common/RoleButton';

interface Props {
    groupId: string;
    idleSeconds: number | null;
    a2aPendingSeconds: number | null;
    onSaved: () => void;
}

const toText = (seconds: number | null, per: number): string => (seconds === null ? '' : String(seconds / per));

export default function RunTimeoutsSection({ groupId, idleSeconds, a2aPendingSeconds, onSaved }: Props) {
    const { gatewayClient } = useAuth();
    const [idleHours, setIdleHours] = useState(toText(idleSeconds, 3600));
    const [pendingMinutes, setPendingMinutes] = useState(toText(a2aPendingSeconds, 60));
    const [problem, setProblem] = useState('');
    const [error, setError] = useState('');
    const [saving, setSaving] = useState(false);

    const save = async () => {
        setProblem('');
        setError('');
        const pending = a2aPendingFromMinutes(pendingMinutes);
        if ('problem' in pending) {
            setProblem(pending.problem);
            return;
        }
        const hours = idleHours.trim() === '' ? null : Number(idleHours);
        if (hours !== null && (!Number.isFinite(hours) || hours <= 0 || !Number.isInteger(hours * 3600))) {
            setError('The idle window must be a positive number of hours.');
            return;
        }
        // Only what changed is sent: an omitted member is left as it is.
        const body: { run_idle_timeout_seconds?: number | null; a2a_pending_timeout_seconds?: number | null } = {};
        const idleNext = hours === null ? null : hours * 3600;
        if (idleNext !== idleSeconds) body.run_idle_timeout_seconds = idleNext;
        if (pending.seconds !== a2aPendingSeconds) body.a2a_pending_timeout_seconds = pending.seconds;
        if (Object.keys(body).length === 0) return;
        setSaving(true);
        try {
            await gatewayClient.setAISystemRunTimeouts(groupId, body);
            onSaved();
        } catch (e) {
            setError(errorMessage(e, 'Failed to save the run timeouts'));
        } finally {
            setSaving(false);
        }
    };

    return (
        <section className="space-y-3" data-testid="run-timeouts">
            <h3 className="text-sm font-semibold text-default">Run timeouts</h3>
            <div>
                <label className="block text-sm font-medium text-secondary mb-1" htmlFor="idle-hours">Idle window (hours)</label>
                <input id="idle-hours" data-testid="idle-hours" type="number" min={1} value={idleHours} onChange={(e) => setIdleHours(e.target.value)} placeholder="24" className="w-32 px-3 py-2 border border-strong rounded-lg bg-surface" />
                <p className="text-xs text-muted mt-1" data-testid="idle-default">
                    Default 24 hours: a run with no step for 24 hours is closed as abandoned. Leave empty for the default.
                </p>
            </div>
            <div>
                <label className="block text-sm font-medium text-secondary mb-1" htmlFor="a2a-pending-minutes">A2A pending timeout (minutes)</label>
                <input id="a2a-pending-minutes" data-testid="a2a-pending-minutes" type="number" min={1} max={1440} value={pendingMinutes} onChange={(e) => setPendingMinutes(e.target.value)} placeholder={String(A2A_PENDING_DEFAULT_SECONDS / 60)} className="w-32 px-3 py-2 border border-strong rounded-lg bg-surface" />
                <p className="text-xs text-muted mt-1" data-testid="a2a-pending-default">
                    Default 1 hour ({secondsText(A2A_PENDING_DEFAULT_SECONDS)}); 1 minute to 24 hours. A dispatched A2A step whose task reports no terminal state in this time is recorded as an error with the reason a2a_pending_timeout.
                </p>
                {problem && <p className="text-xs text-red-700" data-testid="a2a-pending-problem">{problem}</p>}
            </div>
            {error && <p className="text-xs text-red-700" data-testid="run-timeouts-error">{error}</p>}
            <RoleButton needs="resourcegroup:update" type="button" data-testid="run-timeouts-save" onClick={() => void save()} disabled={saving} className="px-3 py-1.5 text-sm border border-strong rounded-lg hover:bg-surface-hover">
                Save run timeouts
            </RoleButton>
        </section>
    );
}
