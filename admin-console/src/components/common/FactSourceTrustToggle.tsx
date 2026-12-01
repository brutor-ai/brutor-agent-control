/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The trusted fact source toggle of an MCP server, a skill or an agent card.
 *
 * A fact is read from a result only when its source is trusted, so the toggle
 * states in one sentence what turning it on lets run policies do. Setting it
 * needs the source's update permission and `run_policy:manage`; without
 * either the toggle is disabled and names what is missing.
 */

import { useState } from 'react';

import { useAuth } from '../../hooks/useAuth';
import { errorMessage } from '../../lib/narrow';
import { RUN_POLICY_MANAGE, TRUST_SENTENCES } from '../../lib/runPolicies';

interface Props {
    kind: keyof typeof TRUST_SENTENCES;
    trusted: boolean;
    onSave: (trusted: boolean) => Promise<unknown>;
}

export default function FactSourceTrustToggle({ kind, trusted, onSave }: Props) {
    const { hasPermission } = useAuth();
    // What was saved here, until the parent hands down the new value.
    const [saved, setSaved] = useState<boolean | null>(null);
    const value = saved ?? trusted;
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState('');

    const canManage = hasPermission(RUN_POLICY_MANAGE);
    // The source's own update permission, written out so each is a check the console can be held to.
    const sourcePermission = kind === 'mcp' ? 'mcp:server:update' : kind === 'skill' ? 'agent_skill:update' : 'a2a:card:update';
    const canUpdateSource = kind === 'mcp' ? hasPermission('mcp:server:update') : kind === 'skill' ? hasPermission('agent_skill:update') : hasPermission('a2a:card:update');
    const missing = [!canUpdateSource ? sourcePermission : null, !canManage ? RUN_POLICY_MANAGE : null].filter((p): p is string => p !== null);

    const change = async (next: boolean) => {
        setSaving(true);
        setError('');
        try {
            await onSave(next);
            setSaved(next);
        } catch (e) {
            setError(errorMessage(e, 'Failed to save the trust of this source'));
        } finally {
            setSaving(false);
        }
    };

    return (
        <div className="space-y-1" data-testid="fact-source-trust">
            <label className="flex items-center gap-2 text-sm font-medium text-default">
                <input
                    type="checkbox"
                    data-testid="trust-toggle"
                    checked={value}
                    disabled={missing.length > 0 || saving}
                    onChange={(e) => void change(e.target.checked)}
                    className="rounded border-strong"
                />
                Trusted fact source
            </label>
            <p className="text-xs text-muted" data-testid="trust-sentence">{TRUST_SENTENCES[kind]}</p>
            {missing.length > 0 && (
                <p className="text-xs text-secondary" data-testid="trust-missing">Changing this needs {missing.join(' and ')}.</p>
            )}
            {error && <p className="text-xs text-red-700" data-testid="trust-error">{error}</p>}
        </div>
    );
}
