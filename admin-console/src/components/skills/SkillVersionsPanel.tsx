/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The skill page's Versions tab: every version of the skill's name, which one
 * the name reaches and why (a group's pin, then the tenant's active version,
 * then the highest published semantic version), the active selection (selecting
 * an older version is a rollback) and the group pins.
 *
 * Selecting and pinning decide which published version callers get, so they
 * need `agent_skill:publish`; without it the tab only reads.
 */

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Loader2, Pin, PinOff, Undo2 } from 'lucide-react';
import toast from 'react-hot-toast';
import { useGateway } from '../../hooks/useGateway';
import { errorMessage } from '../../lib/narrow';
import { serverRefusal } from '../../lib/serverRefusal';
import { SKILL_PUBLISH } from '../../lib/skillAdmission';
import {
    compareSemver,
    lifecycleRefusalWords,
    pinnedGroups,
    resolveName,
    servableByName,
    type SkillVersionRow,
    type SkillVersionsView,
} from '../../lib/skillLifecycle';
import AgentSkillStatusBadge from './AgentSkillStatusBadge';
import SkillRevocationNotice from './SkillRevocationNotice';

const REASON_WORDS: Record<'group_pin' | 'active_version' | 'highest_semver', string> = {
    group_pin: 'a group pin',
    active_version: 'the active version',
    highest_semver: 'the highest published version',
};

interface Props {
    /** The skill's name: the versions are the ones of this name. */
    name: string;
    /** The version the page shows. */
    currentSkillId: string;
    /** The caller holds agent_skill:publish. */
    canPublish: boolean;
    /** A version was selected, a selection cleared or a pin moved. */
    onChanged?: () => void;
}

const SkillVersionsPanel: React.FC<Props> = ({ name, currentSkillId, canPublish, onChanged }) => {
    const { gatewayClient } = useGateway();
    const [view, setView] = useState<SkillVersionsView | null>(null);
    const [error, setError] = useState('');
    const [problem, setProblem] = useState('');
    const [busy, setBusy] = useState(false);
    const [selecting, setSelecting] = useState<string | null>(null);
    const [reason, setReason] = useState('');
    const [attempt, setAttempt] = useState(0);
    const reload = useCallback(() => setAttempt((a) => a + 1), []);

    useEffect(() => {
        let cancelled = false;
        gatewayClient.getSkillVersions(name).then(
            (v) => {
                if (cancelled) return;
                setView(v);
                setError('');
            },
            (err: unknown) => {
                if (!cancelled) setError(errorMessage(err, 'Failed to load the versions'));
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, name, attempt]);

    const resolution = useMemo(() => (view ? resolveName(view, null) : null), [view]);

    /** Run a write: a refusal is said in words, a success reloads. */
    const write = async (done: string, run: () => Promise<unknown>) => {
        setBusy(true);
        setProblem('');
        try {
            await run();
            toast.success(done);
            setSelecting(null);
            setReason('');
            reload();
            onChanged?.();
        } catch (err) {
            const refusal = serverRefusal(err);
            setProblem(lifecycleRefusalWords(refusal?.code, refusal?.message, errorMessage(err, 'The change failed')));
        } finally {
            setBusy(false);
        }
    };

    const select = (v: SkillVersionRow) =>
        write(`v${v.version} is now the active version of ${name}`, () => gatewayClient.selectActiveSkillVersion(name, v.skill_id, reason.trim() || undefined));

    const unpin = (groupId: string) =>
        write(`The pin of ${groupId} on ${name} is removed`, () => gatewayClient.unpinSkillVersion(name, groupId));

    const isRollback = (v: SkillVersionRow): boolean => {
        const reached = resolution?.version;
        return reached != null && compareSemver(v.version, reached.version) < 0;
    };

    return (
        <div className="p-6 space-y-5 max-w-5xl" data-testid="skill-versions">
            {!view && !error && <Loader2 className="w-5 h-5 text-primary-600 animate-spin" />}
            {error && <p className="text-sm text-red-700" data-testid="skill-versions-error">{error}</p>}
            {view && resolution && (
                <>
                    <div className={`p-3 rounded-lg border text-sm ${resolution.reason === 'unavailable' ? 'border-red-300 bg-red-50' : 'border-primary-200 bg-primary-50'}`} data-testid="skill-resolution">
                        <p className="font-medium text-default" data-testid="skill-resolution-result">
                            {resolution.reason === 'unavailable'
                                ? <>By its name, <code className="font-mono">{name}</code> is unavailable: it reaches no servable version.</>
                                : <>By its name, <code className="font-mono">{name}</code> reaches v{resolution.version?.version} through {REASON_WORDS[resolution.reason]}.</>}
                        </p>
                        <p className="text-xs text-secondary mt-0.5" data-testid="skill-resolution-why">{resolution.why}</p>
                        <p className="text-xs text-muted mt-1">
                            The order: a pin of the caller&apos;s group (or of a group it inherits from) first, then the tenant&apos;s active version, then the highest published
                            semantic version assigned to the group. A deprecated version is not resolvable by name, and a group assigned to it still runs it by id. A pin or a selection
                            that names a version that is not published and enabled leaves the name unavailable where it applies: it never falls through.
                        </p>
                    </div>

                    {!canPublish && (
                        <p className="text-xs text-muted" data-testid="skill-versions-no-publish">
                            Selecting the active version and pinning a group need the permission {SKILL_PUBLISH}; this account does not hold it.
                        </p>
                    )}
                    {problem && <p className="text-xs text-red-700" role="alert" data-testid="skill-versions-problem">{problem}</p>}

                    <section className="space-y-2" data-testid="skill-active-version">
                        <div className="flex items-center justify-between">
                            <h4 className="text-sm font-semibold text-default">Active version</h4>
                            {canPublish && view.active && (
                                <button
                                    onClick={() => void write(`The active version of ${name} is cleared`, () => gatewayClient.clearActiveSkillVersion(name))}
                                    disabled={busy}
                                    className="px-2.5 py-1.5 text-xs font-medium text-secondary bg-surface-alt hover:bg-surface-raised rounded-lg flex items-center space-x-1 disabled:opacity-50"
                                    data-testid="skill-active-clear"
                                >
                                    <Undo2 className="w-3.5 h-3.5" /><span>Clear selection</span>
                                </button>
                            )}
                        </div>
                        {view.active ? (
                            <p className="text-xs text-secondary">
                                v{view.active.version} <AgentSkillStatusBadge status={view.active.status} />
                                {' '}selected {view.active.selected_at ? new Date(view.active.selected_at).toLocaleString() : ''} by {view.active.selected_by ?? 'an unknown administrator'}
                                {view.active.reason ? `: ${view.active.reason}` : ''}
                                {!view.active.servable && <span className="block text-red-700 mt-1" data-testid="skill-active-unservable">This version is {view.active.status}{view.active.status === 'published' ? ' but disabled' : ''}: the name is unavailable until another is selected or the selection is cleared.</span>}
                            </p>
                        ) : (
                            <p className="text-xs text-muted">No version is selected: a group reaches the highest published version assigned to it.</p>
                        )}
                    </section>

                    <section className="space-y-2">
                        <h4 className="text-sm font-semibold text-default">Versions of {name}</h4>
                        <ul className="space-y-1.5" data-testid="skill-version-rows">
                            {view.versions.map((v) => {
                                const isActive = view.active?.skill_id === v.skill_id;
                                const pinned = pinnedGroups(v);
                                const canSelect = canPublish && servableByName(v) && !isActive;
                                return (
                                    <li key={v.skill_id} className={`border rounded-lg px-3 py-2 text-xs space-y-1 ${v.skill_id === currentSkillId ? 'border-primary-400' : 'border-default'}`} data-testid="skill-version-row">
                                        <div className="flex flex-wrap items-center gap-2">
                                            <span className="font-mono text-sm text-default">v{v.version}</span>
                                            <AgentSkillStatusBadge status={v.status} />
                                            {!v.enabled && <span className="px-1.5 py-0.5 rounded bg-surface-raised text-muted">Disabled</span>}
                                            {isActive && <span className="px-1.5 py-0.5 rounded-full bg-primary-100 text-primary-800" data-testid="skill-version-active">Active</span>}
                                            {v.skill_id === currentSkillId && <span className="text-muted">(this page)</span>}
                                            {v.content_hash && <code className="font-mono text-muted" title={v.content_hash}>{v.content_hash.slice(0, 16)}</code>}
                                            {canSelect && (
                                                <button
                                                    onClick={() => { setSelecting(v.skill_id); setReason(''); setProblem(''); }}
                                                    className="ml-auto px-2 py-1 text-xs font-medium text-primary-700 bg-primary-50 hover:bg-primary-100 rounded"
                                                    data-testid="skill-version-select"
                                                >
                                                    {isRollback(v) ? 'Roll back to this version' : 'Select as active'}
                                                </button>
                                            )}
                                        </div>
                                        {v.status === 'revoked' && <SkillRevocationNotice compact info={v} />}
                                        {v.status === 'deprecated' && (
                                            <p className="text-amber-800" data-testid="skill-version-deprecated">
                                                Deprecated{v.deprecated_at ? ` ${new Date(v.deprecated_at).toLocaleString()}` : ''}{v.deprecation_reason ? `: ${v.deprecation_reason}` : ''}.
                                                Not resolvable by name; a group assigned this version still runs it by id.
                                            </p>
                                        )}
                                        {pinned.length > 0 && <p className="text-muted">Pinned by {pinned.join(', ')}</p>}
                                        {selecting === v.skill_id && (
                                            <div className="flex gap-2 pt-1" data-testid="skill-version-select-form">
                                                <input
                                                    value={reason}
                                                    onChange={(e) => setReason(e.target.value)}
                                                    placeholder="Reason (optional, audited)"
                                                    aria-label="Reason"
                                                    className="flex-1 px-2 py-1 text-xs border border-strong rounded bg-surface"
                                                />
                                                <button onClick={() => void select(v)} disabled={busy} className="px-2 py-1 text-xs text-white bg-primary-600 rounded disabled:opacity-50" data-testid="skill-version-select-confirm">
                                                    {isRollback(v) ? 'Roll back' : 'Select'}
                                                </button>
                                                <button onClick={() => setSelecting(null)} className="px-2 py-1 text-xs text-secondary">Cancel</button>
                                            </div>
                                        )}
                                    </li>
                                );
                            })}
                        </ul>
                    </section>

                    <section className="space-y-2" data-testid="skill-pins">
                        <h4 className="text-sm font-semibold text-default">Group pins</h4>
                        {view.pins.length === 0 ? (
                            <p className="text-xs text-muted" data-testid="skill-no-pins">No group pins a version of {name}. Pin a group in its Skills tab.</p>
                        ) : (
                            <ul className="space-y-1">
                                {view.pins.map((p) => (
                                    <li key={p.group_id} className="flex flex-wrap items-center gap-2 text-xs border border-default rounded-lg px-3 py-2" data-testid="skill-pin">
                                        <Pin className="w-3.5 h-3.5 text-muted" aria-hidden="true" />
                                        <code className="font-mono">{p.group_id}</code>
                                        <span>pins v{p.version}</span>
                                        <AgentSkillStatusBadge status={p.status} />
                                        {!p.servable && <span className="text-red-700" data-testid="skill-pin-unservable">The name is unavailable to this group until the pin is moved or removed.</span>}
                                        {canPublish && (
                                            <button onClick={() => void unpin(p.group_id)} disabled={busy} className="ml-auto text-secondary hover:underline flex items-center gap-1 disabled:opacity-50" data-testid="skill-pin-remove">
                                                <PinOff className="w-3.5 h-3.5" />Remove pin
                                            </button>
                                        )}
                                    </li>
                                ))}
                            </ul>
                        )}
                    </section>
                </>
            )}
        </div>
    );
};

export default SkillVersionsPanel;
