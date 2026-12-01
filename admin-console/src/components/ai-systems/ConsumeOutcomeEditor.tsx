/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "Consume a delegate outcome": the part of a `consumes` run policy that says
 * which delegate outcome a commit must rest on. The dependency is one of this
 * system's shared-service edges, the outcome one that edge expects, and the
 * basis the delegate's catalogue requires of it is shown read-only so the
 * record, version, ruleset and age asked for can be checked against it. The
 * policy's action, effect, mode and message stay in the run policy editor.
 */

import { useEffect, useId, useState } from 'react';

import { useAuth } from '../../hooks/useAuth';
import { basisOf, consumeAdvice, pickableOutcomes, type ConsumeDraft, type OutcomeBasis } from '../../lib/consumeOutcomeDraft';
import type { DependencyEdge } from '../../lib/aiSystemTypes';
import { errorMessage, failureSentence } from '../../lib/narrow';

interface Props {
    aiSystemId: string;
    value: ConsumeDraft;
    /** Argument pointers of the policy's action, from the tool's input schema. */
    pointers: readonly string[];
    /** Problems of the last save, by path (`/outcome/id`, `/match/record/kind`, ...). */
    problems: readonly { path: string; problem: string }[];
    onApply: (value: ConsumeDraft) => void;
    onClose: () => void;
}

const input = 'w-full px-2 py-1.5 text-sm border border-default rounded-lg bg-surface';
const label = 'block text-xs font-medium text-secondary mb-1';

export default function ConsumeOutcomeEditor({ aiSystemId, value, pointers, problems, onApply, onClose }: Props) {
    const { gatewayClient } = useAuth();
    const listId = `co-${useId().replace(/[^a-z0-9]/gi, '')}`;
    const [draft, setDraft] = useState<ConsumeDraft>(value);
    const [edges, setEdges] = useState<DependencyEdge[]>([]);
    const [loaded, setLoaded] = useState(false);
    const [read, setRead] = useState<{ key: string; value: { declared: boolean; basis: OutcomeBasis | null } | null; failure?: string } | null>(null);
    const [error, setError] = useState('');
    const set = (patch: Partial<ConsumeDraft>) => setDraft({ ...draft, ...patch });

    useEffect(() => {
        let cancelled = false;
        gatewayClient
            .fetchAISystemDependencies(aiSystemId)
            .then((r) => {
                if (cancelled) return;
                setEdges(r.dependencies.filter((e) => e.role === 'shared_service'));
                setLoaded(true);
            })
            .catch((e: unknown) => {
                if (cancelled) return;
                setError(errorMessage(e, 'Failed to load the dependencies'));
                setLoaded(true);
            });
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, aiSystemId]);

    const edge = edges.find((e) => e.id === draft.dependency);
    const delegateId = edge?.depends_on_system_id ?? null;
    const outcomeBase = draft.outcome.split('.')[0];

    useEffect(() => {
        let cancelled = false;
        if (!delegateId || !outcomeBase) return;
        const key = `${delegateId}|${outcomeBase}`;
        gatewayClient
            .fetchAISystemOutcomes(delegateId)
            .then((r) => {
                if (!cancelled) setRead({ key, value: basisOf(r.outcomes ?? [], outcomeBase) });
            })
            .catch((e: unknown) => {
                if (!cancelled) setRead({ key, value: null, failure: failureSentence('The delegate’s catalogue could not be read', e) });
            });
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, delegateId, outcomeBase]);

    // What was read for another dependency or outcome is not what this one shows.
    const catalogue = read && delegateId && read.key === `${delegateId}|${outcomeBase}` ? read.value : null;
    const reading = Boolean(delegateId) && read?.key !== `${delegateId}|${outcomeBase}`;
    const outcomes = pickableOutcomes(edge?.expected_outcomes);
    const basis = catalogue?.basis ?? null;
    const advice = consumeAdvice(draft, basis);
    const at = (path: string) =>
        problems.filter((p) => p.path === path).map((p) => <p key={p.problem} className="text-xs text-red-700" data-testid={`co-problem-${path}`}>{p.problem}</p>);

    return (
        <div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/40 p-4" role="dialog" aria-modal="true" aria-label="Consume a delegate outcome" data-testid="co-editor">
            <div className="bg-surface border border-default rounded-xl shadow-xl w-full max-w-xl max-h-[88vh] flex flex-col">
                <div className="px-5 py-3 border-b border-default">
                    <h2 className="text-sm font-semibold text-default">Consume a delegate outcome</h2>
                    <p className="text-[11px] text-muted mt-1">The action is allowed only when a delegate of this run reported this outcome for the same record, and the version, ruleset and age you name hold.</p>
                </div>
                <div className="overflow-y-auto px-5 py-4 space-y-4">
                    <datalist id={listId}>{pointers.map((p) => <option key={p} value={p} />)}</datalist>
                    {error && <p className="text-xs text-red-700" data-testid="co-error">{error}</p>}
                    <div>
                        <label className={label} htmlFor="co-dependency">Dependency (a shared service)</label>
                        <select id="co-dependency" data-testid="co-dependency" value={draft.dependency} onChange={(e) => set({ dependency: e.target.value, outcome: '' })} className={input}>
                            <option value="">Choose a dependency</option>
                            {edges.map((e) => <option key={e.id} value={e.id}>{e.depends_on_system_name ?? e.depends_on_system_id ?? e.id}</option>)}
                        </select>
                        {loaded && edges.length === 0 && !error && (
                            <p className="text-[11px] text-muted mt-1" data-testid="co-no-edges">This system has no dependency on a shared service. Declare one on the Composition tab first.</p>
                        )}
                        {at('/outcome/dependency')}
                    </div>
                    <div>
                        <label className={label} htmlFor="co-outcome">Outcome</label>
                        <select id="co-outcome" data-testid="co-outcome" value={draft.outcome} disabled={!edge} onChange={(e) => set({ outcome: e.target.value })} className={input}>
                            <option value="">Choose an outcome</option>
                            {outcomes.map((o) => <option key={o} value={o}>{o.includes('.') ? `${o} (that variant)` : `${o} (any variant)`}</option>)}
                        </select>
                        {edge && outcomes.length === 0 && <p className="text-[11px] text-muted mt-1" data-testid="co-no-outcomes">This dependency declares no expected outcomes. Declare the outcomes the caller handles on the dependency.</p>}
                        {at('/outcome/id')}
                    </div>
                    {draft.outcome && (
                        <div className="rounded-lg border border-default bg-surface-alt p-3 text-xs" data-testid="co-basis">
                            <p className="font-medium">What the delegate reports with this outcome</p>
                            {reading ? (
                                <p className="text-muted">Reading the delegate&apos;s catalogue.</p>
                            ) : catalogue === null ? (
                                <p className="text-red-700" data-testid="co-basis-failure">{read?.failure ?? 'The delegate’s catalogue could not be read.'}</p>
                            ) : !catalogue.declared ? (
                                <p className="text-red-700">The delegate&apos;s active catalogue does not declare this outcome.</p>
                            ) : basis === null ? (
                                <p className="text-muted">The delegate declares no basis for it, so nothing can be matched to a record.</p>
                            ) : (
                                <ul className="list-disc ml-5">
                                    <li>Basis requires: <span className="font-mono">{basis.require.join(', ')}</span></li>
                                    <li>{basis.maxValiditySeconds === null ? 'No maximum validity declared.' : `Valid for at most ${basis.maxValiditySeconds} s.`}</li>
                                </ul>
                            )}
                        </div>
                    )}
                    <div className="grid grid-cols-2 gap-3">
                        <div>
                            <label className={label} htmlFor="co-kind">Record kind</label>
                            <input id="co-kind" data-testid="co-kind" value={draft.recordKind} onChange={(e) => set({ recordKind: e.target.value })} className={input} placeholder="application" />
                            {at('/match/record/kind')}
                        </div>
                        <div>
                            <label className={label} htmlFor="co-max-age">Max age in seconds (optional)</label>
                            <input id="co-max-age" data-testid="co-max-age" value={draft.maxAge} onChange={(e) => set({ maxAge: e.target.value })} className={input} placeholder="600" />
                            {at('/max_age_seconds')}
                        </div>
                        <div>
                            <label className={label} htmlFor="co-record-arg">Record argument</label>
                            <input id="co-record-arg" data-testid="co-record-arg" list={listId} value={draft.actionArg} onChange={(e) => set({ actionArg: e.target.value })} className={`${input} font-mono`} placeholder="/application_id" />
                            {at('/match/record/action_arg')}
                        </div>
                        <div>
                            <label className={label} htmlFor="co-version-arg">Version argument (advised)</label>
                            <input id="co-version-arg" data-testid="co-version-arg" list={listId} value={draft.versionArg} onChange={(e) => set({ versionArg: e.target.value })} className={`${input} font-mono`} placeholder="/application_version" />
                            {at('/match/record/version_arg')}
                        </div>
                    </div>
                    <div>
                        <label className={label} htmlFor="co-rulesets">Accepted rulesets (comma separated globs over name@version; optional)</label>
                        <input id="co-rulesets" data-testid="co-rulesets" value={draft.rulesets} onChange={(e) => set({ rulesets: e.target.value })} className={`${input} font-mono`} placeholder="fc-rules@2026.11.*" />
                        {at('/match/ruleset')}
                    </div>
                    {advice.length > 0 && (
                        <ul className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-xs list-disc pl-7 dark:border-amber-800 dark:bg-amber-950/30" data-testid="co-advice">
                            {advice.map((a) => <li key={a}>{a}</li>)}
                        </ul>
                    )}
                </div>
                <div className="flex justify-end gap-2 px-5 py-3 border-t border-default">
                    <button type="button" onClick={onClose} className="px-3 py-1.5 text-sm border border-strong rounded-lg">Cancel</button>
                    <button type="button" data-testid="co-apply" onClick={() => onApply(draft)} className="px-3 py-1.5 text-sm bg-primary-600 text-white rounded-lg">Use this outcome</button>
                </div>
            </div>
        </div>
    );
}
