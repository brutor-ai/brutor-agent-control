/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The editor of one run policy: the seven kinds, each with the members it
 * takes (a consumed delegate outcome in its own form), saved in audit first
 * and enforced when its hits look right. A save
 * that loosens a stored policy is named before it is made, and the server's
 * `problems[]` show at their field path. "Edit as JSON" reaches every member
 * the form does not offer.
 */

import { useEffect, useId, useRef, useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';

import { useAuth } from '../../hooks/useAuth';
import { errorMessage, isRecord, parseJson } from '../../lib/narrow';
import {
    buildRule,
    draftOf,
    effectsFor,
    EMPTY_DRAFT,
    extractorFor,
    matcherKeyOf,
    type CorrelateRow,
    type PolicyDraft,
    type WhereRow,
} from '../../lib/runPolicyDraft';
import {
    EVENT_PHASES,
    OPERATORS,
    RUN_POLICY_EFFECT_LABELS,
    RUN_POLICY_KIND_HELP,
    RUN_POLICY_KIND_LABELS,
    RUN_POLICY_KINDS,
    RUN_POLICY_MODE_HELP,
    RUN_POLICY_MODES,
    problemText,
    refusalProblems,
    warningText,
    wideningOf,
    type FactExtractor,
    type PolicyProblem,
    type PolicyWarning,
    type RunPolicy,
    type RunPolicyEffect,
    type RunPolicyRule,
} from '../../lib/runPolicies';
import {
    isEvaluatorUnavailable,
    refusalChecks,
    type CheckOutcome,
    type ConditionSchema,
    type RunPolicyCheck,
} from '../../lib/runPolicyChecks';
import ConsumeOutcomeEditor from './ConsumeOutcomeEditor';
import RunPolicyChecks from './RunPolicyChecks';
import RunPolicyConditionField from './RunPolicyConditionField';
import RunPolicyReads from './RunPolicyReads';
import RunPolicyBacktestPanel from './RunPolicyBacktestPanel';

interface Props {
    aiSystemId: string;
    policy: RunPolicy | null;
    extractors: readonly FactExtractor[];
    /** The actions the system can take: its agent grants' targets and its MCP servers' tools. */
    actions: readonly string[];
    /** Argument pointers per exact action, from the tool's input schema in the capability snapshot. */
    argPointers?: Readonly<Record<string, readonly string[]>>;
    /** A rule to start the form from (a proposed draft); ignored for a stored policy. */
    initialRule?: RunPolicyRule;
    /** Opens a run a backtest found, in the run details. */
    onOpenRun?: (rootTaskId: string) => void;
    onSaved: () => void;
    onClose: () => void;
}

/** How long the editor waits after the last edit before it checks the draft. */
export const CHECK_DEBOUNCE_MS = 500;

const input = 'w-full px-2 py-1.5 text-sm border border-default rounded-lg bg-surface';
const label = 'block text-xs font-medium text-secondary mb-1';

export default function RunPolicyEditor({ aiSystemId, policy, extractors, actions, argPointers, initialRule, onOpenRun, onSaved, onClose }: Props) {
    const { gatewayClient } = useAuth();
    const listId = `rp-${useId().replace(/[^a-z0-9]/gi, '')}`;
    // A proposed rule starts the form like a stored one; a rule the form does not offer starts it as JSON.
    const seed = policy ?? (initialRule ? proposedPolicy(initialRule) : null);
    const initial = seed ? draftOf(seed) : EMPTY_DRAFT;
    const [draft, setDraft] = useState<PolicyDraft>(initial ?? EMPTY_DRAFT);
    const [jsonMode, setJsonMode] = useState(seed !== null && initial === null);
    const [jsonText, setJsonText] = useState(seed ? JSON.stringify(seed.rule, null, 2) : '');
    const [problems, setProblems] = useState<PolicyProblem[]>([]);
    const [error, setError] = useState('');
    const [widening, setWidening] = useState<string[]>([]);
    const [saving, setSaving] = useState(false);
    const [consumeOpen, setConsumeOpen] = useState(false);
    const [savedWarnings, setSavedWarnings] = useState<PolicyWarning[] | null>(null);
    const [savedChecks, setSavedChecks] = useState<RunPolicyCheck[]>([]);
    // What a condition can read (loaded once) and what the Control Plane says of the draft as it stands (debounced).
    const [schema, setSchema] = useState<ConditionSchema | null>(null);
    const [schemaError, setSchemaError] = useState('');
    const [live, setLive] = useState<{ key: string; outcome: CheckOutcome } | null>(null);
    const [liveError, setLiveError] = useState('');
    // Set when the rule was asked to be enforced and a check proved it cannot be.
    const [enforceKept, setEnforceKept] = useState(false);
    // The checks of a refused save, shown until the draft has been checked again.
    const [refusedChecks, setRefusedChecks] = useState<RunPolicyCheck[] | null>(null);
    const askedEnforce = useRef(false);

    const set = (patch: Partial<PolicyDraft>) => setDraft({ ...draft, ...patch });

    useEffect(() => {
        let cancelled = false;
        void (async () => {
            try {
                const read = await gatewayClient.getRunPolicyConditionSchema(aiSystemId);
                if (!cancelled) setSchema(read);
            } catch (e) {
                if (!cancelled) setSchemaError(isEvaluatorUnavailable(e) ? 'The condition evaluator could not be reached, so what a condition can read cannot be shown.' : errorMessage(e, 'What a condition can read could not be loaded.'));
            }
        })();
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, aiSystemId]);
    const isConsumes = draft.kind === 'consumes';
    const isSum = draft.kind === 'sum_at_most';
    const isExclusive = draft.kind === 'exclusive';
    const eventAction = isSum ? draft.appliesTo : draft.eventAction;
    const facts = extractorFor(extractors, eventAction, draft.eventPhase)?.facts ?? [];
    const timestampFacts = facts.filter((f) => f.type === 'timestamp');
    const matcherPath = matcherKeyOf(draft.kind) ?? 'event';
    const effects = effectsFor(draft.appliesTo, draft.kind);
    const phases = isSum ? EVENT_PHASES.filter((p) => p !== 'error') : EVENT_PHASES;
    const pointers = argPointers?.[draft.appliesTo] ?? [];

    const updateWhere = (i: number, patch: Partial<WhereRow>) => set({ where: draft.where.map((w, j) => (j === i ? { ...w, ...patch } : w)) });
    const updateCorrelate = (i: number, patch: Partial<CorrelateRow>) => set({ correlate: draft.correlate.map((c, j) => (j === i ? { ...c, ...patch } : c)) });

    /** The rule the form or the JSON makes, or what stops it from being one (the form's own problems by path, or a sentence). */
    const currentRule = (): { rule: RunPolicyRule } | { problems: PolicyProblem[] } | { error: string } => {
        if (jsonMode) {
            const parsed = parseJson(jsonText);
            if (parsed === undefined) return { error: 'The JSON does not parse.' };
            if (!isRecord(parsed)) return { error: 'The rule must be a JSON object.' };
            return { rule: parsed };
        }
        const built = buildRule(draft, extractors);
        return built.problems.length > 0 ? { problems: built.problems } : { rule: built.rule };
    };

    const backtestDefinition = (): RunPolicyRule | string => {
        const made = currentRule();
        if ('rule' in made) return made.rule;
        if ('error' in made) return made.error;
        setProblems(made.problems);
        return 'Fix the marked fields to backtest the rule.';
    };

    const made = currentRule();
    const checkable = 'rule' in made && typeof made.rule.id === 'string' && made.rule.id !== '' ? made.rule : null;
    const liveKey = checkable ? JSON.stringify([checkable, draft.enabled]) : null;
    const liveNow = live !== null && live.key === liveKey ? live.outcome : null;

    useEffect(() => {
        if (liveKey === null) return;
        let cancelled = false;
        const timer = setTimeout(() => {
            void (async () => {
                const parsed = parseJson(liveKey);
                if (!Array.isArray(parsed) || !isRecord(parsed[0])) return;
                const rule: RunPolicyRule = parsed[0];
                try {
                    const outcome = await gatewayClient.checkRunPolicy(aiSystemId, rule, parsed[1] !== false);
                    if (cancelled) return;
                    setLive({ key: liveKey, outcome });
                    setLiveError('');
                    setRefusedChecks(null);
                    // A rule the user just switched to enforce stays in audit when a check proves it can never pass.
                    if (askedEnforce.current && rule.mode === 'enforce' && outcome.save === 'run_policy_check_failed') {
                        askedEnforce.current = false;
                        setEnforceKept(true);
                        setRefusedChecks(outcome.checks);
                        setDraft((d) => ({ ...d, mode: 'audit' }));
                        setJsonText(withAudit);
                    }
                } catch (e) {
                    if (cancelled) return;
                    setLive(null);
                    setLiveError(
                        isEvaluatorUnavailable(e)
                            ? 'The condition evaluator could not be reached. A rule with a condition cannot be saved until it can.'
                            : errorMessage(e, 'The draft could not be checked.'),
                    );
                }
            })();
        }, CHECK_DEBOUNCE_MS);
        return () => {
            cancelled = true;
            clearTimeout(timer);
        };
    }, [gatewayClient, aiSystemId, liveKey]);

    const submit = async (confirmed: boolean) => {
        setError('');
        setProblems([]);
        const made = currentRule();
        if ('error' in made) {
            setError(made.error);
            return;
        }
        if ('problems' in made) {
            setProblems(made.problems);
            return;
        }
        const rule = made.rule;
        if (policy && !confirmed) {
            const loosened = wideningOf(policy, { rule: { ...rule, mode: rule.mode ?? 'audit' }, enabled: draft.enabled });
            if (loosened.length > 0) {
                setWidening(loosened);
                return;
            }
        }
        setWidening([]);
        setSaving(true);
        try {
            const saved = policy
                ? await gatewayClient.updateRunPolicy(aiSystemId, policy.id, rule, draft.enabled)
                : await gatewayClient.createRunPolicy(aiSystemId, rule, draft.enabled);
            // Advice the save returned is read before the editor closes.
            if (saved.warnings.length > 0 || saved.checks.length > 0) {
                setSavedWarnings(saved.warnings);
                setSavedChecks(saved.checks);
            } else onSaved();
        } catch (e) {
            const blocked = refusalChecks(e);
            if (blocked) {
                // The rule cannot be enforced: it stays in audit, with the checks shown.
                askedEnforce.current = false;
                setEnforceKept(true);
                setRefusedChecks(blocked);
                setDraft((d) => ({ ...d, mode: 'audit' }));
                setJsonText(withAudit);
                setError(errorMessage(e, 'The run policy cannot be enforced.'));
                return;
            }
            const found = refusalProblems(e);
            setProblems(found);
            if (found.length === 0) setError(errorMessage(e, 'Failed to save the run policy'));
        } finally {
            setSaving(false);
        }
    };

    const showJson = () => {
        if (!jsonMode) setJsonText(JSON.stringify(buildRule(draft, extractors).rule, null, 2));
        setJsonMode(!jsonMode);
    };

    // What the save refused, and what the Control Plane says of the draft as it stands now.
    const shown = liveNow ? [...problems, ...liveNow.problems.filter((l) => !problems.some((p) => p.path === l.path && p.problem === l.problem))] : problems;
    // What each condition reads: the Control Plane's answer on the draft as it stands, else on the stored rule.
    const references = liveNow?.references ?? policy?.references ?? {};
    const problemAt = (path: string) => shown.filter((p) => p.path === path);
    const conditionProblems = (path: string): string[] => problemAt(path).map((p) => problemText(p.problem));
    const problemsAt = (path: string) =>
        problemAt(path).map((p) => (
            <p key={p.problem} className="text-xs text-red-700" data-testid={`rp-problem-${path}`}>{problemText(p.problem)}</p>
        ));

    return (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" role="dialog" aria-modal="true" aria-label="Run policy" data-testid="rp-editor">
            <div className="bg-surface border border-default rounded-xl shadow-xl w-full max-w-2xl max-h-[88vh] flex flex-col">
                <div className="flex items-center justify-between px-5 py-3 border-b border-default">
                    <h2 className="text-sm font-semibold text-default">{policy ? `Edit run policy ${policy.id}` : 'New run policy'}</h2>
                    <button type="button" onClick={showJson} data-testid="rp-json-toggle" className="text-xs underline text-secondary">
                        {jsonMode ? 'Edit as form' : 'Edit as JSON'}
                    </button>
                </div>
                <div className="overflow-y-auto px-5 py-4 space-y-4">
                    <datalist id={listId}>{actions.map((a) => <option key={a} value={a} />)}</datalist>
                    <datalist id={`${listId}-args`}>{pointers.map((p) => <option key={p} value={p} />)}</datalist>
                    {jsonMode ? (
                        <div>
                            <label className={label} htmlFor="rp-json">Rule (JSON)</label>
                            <textarea id="rp-json" data-testid="rp-json" rows={16} value={jsonText} onChange={(e) => setJsonText(e.target.value)} className={`${input} font-mono text-xs`} />
                            {problemsAt('')}
                            {shown.filter((p) => p.path !== '').map((p) => (
                                <p key={p.path + p.problem} className="text-xs text-red-700" data-testid={`rp-problem-${p.path}`}>{p.path}: {problemText(p.problem)}</p>
                            ))}
                        </div>
                    ) : (
                        <>
                            <div className="grid grid-cols-2 gap-3">
                                <div>
                                    <label className={label} htmlFor="rp-id">Id</label>
                                    <input id="rp-id" data-testid="rp-id" value={draft.id} disabled={policy !== null} onChange={(e) => set({ id: e.target.value })} className={input} placeholder="kyc-before-approval" />
                                    {problemsAt('/id')}
                                </div>
                                <div>
                                    <label className={label} htmlFor="rp-kind">Kind</label>
                                    <select id="rp-kind" data-testid="rp-kind" value={draft.kind} onChange={(e) => set({ kind: e.target.value, where: [], freshUntil: '', maxAgeFact: '', maxAgeSeconds: '', invalidated: e.target.value === 'requires' ? draft.invalidated : { ...draft.invalidated, on: false }, effect: e.target.value === 'consumes' && draft.effect === 'warn' ? 'deny' : draft.effect, eventPhase: e.target.value === 'sum_at_most' && draft.eventPhase === 'error' ? 'request' : draft.eventPhase })} className={input}>
                                        {RUN_POLICY_KINDS.map((k) => <option key={k} value={k}>{RUN_POLICY_KIND_LABELS[k]}</option>)}
                                    </select>
                                    <p className="text-[11px] text-muted mt-1">{RUN_POLICY_KIND_HELP[draft.kind as keyof typeof RUN_POLICY_KIND_HELP]}</p>
                                </div>
                            </div>
                            {!isExclusive && <div>
                                <label className={label} htmlFor="rp-applies-to">{draft.kind === 'sum_at_most' || draft.kind === 'once_per' || isConsumes ? 'Applies to (an exact action)' : 'Applies to (action or glob)'}</label>
                                <input id="rp-applies-to" data-testid="rp-applies-to" list={listId} value={draft.appliesTo} onChange={(e) => set({ appliesTo: e.target.value })} className={`${input} font-mono`} placeholder="mcp:bank/approve_*" />
                                {problemsAt('/applies_to/action')}
                            </div>}
                            {isConsumes && (
                                <div className="rounded-lg border border-default p-3 space-y-2" data-testid="rp-consume-summary">
                                    <p className="text-xs font-medium text-secondary">Delegate outcome consumed</p>
                                    {draft.consume.outcome ? (
                                        <p className="text-xs font-mono break-all">{draft.consume.outcome} for {draft.consume.recordKind || 'a record'} at {draft.consume.actionArg || '(argument not set)'}{draft.consume.maxAge ? `, at most ${draft.consume.maxAge} s old` : ''}</p>
                                    ) : (
                                        <p className="text-xs text-muted">No outcome chosen yet.</p>
                                    )}
                                    <button type="button" data-testid="rp-consume-open" onClick={() => setConsumeOpen(true)} className="px-3 py-1 text-xs border border-strong rounded-lg">Consume a delegate outcome</button>
                                    {problems.filter((p) => p.path.startsWith('/outcome') || p.path.startsWith('/match') || p.path === '/max_age_seconds').map((p) => (
                                        <p key={p.path + p.problem} className="text-xs text-red-700" data-testid={`rp-problem-${p.path}`}>{p.path}: {problemText(p.problem)}</p>
                                    ))}
                                </div>
                            )}
                            {!isConsumes && <fieldset className="border border-default rounded-lg p-3 space-y-3">
                                <legend className="text-xs font-semibold px-1">{isExclusive ? 'First action' : draft.kind === 'once_per' ? 'Enabling event' : 'Event'}</legend>
                                <div className="grid grid-cols-3 gap-3">
                                    {!isSum && <div className="col-span-2">
                                        <label className={label} htmlFor="rp-event-action">Action (exact)</label>
                                        <input id="rp-event-action" data-testid="rp-event-action" list={listId} value={draft.eventAction} onChange={(e) => set({ eventAction: e.target.value, where: [], freshUntil: '', maxAgeFact: '' })} className={`${input} font-mono`} />
                                        {problemsAt(`/${matcherPath}/action`)}
                                        {isExclusive && problemsAt('/sides')}
                                        {draft.kind === 'once_per' && problemsAt('/per')}
                                    </div>}
                                    <div>
                                        <label className={label} htmlFor="rp-event-phase">Phase</label>
                                        <select id="rp-event-phase" data-testid="rp-event-phase" value={draft.eventPhase} onChange={(e) => set({ eventPhase: e.target.value, where: [], freshUntil: '', maxAgeFact: '' })} className={input}>
                                            {phases.map((p) => <option key={p} value={p}>{p}</option>)}
                                        </select>
                                    </div>
                                </div>
                                <div>
                                    <label className={label} htmlFor="rp-provenance">Provenance (comma separated; default gateway_observed)</label>
                                    <input id="rp-provenance" value={draft.provenance} onChange={(e) => set({ provenance: e.target.value })} className={input} />
                                </div>
                                <div className="space-y-2">
                                    <div className="flex items-center justify-between">
                                        <span className="text-xs font-medium text-secondary">Where (all must hold)</span>
                                        <button type="button" data-testid="rp-add-where" onClick={() => set({ where: [...draft.where, { fact: facts[0]?.name ?? '', op: 'eq', value: '' }] })} className="text-xs inline-flex items-center gap-1"><Plus className="w-3 h-3" />Add condition</button>
                                    </div>
                                    {facts.length === 0 && draft.eventAction && <p className="text-[11px] text-muted">No fact extractor is declared for this action and phase; declare one to condition on its facts.</p>}
                                    {draft.where.map((row, i) => {
                                        const fact = facts.find((f) => f.name === row.fact);
                                        const ops = OPERATORS.filter((o) => o !== 'glob' || (fact?.type === 'string' && !fact.sensitive));
                                        return (
                                            <div key={i} className="grid grid-cols-[1fr_6rem_1fr_auto] gap-2 items-start">
                                                <select data-testid={`rp-where-fact-${i}`} aria-label="Fact" value={row.fact} onChange={(e) => updateWhere(i, { fact: e.target.value })} className={input}>
                                                    {facts.map((f) => <option key={f.name} value={f.name}>{f.name}</option>)}
                                                </select>
                                                <select data-testid={`rp-where-op-${i}`} aria-label="Operator" value={row.op} onChange={(e) => updateWhere(i, { op: e.target.value as WhereRow['op'] })} className={input}>
                                                    {ops.map((o) => <option key={o} value={o}>{o}</option>)}
                                                </select>
                                                <div>
                                                    <input data-testid={`rp-where-value-${i}`} aria-label="Value" value={row.value} onChange={(e) => updateWhere(i, { value: e.target.value })} className={input} placeholder={row.op === 'in' ? 'a, b, c' : ''} />
                                                    {problemsAt(`/event/where/${i}/${row.op}`)}
                                                </div>
                                                <button type="button" aria-label="Remove condition" onClick={() => set({ where: draft.where.filter((_, j) => j !== i) })}><Trash2 className="w-4 h-4" /></button>
                                            </div>
                                        );
                                    })}
                                </div>
                                {!isExclusive && (
                                    <div className="space-y-2" data-testid="rp-freshness">
                                        <span className="text-xs font-medium text-secondary">Freshness (timestamp facts only)</span>
                                        {timestampFacts.length === 0 ? (
                                            <p className="text-[11px] text-muted">No timestamp fact is declared for this action and phase; declare one to limit how old the event may be.</p>
                                        ) : (
                                            <div className="grid grid-cols-2 gap-3">
                                                <div>
                                                    <label className={label} htmlFor="rp-fresh-until">Fresh until fact</label>
                                                    <select id="rp-fresh-until" data-testid="rp-fresh-until" value={draft.freshUntil} onChange={(e) => set({ freshUntil: e.target.value })} className={input}>
                                                        <option value="">No expiry fact</option>
                                                        {timestampFacts.map((f) => <option key={f.name} value={f.name}>{f.name}</option>)}
                                                    </select>
                                                    {problemsAt(`/${matcherPath}/fresh_until/fact`)}
                                                </div>
                                                <div>
                                                    <label className={label} htmlFor="rp-max-age-fact">No older than, from fact</label>
                                                    <div className="flex gap-2">
                                                        <select id="rp-max-age-fact" data-testid="rp-max-age-fact" value={draft.maxAgeFact} onChange={(e) => set({ maxAgeFact: e.target.value })} className={input}>
                                                            <option value="">No age limit</option>
                                                            {timestampFacts.map((f) => <option key={f.name} value={f.name}>{f.name}</option>)}
                                                        </select>
                                                        <input aria-label="Seconds" data-testid="rp-max-age-seconds" disabled={!draft.maxAgeFact} value={draft.maxAgeSeconds} onChange={(e) => set({ maxAgeSeconds: e.target.value })} className={`${input} w-24`} placeholder="seconds" />
                                                    </div>
                                                    {problemsAt(`/${matcherPath}/max_age/seconds`)}
                                                    {problemsAt(`/${matcherPath}/max_age/from_fact`)}
                                                </div>
                                            </div>
                                        )}
                                    </div>
                                )}
                                {!isConsumes && (
                                    <RunPolicyConditionField
                                        name={isExclusive ? 'side-a' : 'event'}
                                        title="Condition on this event (advanced)"
                                        profile="run_policy_event"
                                        value={draft.matcherCondition}
                                        onChange={(matcherCondition) => set({ matcherCondition })}
                                        schema={schema}
                                        schemaError={schemaError}
                                        problems={conditionProblems(isExclusive ? '/sides/0/condition' : `/${matcherPath}/condition`)}
                                        reads={references[isExclusive ? '/sides/0/condition' : `/${matcherPath}/condition`]}
                                        action={eventAction}
                                        phase={draft.eventPhase}
                                    />
                                )}
                            </fieldset>}
                            {isExclusive && (
                                <fieldset className="border border-default rounded-lg p-3 space-y-3" data-testid="rp-side-b">
                                    <legend className="text-xs font-semibold px-1">Second action</legend>
                                    <div className="grid grid-cols-3 gap-3">
                                        <div className="col-span-2">
                                            <label className={label} htmlFor="rp-side-b-action">Action (exact)</label>
                                            <input id="rp-side-b-action" data-testid="rp-side-b-action" list={listId} value={draft.sideB.action} onChange={(e) => set({ sideB: { ...draft.sideB, action: e.target.value } })} className={`${input} font-mono`} />
                                            {problemsAt('/sides/1/action')}
                                        </div>
                                        <div>
                                            <label className={label} htmlFor="rp-side-b-phase">Phase</label>
                                            <select id="rp-side-b-phase" data-testid="rp-side-b-phase" value={draft.sideB.phase} onChange={(e) => set({ sideB: { ...draft.sideB, phase: e.target.value } })} className={input}>
                                                {EVENT_PHASES.map((p) => <option key={p} value={p}>{p}</option>)}
                                            </select>
                                        </div>
                                    </div>
                                    <p className="text-[11px] text-muted">A run may take one of the two actions, not both. Both are protected when the policy is enforced.</p>
                                    <RunPolicyConditionField
                                        name="side-b"
                                        title="Condition on the second action (advanced)"
                                        profile="run_policy_event"
                                        value={draft.sideB.condition}
                                        onChange={(condition) => set({ sideB: { ...draft.sideB, condition } })}
                                        schema={schema}
                                        schemaError={schemaError}
                                        problems={conditionProblems('/sides/1/condition')}
                                        reads={references['/sides/1/condition']}
                                        action={draft.sideB.action}
                                        phase={draft.sideB.phase}
                                    />
                                </fieldset>
                            )}
                            {!isConsumes && <div className="space-y-2">
                                <div className="flex items-center justify-between">
                                    <span className="text-xs font-medium text-secondary">Correlate (event to this step&apos;s arguments; up to 3)</span>
                                    {draft.correlate.length < 3 && (
                                        <button type="button" data-testid="rp-add-correlate" onClick={() => set({ correlate: [...draft.correlate, { source: 'event_fact', key: facts[0]?.name ?? '', actionArg: '', sensitive: false }] })} className="text-xs inline-flex items-center gap-1"><Plus className="w-3 h-3" />Add pair</button>
                                    )}
                                </div>
                                {draft.correlate.map((c, i) => (
                                    <div key={i} className="grid grid-cols-[8rem_1fr_1fr_auto_auto] gap-2 items-center">
                                        <select aria-label="Event side" value={c.source} onChange={(e) => updateCorrelate(i, { source: e.target.value as CorrelateRow['source'], key: '' })} className={input}>
                                            <option value="event_fact">Event fact</option>
                                            <option value="event_input">Event input</option>
                                        </select>
                                        <input aria-label="Event fact or input pointer" value={c.key} list={c.source === 'event_fact' ? `${listId}-facts-${i}` : undefined} onChange={(e) => updateCorrelate(i, { key: e.target.value })} className={`${input} font-mono`} />
                                        <datalist id={`${listId}-facts-${i}`}>{facts.map((f) => <option key={f.name} value={f.name} />)}</datalist>
                                        <input aria-label="Action argument pointer" list={`${listId}-args`} value={c.actionArg} onChange={(e) => updateCorrelate(i, { actionArg: e.target.value })} className={`${input} font-mono`} placeholder="/applicant_id" />
                                        <label className="text-xs flex items-center gap-1"><input type="checkbox" checked={c.sensitive} onChange={(e) => updateCorrelate(i, { sensitive: e.target.checked })} />sensitive</label>
                                        <button type="button" aria-label="Remove pair" onClick={() => set({ correlate: draft.correlate.filter((_, j) => j !== i) })}><Trash2 className="w-4 h-4" /></button>
                                    </div>
                                ))}
                            </div>}
                            {!isConsumes && <div className="grid grid-cols-3 gap-3">
                                {!isExclusive && <div>
                                    <label className={label} htmlFor="rp-within">Within (PT1S to PT24H)</label>
                                    <input id="rp-within" data-testid="rp-within" value={draft.within} onChange={(e) => set({ within: e.target.value })} className={input} placeholder="PT1H" />
                                    {problemsAt('/within')}
                                </div>}
                                {isSum && (
                                    <>
                                        <div>
                                            <label className={label} htmlFor="rp-sum">Amount argument</label>
                                            <input id="rp-sum" data-testid="rp-sum" list={`${listId}-args`} value={draft.sum} onChange={(e) => set({ sum: e.target.value })} className={`${input} font-mono`} placeholder="/amount" />
                                            {problemsAt('/sum')}
                                        </div>
                                        <div>
                                            <label className={label} htmlFor="rp-max">Total (at most)</label>
                                            <input id="rp-max" data-testid="rp-max" value={draft.max} onChange={(e) => set({ max: e.target.value })} className={input} placeholder="25000" />
                                            {problemsAt('/max')}
                                        </div>
                                    </>
                                )}
                                {draft.kind === 'at_most' && (
                                    <div>
                                        <label className={label} htmlFor="rp-n">n (1 to 10000)</label>
                                        <input id="rp-n" data-testid="rp-n" value={draft.n} onChange={(e) => set({ n: e.target.value })} className={input} />
                                        {problemsAt('/n')}
                                    </div>
                                )}
                            </div>}
                            {draft.kind === 'requires' && (
                                <div className="space-y-2">
                                    <label className="text-xs flex items-center gap-2"><input type="checkbox" data-testid="rp-invalidated-on" checked={draft.invalidated.on} onChange={(e) => set({ invalidated: { ...draft.invalidated, on: e.target.checked } })} />Invalidated by a later event</label>
                                    {draft.invalidated.on && (
                                        <div className="grid grid-cols-3 gap-3">
                                            <input aria-label="Invalidating action" value={draft.invalidated.action} list={listId} onChange={(e) => set({ invalidated: { ...draft.invalidated, action: e.target.value } })} className={`${input} col-span-2 font-mono`} />
                                            <select aria-label="Invalidating phase" value={draft.invalidated.phase} onChange={(e) => set({ invalidated: { ...draft.invalidated, phase: e.target.value } })} className={input}>
                                                {EVENT_PHASES.map((p) => <option key={p} value={p}>{p}</option>)}
                                            </select>
                                        </div>
                                    )}
                                    {draft.invalidated.on && (
                                        <RunPolicyConditionField
                                            name="invalidated"
                                            title="Condition on the invalidating event (advanced)"
                                            profile="run_policy_event"
                                            value={draft.invalidated.condition}
                                            onChange={(condition) => set({ invalidated: { ...draft.invalidated, condition } })}
                                            schema={schema}
                                            schemaError={schemaError}
                                            problems={conditionProblems('/invalidated_by/condition')}
                                            reads={references['/invalidated_by/condition']}
                                            action={draft.invalidated.action}
                                            phase={draft.invalidated.phase}
                                        />
                                    )}
                                </div>
                            )}
                            <RunPolicyConditionField
                                name="rule"
                                title="Condition (advanced)"
                                profile="run_policy_rule"
                                value={draft.condition}
                                onChange={(condition) => set({ condition })}
                                schema={schema}
                                schemaError={schemaError}
                                problems={conditionProblems('/condition')}
                                reads={references['/condition']}
                            />
                            <div className="grid grid-cols-2 gap-3">
                                <div>
                                    <label className={label} htmlFor="rp-effect">Effect</label>
                                    <select id="rp-effect" data-testid="rp-effect" value={effects.includes(draft.effect) ? draft.effect : 'deny'} onChange={(e) => set({ effect: e.target.value })} className={input}>
                                        {effects.map((e) => <option key={e} value={e}>{RUN_POLICY_EFFECT_LABELS[e as RunPolicyEffect]}</option>)}
                                    </select>
                                    {draft.appliesTo.startsWith('model:') && <p className="text-[11px] text-muted mt-1">A model-emitted tool call can only be refused or warned at the inference surface; place the hold where the tool runs.</p>}
                                </div>
                                <div>
                                    <label className={label} htmlFor="rp-mode">Mode</label>
                                    <select id="rp-mode" data-testid="rp-mode" value={draft.mode} onChange={(e) => { askedEnforce.current = e.target.value === 'enforce'; setEnforceKept(false); set({ mode: e.target.value }); }} className={input}>
                                        {RUN_POLICY_MODES.map((m) => <option key={m} value={m}>{m}</option>)}
                                    </select>
                                    <p className="text-[11px] text-muted mt-1">{RUN_POLICY_MODE_HELP[draft.mode as keyof typeof RUN_POLICY_MODE_HELP]}</p>
                                </div>
                            </div>
                            <div>
                                <label className={label} htmlFor="rp-message">Message to the refused agent (500 characters)</label>
                                <input id="rp-message" data-testid="rp-message" maxLength={500} value={draft.message} onChange={(e) => set({ message: e.target.value })} className={input} />
                                {problemsAt('/message')}
                            </div>
                        </>
                    )}
                    {enforceKept && (
                        <p className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-xs dark:border-amber-800 dark:bg-amber-950/30" role="status" data-testid="rp-enforce-kept">
                            The rule stays in audit: a check proves it can never pass in enforce. Fix what the checks name, then enforce it.
                        </p>
                    )}
                    <RunPolicyChecks checks={liveNow?.checks ?? refusedChecks ?? policy?.checks ?? []} testId="rp-checks" />
                    <RunPolicyReads references={references} />
                    {liveError && <p className="text-xs text-amber-800" data-testid="rp-check-error">{liveError}</p>}
                    <RunPolicyBacktestPanel aiSystemId={aiSystemId} policyId={policy?.id ?? null} prepare={backtestDefinition} onOpenRun={onOpenRun} />
                    <label className="text-xs flex items-center gap-2"><input type="checkbox" checked={draft.enabled} onChange={(e) => set({ enabled: e.target.checked })} />Enabled</label>
                    {shown.filter((p) => !jsonMode && !KNOWN_PATHS.has(p.path) && !isShownBesideField(p.path) && !(isConsumes && (p.path.startsWith('/outcome') || p.path.startsWith('/match') || p.path === '/max_age_seconds'))).map((p) => (
                        <p key={p.path + p.problem} className="text-xs text-red-700" data-testid={`rp-problem-${p.path}`}>{p.path}: {problemText(p.problem)}</p>
                    ))}
                    {error && <p className="text-xs text-red-700" data-testid="rp-error">{error}</p>}
                    {widening.length > 0 && (
                        <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 text-xs dark:border-amber-800 dark:bg-amber-950/30" data-testid="rp-widening">
                            <p className="font-medium">This save loosens the policy: it permits steps it refused or held before.</p>
                            <ul className="list-disc ml-5">{widening.map((w) => <li key={w}>{w}</li>)}</ul>
                            <p className="mt-1">A loosened policy changes the contract and needs a new approval.</p>
                            <button type="button" data-testid="rp-widening-confirm" onClick={() => void submit(true)} className="mt-2 px-3 py-1 border border-amber-500 rounded-lg">Save anyway</button>
                        </div>
                    )}
                </div>
                <div className="flex justify-end gap-2 px-5 py-3 border-t border-default">
                    <button type="button" onClick={onClose} className="px-3 py-1.5 text-sm border border-strong rounded-lg">Cancel</button>
                    <button type="button" data-testid="rp-save" disabled={saving || (liveNow?.problems.length ?? 0) > 0} onClick={() => void submit(false)} className="px-3 py-1.5 text-sm bg-primary-600 text-white rounded-lg">Save</button>
                </div>
            </div>
            {consumeOpen && (
                <ConsumeOutcomeEditor
                    aiSystemId={aiSystemId}
                    value={draft.consume}
                    pointers={pointers}
                    problems={problems}
                    onApply={(consume) => {
                        set({ consume });
                        setConsumeOpen(false);
                    }}
                    onClose={() => setConsumeOpen(false)}
                />
            )}
            {savedWarnings && (
                <div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/40 p-4" role="alertdialog" aria-modal="true" aria-label="Saved with advice" data-testid="rp-warnings">
                    <div className="bg-surface border border-default rounded-xl shadow-xl w-full max-w-md p-5 space-y-3">
                        <h2 className="text-sm font-semibold text-default">Saved, with advice</h2>
                        <p className="text-xs text-secondary">The policy is saved. The Control Plane advises:</p>
                        <ul className="list-disc ml-5 text-xs space-y-1">
                            {savedWarnings.map((w) => (
                                <li key={w.path + w.warning} data-testid={`rp-warning-${w.warning}`}>{warningText(w.warning)}{w.path && <span className="text-muted"> ({w.path})</span>}</li>
                            ))}
                        </ul>
                        <RunPolicyChecks checks={savedChecks} testId="rp-saved-checks" />
                        <div className="flex justify-end">
                            <button type="button" data-testid="rp-warnings-done" onClick={onSaved} className="px-3 py-1.5 text-sm bg-primary-600 text-white rounded-lg">Done</button>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
}

/** The JSON of a rule with its mode set to audit; text that is not a JSON object is left as it is. */
function withAudit(text: string): string {
    const parsed = parseJson(text);
    return isRecord(parsed) ? JSON.stringify({ ...parsed, mode: 'audit' }, null, 2) : text;
}

/** A proposed rule as the policy it would be once saved, so the form reads it like a stored one. */
function proposedPolicy(rule: RunPolicyRule): RunPolicy {
    const str = (v: unknown, fallback: string): string => (typeof v === 'string' ? v : fallback);
    return {
        id: str(rule.id, ''),
        kind: str(rule.kind, ''),
        effect: str(rule.effect, 'deny'),
        mode: str(rule.mode, 'audit'),
        enabled: true,
        version: 0,
        message: typeof rule.message === 'string' ? rule.message : null,
        hits: { deny: 0, approval_required: 0, warn: 0, audit: 0 },
        warnings: [],
        checks: [],
        references: {},
        rule,
    };
}

/** Paths the form shows beside their own field. */
const KNOWN_PATHS = new Set([
    '/condition', '/event/condition', '/per/condition', '/sides/0/condition', '/sides/1/condition', '/invalidated_by/condition',
    '/id', '/applies_to/action', '/event/action', '/per/action', '/sides', '/sides/1/action', '/per', '/within', '/n', '/sum', '/max', '/message',
    '/event/fresh_until/fact', '/event/max_age/seconds', '/event/max_age/from_fact',
    '/per/fresh_until/fact', '/per/max_age/seconds', '/per/max_age/from_fact',
]);
const isShownBesideField = (path: string): boolean => /^\/(event|per)\/where|^\/sides\/0\/where/.test(path);
