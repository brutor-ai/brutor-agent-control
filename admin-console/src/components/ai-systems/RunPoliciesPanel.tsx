/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * AI System, Governance, Run policies: the rules that judge a step by what
 * the run did before it. The list shows each policy's kind, effect, mode,
 * version and the verdicts of the last 7 days, and marks the actions the
 * policies name: their steps are written durably before they act.
 */

import { Fragment, useEffect, useState } from 'react';
import { FlaskConical, Pencil, Plus, Trash2 } from 'lucide-react';

import ReadFailureNotice from '../common/ReadFailureNotice';
import { useAuth } from '../../hooks/useAuth';
import { useConfigOwnership } from '../../hooks/useConfigOwnership';
import { ManagedAsCodeBadge } from '../common/ManagedAsCode';
import { useManagedEditGuard } from '../../hooks/useManagedEditGuard';
import { useReadFailures } from '../../hooks/useRead';
import { errorMessage } from '../../lib/narrow';
import {
    actionsOfGroup,
    DURABLE_SENTENCE,
    RUN_POLICY_EFFECT_LABELS,
    RUN_POLICY_MANAGE,
    RUN_POLICY_READ,
    type FactExtractor,
    type GroupActions,
    type RunPolicy,
    type RunPolicyEffect,
    type RunPolicyList,
    type RunPolicyRule,
} from '../../lib/runPolicies';
import { blocksEnforce, goLiveBlockers, type OffendingRunPolicy } from '../../lib/runPolicyChecks';
import RunPolicyBacktestPanel from './RunPolicyBacktestPanel';
import { RunPolicyCheckBadges } from './RunPolicyChecks';
import RunPolicyEditor from './RunPolicyEditor';
import { TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';

interface Props {
    aiSystemId: string;
    /** The contract renders the policies; the host re-queries it after a change. */
    onChanged?: () => void;
    /** The policy a deep link selects: its row is marked and scrolled into view. */
    selectedPolicyId?: string | null;
    /** Opens a run a backtest found, in the run details. */
    onOpenRun?: (rootTaskId: string) => void;
    /** A policy proposed from a baseline: the editor opens on it, as a new policy. */
    proposedRule?: RunPolicyRule | null;
    /** The editor the proposal opened was closed, saved or not. */
    onProposalHandled?: () => void;
}

export default function RunPoliciesPanel({ aiSystemId, onChanged, selectedPolicyId, onOpenRun, proposedRule, onProposalHandled }: Props) {
    const { gatewayClient, hasPermission } = useAuth();
    const ownership = useConfigOwnership('RunPolicy', gatewayClient);
    const managed = useManagedEditGuard();
    const canManage = hasPermission(RUN_POLICY_MANAGE);
    const canRead = hasPermission(RUN_POLICY_READ) || canManage;
    const [list, setList] = useState<RunPolicyList | null>(null);
    const [extractors, setExtractors] = useState<FactExtractor[]>([]);
    const [groupActions, setGroupActions] = useState<GroupActions>({ actions: [], argPointers: {}, toolsByServer: {} });
    const [error, setError] = useState('');
    // The rules the lifecycle gate would refuse, by id; empty when the gate cannot be read.
    const [goLive, setGoLive] = useState<Map<string, OffendingRunPolicy>>(new Map());
    const [editing, setEditing] = useState<RunPolicy | 'new' | null>(proposedRule ? 'new' : null);
    // The proposal the open editor started from; a later "New run policy" starts empty.
    const [seed, setSeed] = useState<RunPolicyRule | null>(proposedRule ?? null);
    const [deleting, setDeleting] = useState<string | null>(null);
    // The policy whose backtest is open under its row.
    const [backtesting, setBacktesting] = useState<string | null>(null);
    const [deleteError, setDeleteError] = useState('');

    // Bumped after a write: the effect below reads the list again.
    const [sideFailure, reads] = useReadFailures<'actions' | 'lifecycle'>();
    const [version, setVersion] = useState(0);
    const reload = () => setVersion((v) => v + 1);

    useEffect(() => {
        let cancelled = false;
        void Promise.all([
            gatewayClient.listRunPolicies(aiSystemId),
            gatewayClient.listFactExtractors(aiSystemId),
            gatewayClient.fetchResourceGroup(aiSystemId).then(
                (group) => ({ group }),
                (e: unknown) => ({ failure: e }),
            ),
            // The gate is read apart from the list: without it the rows carry no go-live badge, and the page says so.
            Promise.resolve()
                .then(() => gatewayClient.fetchAISystemLifecycle(aiSystemId))
                .then(
                    (lifecycle) => ({ lifecycle }),
                    (e: unknown) => ({ failure: e }),
                ),
        ]).then(
            ([policies, ext, groupRead, gateRead]) => {
                if (cancelled) return;
                setList(policies);
                setExtractors(ext.extractors);
                if ('group' in groupRead) {
                    setGroupActions(actionsOfGroup(groupRead.group));
                    reads.loaded('actions');
                } else {
                    setGroupActions({ actions: [], argPointers: {}, toolsByServer: {} });
                    reads.lost('actions', 'Failed to load the actions of the AI System; the pickers of the editor offer none', groupRead.failure);
                }
                if ('lifecycle' in gateRead) {
                    setGoLive(goLiveBlockers(gateRead.lifecycle));
                    reads.loaded('lifecycle');
                } else {
                    setGoLive(new Map());
                    reads.lost('lifecycle', 'Failed to load the lifecycle gate; the rules it would refuse are not marked', gateRead.failure);
                }
                setError('');
            },
            (e: unknown) => {
                if (cancelled) return;
                setList(null);
                setError(errorMessage(e, 'Failed to load the run policies'));
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, aiSystemId, version, reads]);

    const selectedMissing = !!selectedPolicyId && !!list && !list.policies.some((p) => p.id === selectedPolicyId);
    useEffect(() => {
        if (!selectedPolicyId || !list) return;
        document.querySelector(`[data-testid="rp-row-${CSS.escape(selectedPolicyId)}"]`)?.scrollIntoView?.({ block: 'center' });
    }, [selectedPolicyId, list]);

    const closeEditor = () => {
        setEditing(null);
        if (seed) {
            setSeed(null);
            onProposalHandled?.();
        }
    };

    const changed = () => {
        closeEditor();
        reload();
        onChanged?.();
    };

    const remove = async (id: string) => {
        setDeleteError('');
        try {
            await gatewayClient.deleteRunPolicy(aiSystemId, id);
            setDeleting(null);
            changed();
        } catch (e) {
            setDeleteError(errorMessage(e, 'Failed to delete the run policy'));
        }
    };

    if (!canRead) return <p className="text-sm text-muted" data-testid="rp-no-access">Run policies need the run_policy:read permission.</p>;

    const actionOptions = [...new Set([...groupActions.actions, ...extractors.map((e) => e.action)])];

    return (
        <div className="space-y-4" data-testid="run-policies-panel">
            {managed.dialog}
            <div className="flex items-start justify-between gap-3">
                <p className="text-sm text-secondary max-w-2xl">
                    A run policy judges a step by what the run did before it. Start in audit: the verdict is recorded and counted while the step proceeds, then enforce
                    when the hits look right. A change reaches the gateway within 30 seconds.
                </p>
                {canManage && (
                    <button type="button" data-testid="rp-new" onClick={() => { setSeed(null); setEditing('new'); }} className="inline-flex items-center gap-1 px-3 py-1.5 text-sm border border-strong rounded-lg hover:bg-surface-hover">
                        <Plus className="w-4 h-4" />New run policy
                    </button>
                )}
            </div>
            {error && <p className="text-sm text-red-700" data-testid="rp-load-error">{error}</p>}
            <ReadFailureNotice failure={sideFailure('actions')} onRetry={reload} />
            <ReadFailureNotice failure={sideFailure('lifecycle')} onRetry={reload} />
            {selectedMissing && <p className="text-sm text-amber-800" data-testid="rp-selected-missing">Run policy <span className="font-mono">{selectedPolicyId}</span> is not on this AI System (it may have been deleted).</p>}
            {list && list.policies.length === 0 && <p className="text-sm text-muted">This AI System has no run policy.</p>}
            {list && list.policies.length > 0 && (
                <table className="w-full text-sm" data-testid="rp-table">
                    <thead className={TABLE_THEAD}>
                        <tr>
                            <th className={TABLE_TH}>Id</th><th className={TABLE_TH}>Kind</th><th className={TABLE_TH}>Effect</th><th className={TABLE_TH}>Mode</th><th className={TABLE_TH}>Enabled</th><th className={TABLE_TH}>Version</th><th className={TABLE_TH}>Last 7 days</th><th className={TABLE_TH} />
                        </tr>
                    </thead>
                    <tbody className={TABLE_TBODY}>
                        {list.policies.map((p) => (
                            <Fragment key={p.id}>
                            <tr data-testid={`rp-row-${p.id}`} aria-current={p.id === selectedPolicyId ? 'true' : undefined} className={`${p.id === selectedPolicyId ? 'bg-primary-50 ring-1 ring-primary-600' : ''}`}>
                                <td className="px-4 py-3 font-mono">
                                    {p.id}
                                    <ManagedAsCodeBadge owner={ownership.ownerOf(p.id)} className="ml-2" />
                                    <RunPolicyCheckBadges policyId={p.id} checks={p.checks} goLive={goLiveOf(p, goLive)} />
                                </td>
                                <td className="px-4 py-3">{p.kind}</td>
                                <td className="px-4 py-3">{RUN_POLICY_EFFECT_LABELS[p.effect as RunPolicyEffect] ?? p.effect}</td>
                                <td className="px-4 py-3">{p.mode}</td>
                                <td className="px-4 py-3">{p.enabled ? 'yes' : 'no'}</td>
                                <td className="px-4 py-3">v{p.version}</td>
                                <td data-testid={`rp-hits-${p.id}`} className="px-4 py-3 text-xs">
                                    {p.hits.deny} denied, {p.hits.approval_required} held, {p.hits.warn} warned, {p.hits.audit} audit
                                </td>
                                <td className="px-4 py-3 text-right whitespace-nowrap">
                                    {canManage && (
                                        <>
                                            <button type="button" aria-label={`Backtest ${p.id}`} title="Backtest" aria-expanded={backtesting === p.id} data-testid={`rp-backtest-${p.id}`} onClick={() => setBacktesting(backtesting === p.id ? null : p.id)} className="p-1"><FlaskConical className="w-4 h-4" /></button>
                                            <button type="button" aria-label={`Edit ${p.id}`} data-testid={`rp-edit-${p.id}`} onClick={() => managed.guard(ownership.ownerOf(p.id), 'edit', () => setEditing(p))} className="p-1"><Pencil className="w-4 h-4" /></button>
                                            <button type="button" aria-label={`Delete ${p.id}`} data-testid={`rp-delete-${p.id}`} onClick={() => managed.guard(ownership.ownerOf(p.id), 'delete', () => setDeleting(p.id))} className="p-1"><Trash2 className="w-4 h-4" /></button>
                                        </>
                                    )}
                                </td>
                            </tr>
                            {backtesting === p.id && (
                                <tr data-testid={`rp-backtest-row-${p.id}`}>
                                    <td colSpan={8} className="px-4 py-2">
                                        <RunPolicyBacktestPanel aiSystemId={aiSystemId} policyId={p.id} onOpenRun={onOpenRun} />
                                    </td>
                                </tr>
                            )}
                            </Fragment>
                        ))}
                    </tbody>
                </table>
            )}
            {deleting && (
                <div className="rounded-lg border border-red-300 p-3 text-sm space-y-2" data-testid="rp-delete-box">
                    <p>Delete run policy <span className="font-mono">{deleting}</span>? Steps it judged are no longer judged.</p>
                    {deleteError && <p className="text-xs text-red-700">{deleteError}</p>}
                    <button type="button" data-testid="rp-delete-confirm" onClick={() => void remove(deleting)} className="px-3 py-1 border border-red-400 rounded-lg mr-2">Delete</button>
                    <button type="button" onClick={() => setDeleting(null)} className="px-3 py-1 border border-strong rounded-lg">Cancel</button>
                </div>
            )}
            {list && list.namedActions.length > 0 && (
                <div data-testid="rp-named-actions" className="space-y-1">
                    <div className="flex flex-wrap gap-1.5">
                        {list.namedActions.map((a) => (
                            <span key={a} data-testid={`rp-durable-${a}`} className="px-2 py-0.5 text-xs rounded-full border border-default font-mono" title={DURABLE_SENTENCE}>
                                {a} <span className="font-sans text-muted">Recorded durably</span>
                            </span>
                        ))}
                    </div>
                    <p className="text-xs text-muted" data-testid="rp-durable-note">{DURABLE_SENTENCE}</p>
                </div>
            )}
            {editing && (
                <RunPolicyEditor
                    aiSystemId={aiSystemId}
                    policy={editing === 'new' ? null : editing}
                    extractors={extractors}
                    actions={actionOptions}
                    argPointers={groupActions.argPointers}
                    onOpenRun={onOpenRun}
                    initialRule={editing === 'new' ? (seed ?? undefined) : undefined}
                    onSaved={changed}
                    onClose={closeEditor}
                />
            )}
        </div>
    );
}

/**
 * What stops a rule going live: the gate's own finding when it has one, else
 * the rule's current finding when it is enforced and enabled and a check
 * proves it can never pass (the gate would refuse it too).
 */
function goLiveOf(policy: RunPolicy, gate: ReadonlyMap<string, OffendingRunPolicy>): OffendingRunPolicy | null {
    const named = gate.get(policy.id);
    if (named) return named;
    if (!policy.enabled || policy.mode !== 'enforce') return null;
    const blocking = policy.checks.find(blocksEnforce);
    return blocking ? { policyId: policy.id, code: blocking.code, reason: blocking.reason, message: blocking.message } : null;
}
