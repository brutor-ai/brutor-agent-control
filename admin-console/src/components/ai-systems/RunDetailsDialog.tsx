/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Everything the ledger holds about one run, in one window.
 *
 * The runs table is a one-line summary per run and deliberately hides most
 * columns. This dialog is the other end of that trade: every field the
 * rollup carries — identity, the contract that governed it, timing, shape,
 * cost, governance counters, provenance — grouped the way an operator asks
 * about them, with the raw JSON one click away for anything the grouping
 * did not anticipate. Fields are rendered from the record itself, so a new
 * ledger column shows up here without a UI change.
 *
 * Three facts get more than a field row. How the run's steps joined it
 * (run handle, verified chain, asserted id, no proof) is counted per kind
 * with what each means. The opening of a run opened through the run API is
 * named with who opened it: it is a row of the audit log, not a call. And a
 * principal held by a stop of this run is shown with who restored it, or
 * with the button that restores it.
 */

import { useEffect, useLayoutEffect, useState } from 'react';
import { createPortal } from 'react-dom';
import { Check, Copy, PlayCircle, ShieldOff, Square, Workflow, X } from 'lucide-react';

import type { OutcomeConformance, RunAction, RunDetail, RunIntervention, RunSummary } from '../../lib/aiSystemTypes';
import { humanDurationMs } from '../../lib/aiSystemTypes';
import AbortRunDialog, { type AbortRunOptions } from './AbortRunDialog';
import RecordDialog from '../compliance/RecordDialog';
import RunEvidenceSection from './RunEvidenceSection';
import RunEventTimeline from './RunEventTimeline';
import { AgentReleaseChip } from '../agent/AgentReleaseBadges';
import { runRelease } from '../../lib/agentRelease';
import { BasisConformanceBadge, BasisDetails, ErrorCauseText, RunClassChip, RunOutcomeCell } from './RunOutcomeBadges';
import { RUN_CLASS_LABELS, delegateBasisDeviationCount, errorCauseLabel, isRunClass, readActionBasis } from '../../lib/runOutcomes';
import { credentialAttributionOf } from '../../lib/identityPolicy';
import { CredentialAttributionChip } from './CredentialAttributionChip';
import {
    CONTINUITY_KINDS,
    CONTINUITY_KIND_HELP,
    CONTINUITY_KIND_LABELS,
    continuityCountsOf,
    isRunOpening,
    openerLabel,
    principalHoldOf,
    principalHoldRefusal,
} from '../../lib/runContinuity';
import { errorMessage, isRecord } from '../../lib/narrow';
import { countsByKindText } from '../../lib/declaredPrices';
import { runCostSplit, runCostTitle, waivedCount } from '../../lib/toolSpend';

interface RunDetailsDialogProps {
    run: RunSummary;
    /** Loads the full rollup; the summary row is shown until it arrives. */
    fetchRun?: (id: string) => Promise<RunDetail>;
    /** Stop this run. Omitted when the caller has no
     *  abort permission, which is why it is optional rather than disabled:
     *  a control you cannot use should not be on screen at all. */
    onAbort?: (rootTaskId: string, reason: string, options: AbortRunOptions) => Promise<void>;
    /** Reads the stop recorded on this run, if any, for the principal it held. */
    fetchIntervention?: (rootTaskId: string) => Promise<{ intervention: RunIntervention | null }>;
    /** Restores a principal a stop of this run held. Omitted without the
     *  permission to stop runs, which is the permission it needs. */
    onRestorePrincipal?: (rootTaskId: string) => Promise<unknown>;
    /** Open the Composition tab's Simple graph with this run applied (the
     *  run overlay reads the same action projection as this dialog). */
    onShowOnGraph?: () => void;
    /** Open a run policy a verdict in the run's history names. */
    onOpenPolicy?: (policyId: string) => void;
    onClose: () => void;
}

/** Field groups in the order an operator reads them. Anything on the record
 *  that no group names lands in "Other", so nothing is silently dropped. */
const GROUPS: Array<{ title: string; keys: string[] }> = [
    {
        title: 'Identity',
        keys: ['id', 'root_task_id', 'ai_system_id', 'ai_system_name', 'system_kind', 'via_system_ids', 'client_label'],
    },
    {
        title: 'Who',
        keys: ['actor_type', 'actor_id', 'agent_id', 'subject_kind', 'subject_id', 'trace_root_kind'],
    },
    // The credentials that made the run's steps: the lowest level, who the
    // calls are attributed to by it, and the references.
    {
        title: 'Credential',
        keys: ['credential_assurance_min', 'credential_attribution', 'credential_mixed', 'credential_refs'],
    },
    // WHAT software ran it and WHICH release (never who: that is
    // the credential above), with the trust the release came in on.
    {
        title: 'Implementation',
        keys: ['agent_impl_name', 'agent_impl_version', 'agent_impl_build', 'agent_impl_trust', 'implementation_fingerprints'],
    },
    {
        title: 'Contract that governed it',
        keys: ['contract_id', 'contract_hash'],
    },
    {
        title: 'When',
        keys: ['started_at', 'ended_at', 'duration_ms', 'active_duration_ms', 'awaiting_human_ms', 'created_at', 'terminal_state', 'finalized_by', 'reopened_count'],
    },
    // The three questions: how the execution ended (and why it
    // failed), whether the reported outcome is declared, and whether it
    // counts as work; the run class combines them.
    {
        title: 'Outcome',
        keys: [
            'run_class', 'outcome_id', 'outcome_conformance', 'outcome_counts_toward_baseline',
            'outcome_contract_version', 'error_cause', 'delegate_basis_deviation_count',
        ],
    },
    {
        title: 'Shape',
        keys: [
            'action_count', 'step_count', 'turn_count', 'turn_attribution', 'llm_call_count', 'tool_call_count',
            'skill_call_count', 'a2a_call_count', 'max_delegation_depth', 'distinct_tools', 'tool_signature',
            'tool_set_signature', 'tools_used', 'models_used',
        ],
    },
    // Whether the run declared which records it works on, how many
    // distinct records its tool calls named, and the calls that went outside
    // that scope (or named records with no scope declared). Null = the run
    // was finalized before data scope existed.
    {
        title: 'Data scope',
        keys: ['scope_declared', 'records_touched', 'scope_violation_count', 'scope_unbound_count'],
    },
    {
        title: 'Cost and tokens',
        keys: [
            'total_cost_usd', 'model_cost_usd', 'tool_cost_usd', 'unpriced_tool_call_count', 'unpriced_by_kind',
            'total_tokens', 'prompt_tokens', 'completion_tokens', 'first_prompt_tokens',
            'peak_context_tokens', 'peak_context_utilization', 'context_growth',
            'cache_hit_count', 'tokens_saved', 'input_bytes', 'output_bytes',
        ],
    },
    {
        title: 'Governance',
        keys: [
            'error_count', 'tool_error_count', 'tool_error_types', 'retry_count', 'fallback_count',
            'guardrail_trip_count', 'guardrail_block_count', 'policy_denial_count', 'approval_request_count',
            'is_successful', 'is_baseline_eligible', 'is_fragmented',
        ],
    },
    // What run policies did to the run's steps, and how full its history is.
    {
        title: 'Run policies and history',
        keys: ['run_policy_denial_count', 'run_policy_hold_count', 'run_policy_audit_hit_count', 'run_history_events', 'run_history_level', 'run_history_incomplete'],
    },
    // How each step joined the run: the run handle, a verified delegation
    // chain, a run id the caller asserted, or nothing that proves it.
    {
        title: 'Continuity',
        keys: ['continuity'],
    },
    {
        title: 'Evidence and provenance',
        keys: ['chain_integrity', 'source', 'prompt_fingerprint', 'rag_used', 'rag_chunks', 'rag_collection_ids', 'feedback_score'],
    },
    // The sealed action record this run's terminal verdict
    // produced. Rendered with a "View record" button when present.
    {
        title: 'Evidence record',
        keys: ['record_id'],
    },
];

const HIDDEN = new Set(['actions']);

const DURATION_KEYS = new Set(['duration_ms', 'active_duration_ms', 'awaiting_human_ms']);

/** US dollar figures: the run's cost, and its model and declared tool parts. */
const USD_KEYS = new Set(['total_cost_usd', 'model_cost_usd', 'tool_cost_usd']);

function fmt(key: string, v: unknown): string {
    if (v === null || v === undefined || v === '') return '—';
    if (typeof v === 'boolean') return v ? 'yes' : 'no';
    if (key === 'unpriced_by_kind' && isRecord(v)) return countsByKindText(v as Record<string, number>) || '—';
    if (USD_KEYS.has(key) && typeof v === 'number') return `$${v.toFixed(6)}`;
    if (key === 'error_cause' && typeof v === 'string') return `${errorCauseLabel(v)} (${v})`;
    if (key === 'run_class' && isRunClass(v)) return `${RUN_CLASS_LABELS[v]} (${v})`;
    if (key === 'outcome_contract_version' && typeof v === 'number') return `v${v}`;
    // Elapsed and active side by side, each with a readable span: an elapsed
    // figure alone makes a slow approval look like a slow system.
    if (DURATION_KEYS.has(key) && typeof v === 'number') {
        return v >= 1000 ? `${humanDurationMs(v)} (${v.toLocaleString()} ms)` : `${v.toLocaleString()} ms`;
    }
    if (/_at$/.test(key) && typeof v === 'string') {
        const d = new Date(v);
        return Number.isNaN(d.getTime()) ? v : `${d.toLocaleString()} (${v})`;
    }
    if (Array.isArray(v)) return v.length === 0 ? '—' : v.map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ');
    if (typeof v === 'object') return JSON.stringify(v);
    if (typeof v === 'string') return v;
    if (typeof v === 'number' || typeof v === 'bigint') return v.toString();
    return typeof v;
}

/** The release as every other surface names it (name@version, build,
 *  trust), and the channel it came through: the normalised client label. */
function RunReleaseLine({ record }: { record: Record<string, unknown> }) {
    const release = runRelease(record);
    const client = typeof record.client_label === 'string' && record.client_label ? record.client_label : null;
    return (
        <p className="mb-1 flex flex-wrap items-center gap-1.5 text-xs" data-testid="run-details-release">
            {release ? (
                <AgentReleaseChip release={release} showApproval={false} />
            ) : (
                <span className="italic text-muted">No release declared on this run.</span>
            )}
            {client && (
                <span className="text-muted" data-testid="run-details-client">
                    via client <code className="font-mono text-default">{client}</code>
                </span>
            )}
        </p>
    );
}

/** The outcome at a glance: run class, the reported outcome with its
 *  conformance and baseline marker, and the error cause when it failed. */
function RunOutcomeLine({ record }: { record: Record<string, unknown> }) {
    const str = (k: string) => (typeof record[k] === 'string' ? record[k] : null);
    const conformance = str('outcome_conformance') as OutcomeConformance | null;
    const counts = typeof record.outcome_counts_toward_baseline === 'boolean' ? record.outcome_counts_toward_baseline : null;
    return (
        <p className="mb-1 flex flex-wrap items-center gap-2 text-xs" data-testid="run-details-outcome">
            <RunClassChip cls={str('run_class')} testId="run-details-class" />
            <RunOutcomeCell
                run={{
                    id: typeof record.id === 'string' ? record.id : 'run',
                    outcome_id: str('outcome_id'),
                    outcome_conformance: conformance,
                    outcome_counts_toward_baseline: counts,
                }}
            />
            {str('error_cause') && <ErrorCauseText cause={str('error_cause')} testId="run-details-error-cause" />}
            {delegateBasisDeviationCount(record) > 0 && (
                <span
                    className="text-red-700 dark:text-red-300"
                    title="Delegated outcomes of this run whose delegate gave no valid basis. Never part of the run class."
                    data-testid="run-details-basis-deviations"
                >
                    Delegate basis deviations: {delegateBasisDeviationCount(record)}
                </span>
            )}
        </p>
    );
}

/** What the run cost, split: model spend plus declared tool spend, the
 *  calls with no declared price, and the priced calls not charged (their
 *  price is charged on success only and they failed). Nothing for a run
 *  read from before declared prices: its split is unknown. */
function CostSplitLine({ record, actions }: { record: Record<string, unknown>; actions: RunAction[] | undefined }) {
    const num = (k: string) => (typeof record[k] === 'number' ? record[k] : undefined);
    const split = runCostSplit({
        total_cost_usd: num('total_cost_usd'),
        tool_cost_usd: num('tool_cost_usd'),
        model_cost_usd: num('model_cost_usd'),
        unpriced_tool_call_count: num('unpriced_tool_call_count'),
        unpriced_by_kind: isRecord(record.unpriced_by_kind) ? (record.unpriced_by_kind as Record<string, number>) : undefined,
    });
    if (!split.known) return null;
    const waived = waivedCount(actions);
    return (
        <div className="mb-1 text-xs text-default space-y-0.5">
            <p data-testid="run-details-cost-split">{runCostTitle(split)}</p>
            {waived > 0 && (
                <p className="text-muted" data-testid="run-details-waived">
                    {waived} priced call{waived === 1 ? '' : 's'} not charged: charged on success only, and the call failed.
                </p>
            )}
        </div>
    );
}

/** What each delegate reported on the outbound A2A calls of the run: its
 *  outcome, how its basis was judged, and the basis itself (the clear record
 *  id only while it is kept and the caller may read it). */
function DelegateOutcomes({ actions }: { actions: RunAction[] | undefined }) {
    const rows = (actions ?? []).flatMap((a) => {
        const basis = readActionBasis(a);
        return basis ? [{ action: a, basis }] : [];
    });
    if (rows.length === 0) return null;
    return (
        <section data-testid="run-details-delegate-outcomes">
            <h3 className="text-xs font-semibold text-default mb-1">Delegate outcomes</h3>
            <ul className="space-y-2">
                {rows.map(({ action, basis }, i) => {
                    const key = action.id ?? String(i);
                    return (
                        <li key={key} className="text-xs" data-testid={`delegate-outcome-${key}`}>
                            <div className="flex flex-wrap items-center gap-2">
                                {action.number && <span className="font-mono text-muted">{action.number}</span>}
                                <span className="text-default">{action.delegate_system_name ?? action.delegate_system_id ?? 'Delegate'}</span>
                                {basis.outcomeId && <code className="font-mono text-default">{basis.outcomeId}</code>}
                                <BasisConformanceBadge conformance={basis.conformance} testId={`delegate-outcome-badge-${key}`} />
                            </div>
                            <BasisDetails
                                mode="clear"
                                sealed={basis.sealed}
                                clear={basis.clear}
                                erased={basis.erased}
                                withheld={basis.withheld}
                                unreadable={basis.unreadable}
                                testId={`delegate-outcome-basis-${key}`}
                            />
                        </li>
                    );
                })}
            </ul>
        </section>
    );
}

/** The steps of the run per way they joined it. */
function ContinuityCounts({ record }: { record: Record<string, unknown> }) {
    const counts = continuityCountsOf(record);
    if (!counts) return <span>—</span>;
    return (
        <ul className="space-y-0.5" data-testid="run-details-continuity">
            {CONTINUITY_KINDS.map((kind) => (
                <li key={kind} title={CONTINUITY_KIND_HELP[kind]} data-testid={`run-details-continuity-${kind}`}>
                    <span className="tabular-nums font-medium">{counts[kind].toLocaleString()}</span>{' '}
                    <span className="text-secondary">{CONTINUITY_KIND_LABELS[kind]}</span>
                </li>
            ))}
        </ul>
    );
}

/** The opening of a run opened before its first step: who opened it, and when. */
function RunOpenedLine({ actions }: { actions: RunAction[] | undefined }) {
    const opening = actions?.find(isRunOpening);
    if (!opening) return null;
    const by = openerLabel(opening.opened_by);
    const at = opening.timestamp ? new Date(opening.timestamp) : null;
    return (
        <p className="mb-1 flex items-center gap-1.5 text-xs text-secondary" data-testid="run-details-opened">
            <PlayCircle className="h-3.5 w-3.5 text-muted" />
            Run opened{by ? ` by ${by}` : ''}
            {at && !Number.isNaN(at.getTime()) ? ` at ${at.toLocaleString()}` : ''}, before its first step. The opening is
            recorded in the audit log and is not a call.
        </p>
    );
}

/** The principal a stop of this run held, and its restoration. */
function PrincipalHoldSection({
    intervention,
    onRestore,
}: {
    intervention: RunIntervention;
    onRestore?: () => Promise<void>;
}) {
    const hold = principalHoldOf(intervention);
    const [confirming, setConfirming] = useState(false);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    if (!hold) return null;
    const restore = async () => {
        if (!onRestore) return;
        setBusy(true);
        setError('');
        try {
            await onRestore();
            setConfirming(false);
        } catch (err: unknown) {
            setError(principalHoldRefusal(err) ?? errorMessage(err, 'Failed to restore the principal'));
        } finally {
            setBusy(false);
        }
    };
    return (
        <section className="rounded-lg border border-amber-300 bg-amber-50 p-3 dark:border-amber-800 dark:bg-amber-950/30" data-testid="run-details-principal-hold">
            <h3 className="mb-1 flex items-center gap-1.5 text-xs font-semibold text-default">
                <ShieldOff className="h-3.5 w-3.5" />
                {hold.restoredAt ? 'Principal held by the stop of this run, since restored' : 'Principal held by the stop of this run'}
            </h3>
            <p className="text-xs text-secondary">
                <code className="font-mono text-default" data-testid="run-details-held-principal">
                    {hold.principalRef}
                </code>
            </p>
            {hold.restoredAt ? (
                <p className="mt-1 text-xs text-secondary" data-testid="run-details-principal-restored">
                    Restored by {hold.restoredBy ?? 'an administrator'} on {new Date(hold.restoredAt).toLocaleString()}.
                </p>
            ) : (
                <>
                    <p className="mt-1 text-xs text-secondary">
                        Its side-effecting actions are refused in every run until a person restores it. Read-only steps, model
                        calls included, still work.
                    </p>
                    {onRestore && !confirming && (
                        <button
                            type="button"
                            onClick={() => setConfirming(true)}
                            className="mt-2 rounded-lg border border-strong bg-surface px-2.5 py-1 text-xs font-medium hover:bg-surface-hover"
                            data-testid="run-details-restore-principal"
                        >
                            Restore principal
                        </button>
                    )}
                    {onRestore && confirming && (
                        <div className="mt-2 flex flex-wrap items-center gap-2" data-testid="run-details-restore-confirm">
                            <span className="text-xs text-default">Allow its side-effecting actions again?</span>
                            <button
                                type="button"
                                disabled={busy}
                                onClick={() => void restore()}
                                className="rounded-lg bg-primary-600 px-2.5 py-1 text-xs font-medium text-white hover:bg-primary-700 disabled:opacity-50"
                                data-testid="run-details-restore-principal-confirm"
                            >
                                Restore
                            </button>
                            <button
                                type="button"
                                disabled={busy}
                                onClick={() => setConfirming(false)}
                                className="rounded-lg border border-strong px-2.5 py-1 text-xs hover:bg-surface-hover"
                            >
                                Cancel
                            </button>
                        </div>
                    )}
                    {error && (
                        <p className="mt-1 text-xs text-red-700" data-testid="run-details-restore-error">
                            {error}
                        </p>
                    )}
                </>
            )}
        </section>
    );
}

export default function RunDetailsDialog({
    run,
    fetchRun,
    onAbort,
    fetchIntervention,
    onRestorePrincipal,
    onShowOnGraph,
    onOpenPolicy,
    onClose,
}: RunDetailsDialogProps) {
    const [detail, setDetail] = useState<RunDetail | null>(null);
    const [error, setError] = useState('');
    const [raw, setRaw] = useState(false);
    const [aborting, setAborting] = useState(false);
    const [copied, setCopied] = useState(false);
    const [recordOpen, setRecordOpen] = useState(false);
    const [intervention, setIntervention] = useState<RunIntervention | null>(null);
    const [interventionError, setInterventionError] = useState('');
    const rootTaskId = run.root_task_id ?? run.id;

    // Bumped after a stop or a restore: the stop is read again.
    const [interventionRev, setInterventionRev] = useState(0);
    const reloadIntervention = () => setInterventionRev((n) => n + 1);

    useEffect(() => {
        if (!fetchIntervention) return;
        let cancelled = false;
        fetchIntervention(rootTaskId).then(
            (answer) => {
                if (cancelled) return;
                setIntervention(answer.intervention);
                setInterventionError('');
            },
            (err: unknown) => {
                // The stop is read for the principal it held; without it the
                // rest of the dialog is unchanged, and it says the stop is unknown.
                if (cancelled) return;
                setIntervention(null);
                setInterventionError(errorMessage(err, 'Failed to read the stop of this run'));
            },
        );
        return () => {
            cancelled = true;
        };
    }, [fetchIntervention, rootTaskId, interventionRev]);

    // Attached in the commit that shows the dialog: a passive effect can run
    // after it is already visible, and an Escape pressed then would be lost.
    useLayoutEffect(() => {
        const onKey = (e: KeyboardEvent) => {
            if (e.key === 'Escape') onClose();
        };
        document.addEventListener('keydown', onKey);
        return () => document.removeEventListener('keydown', onKey);
    }, [onClose]);

    useEffect(() => {
        let cancelled = false;
        if (!fetchRun) return;
        fetchRun(run.id)
            .then((d) => {
                if (!cancelled) setDetail(d);
            })
            .catch((err: unknown) => {
                if (!cancelled) setError(err instanceof Error ? err.message : 'Failed to load run');
            });
        return () => {
            cancelled = true;
        };
    }, [fetchRun, run.id]);

    const record: Record<string, unknown> = { ...run, ...(detail ?? {}) };
    const named = new Set(GROUPS.flatMap((g) => g.keys));
    const other = Object.keys(record)
        .filter((k) => !named.has(k) && !HIDDEN.has(k))
        .sort();
    const groups = [...GROUPS, ...(other.length ? [{ title: 'Other', keys: other }] : [])];
    const printable = Object.fromEntries(Object.entries(record).filter(([k]) => !HIDDEN.has(k)));
    const recordId = typeof record.record_id === 'string' && record.record_id ? record.record_id : null;
    const evidenceRoot = run.root_task_id || null;

    const copyJson = () => {
        void (async () => {
            try {
                await navigator.clipboard.writeText(JSON.stringify(printable, null, 2));
                setCopied(true);
                setTimeout(() => setCopied(false), 1500);
            } catch {
                // Clipboard denied; the JSON view is on screen either way.
            }
        })();
    };

    return createPortal(
        <div
            className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4"
            role="dialog"
            aria-modal="true"
            aria-label={`Run ${run.id} details`}
            data-testid="run-details-dialog"
            onMouseDown={(e) => {
                if (e.target === e.currentTarget) onClose();
            }}
        >
            <div className="bg-surface border border-default rounded-xl shadow-xl w-full max-w-3xl max-h-[85vh] flex flex-col">
                <div className="flex items-center justify-between gap-3 px-5 py-3 border-b border-default">
                    <div className="min-w-0">
                        <h2 className="text-sm font-semibold text-default">Run details</h2>
                        <p className="font-mono text-xs text-secondary truncate" title={run.id}>
                            {run.id}
                        </p>
                    </div>
                    <div className="flex items-center gap-2 shrink-0">
                        {onAbort && !run.terminal_state && (
                            <button
                                type="button"
                                onClick={() => setAborting(true)}
                                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-red-700 border border-red-300 rounded-lg hover:bg-red-50 dark:border-red-800 dark:hover:bg-red-950/40"
                                data-testid="run-details-abort"
                            >
                                <Square className="w-3.5 h-3.5" />
                                Stop run
                            </button>
                        )}
                        {onShowOnGraph && (
                            <button
                                type="button"
                                onClick={() => {
                                    onShowOnGraph();
                                    onClose();
                                }}
                                className="inline-flex items-center gap-1 px-2.5 py-1 text-xs border border-strong rounded-lg hover:bg-surface-hover"
                                data-testid="run-details-show-on-graph"
                            >
                                <Workflow className="w-3.5 h-3.5" />
                                Show on graph
                            </button>
                        )}
                        <button
                            type="button"
                            onClick={() => setRaw((r) => !r)}
                            className="px-2.5 py-1 text-xs border border-strong rounded-lg hover:bg-surface-hover"
                            data-testid="run-details-raw"
                        >
                            {raw ? 'Grouped view' : 'Raw JSON'}
                        </button>
                        <button
                            type="button"
                            onClick={copyJson}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs border border-strong rounded-lg hover:bg-surface-hover"
                            data-testid="run-details-copy"
                        >
                            {copied ? <Check className="w-3.5 h-3.5 text-green-600" /> : <Copy className="w-3.5 h-3.5" />}
                            Copy JSON
                        </button>
                        <button
                            type="button"
                            onClick={onClose}
                            aria-label="Close run details"
                            className="p-1 rounded hover:bg-surface-raised text-muted"
                            data-testid="run-details-close"
                        >
                            <X className="w-5 h-5" />
                        </button>
                    </div>
                </div>

                {recordOpen && recordId && (
                    <RecordDialog recordId={recordId} onClose={() => setRecordOpen(false)} />
                )}

                {aborting && onAbort && (
                    <AbortRunDialog
                        rootTaskId={rootTaskId}
                        aiSystemName={run.ai_system_name}
                        onConfirm={async (reason, options) => {
                            await onAbort(rootTaskId, reason, options);
                            setAborting(false);
                            reloadIntervention();
                        }}
                        onCancel={() => setAborting(false)}
                    />
                )}

                <div className="overflow-y-auto px-5 py-4 text-sm">
                    {error && (
                        <p className="mb-3 text-xs text-red-700" data-testid="run-details-error">
                            {error} — showing the summary row only.
                        </p>
                    )}
                    {!error && fetchRun && !detail && (
                        <p className="mb-3 text-xs text-muted">Loading the full rollup…</p>
                    )}
                    {raw ? (
                        <pre className="text-xs font-mono whitespace-pre-wrap break-all bg-surface-alt border border-default rounded p-3" data-testid="run-details-json">
                            {JSON.stringify(printable, null, 2)}
                        </pre>
                    ) : (
                        <div className="space-y-4">
                            {interventionError && (
                                <p className="text-xs text-red-700" data-testid="run-details-intervention-error">
                                    {interventionError}: whether it held a principal is not shown.
                                </p>
                            )}
                            {intervention && (
                                <PrincipalHoldSection
                                    intervention={intervention}
                                    onRestore={
                                        onRestorePrincipal
                                            ? async () => {
                                                  await onRestorePrincipal(rootTaskId);
                                                  reloadIntervention();
                                              }
                                            : undefined
                                    }
                                />
                            )}
                            {groups.map((g) => {
                                const rows = g.keys.filter((k) => k in record);
                                if (rows.length === 0) return null;
                                return (
                                    <section key={g.title} data-testid={`run-details-group-${g.title.toLowerCase().replace(/[^a-z]+/g, '-')}`}>
                                        <h3 className="text-xs font-semibold text-default mb-1">{g.title}</h3>
                                        {g.title === 'Implementation' && <RunReleaseLine record={record} />}
                                        {g.title === 'Outcome' && <RunOutcomeLine record={record} />}
                                        {g.title === 'When' && <RunOpenedLine actions={detail?.actions} />}
                                        {g.title === 'Cost and tokens' && <CostSplitLine record={record} actions={detail?.actions} />}
                                        <dl className="grid grid-cols-[minmax(160px,1fr)_2fr] gap-x-4 gap-y-1">
                                            {rows.map((k) => (
                                                <div key={k} className="contents">
                                                    <dt className="text-xs text-muted font-mono">{k}</dt>
                                                    <dd className="text-xs text-default break-all" data-testid={`run-field-${k}`}>
                                                        {k === 'credential_attribution' && credentialAttributionOf(record) ? (
                                                            <CredentialAttributionChip run={record} id={run.id} />
                                                        ) : k === 'continuity' ? (
                                                            <ContinuityCounts record={record} />
                                                        ) : (
                                                            fmt(k, record[k])
                                                        )}
                                                        {k === 'record_id' && recordId && (
                                                            <button
                                                                type="button"
                                                                onClick={() => setRecordOpen(true)}
                                                                className="ml-2 px-2 py-0.5 text-[11px] border border-strong rounded hover:bg-surface-hover"
                                                                data-testid="run-details-view-record"
                                                            >
                                                                View record
                                                            </button>
                                                        )}
                                                    </dd>
                                                </div>
                                            ))}
                                        </dl>
                                    </section>
                                );
                            })}
                            <DelegateOutcomes actions={detail?.actions} />
                            {/* The run's recorded steps, run policy verdicts and the history bar. */}
                            {evidenceRoot && <RunEventTimeline runId={evidenceRoot} onOpenPolicy={onOpenPolicy} />}
                            {/* Each step's sealed record, chain links, bundle / verify. */}
                            {evidenceRoot && <RunEvidenceSection rootTaskId={evidenceRoot} />}
                        </div>
                    )}
                </div>
            </div>
        </div>,
        document.body,
    );
}
