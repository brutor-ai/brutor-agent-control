/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The runs in flight: where an operator finds the run to stop.
 *
 * Mission Control → Live runs lists every AI System's; an AI System's Runs
 * tab lists its own (`aiSystemId`). Each run shows what its run details show
 * once it has ended, so far: its AI System, who or what it is for, its steps,
 * tokens and cost, and the credential level of its steps with what that
 * attributes the run to. A run with an abort in force says whether the abort
 * has bitten ("requested" or "effective").
 *
 * Stop is offered to an administrator holding `run:abort` and opens the same
 * dialog as a run's details: a reason is required, and the dialog says that
 * a call already in flight completes.
 */

import { useEffect, useState } from 'react';
import { Loader2, Radio, RefreshCw, Square } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import { useAuth } from '../../hooks/useAuth';
import { useToast } from '../common/Toast';
import { errorMessage } from '../../lib/narrow';
import { ASSURANCE_LEVELS, LEVEL_LABELS } from '../../lib/identityPolicy';
import type { LiveRun, LiveRunsResponse } from '../../lib/aiSystemTypes';
import { TABLE_TBODY, TABLE_TH_TYPE, TABLE_THEAD } from '../ui/tableStyles';
import { Pagination } from '../ui/Pagination';

/** Runs per page; the server pages the list (`limit` + `offset` against `total`). */
const PAGE_SIZE = 50;
import { CredentialAttributionChip } from './CredentialAttributionChip';
import AbortRunDialog from './AbortRunDialog';
import { LIVE_RUNS_REFRESH_MS, LIVE_WINDOWS, RUN_ABORT } from '../../lib/liveRuns';

interface LiveRunsPanelProps {
    /** Only this AI System's runs; every AI System's when absent. */
    aiSystemId?: string;
    /** Opens a route of the app (an AI System's Runs tab). */
    setActiveTab?: (tab: string) => void;
}

function levelLabel(level: string | null | undefined): string {
    if (!level) return 'No level';
    return (ASSURANCE_LEVELS as readonly string[]).includes(level)
        ? LEVEL_LABELS[level as (typeof ASSURANCE_LEVELS)[number]]
        : level;
}

function since(iso: string | null | undefined, now: number): string {
    if (!iso) return '—';
    const seconds = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
    if (seconds < 60) return `${seconds}s ago`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
    return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m ago`;
}

function forWhom(run: LiveRun): string | null {
    if (run.subject_id) return `${run.subject_kind || 'subject'} ${run.subject_id}`;
    if (run.client_label) return `via ${run.client_label}`;
    return null;
}

export default function LiveRunsPanel({ aiSystemId, setActiveTab }: LiveRunsPanelProps) {
    const { fetchLiveRuns, abortRun } = useGateway();
    const { hasPermission } = useAuth();
    const toast = useToast();
    const canStop = hasPermission(RUN_ABORT);

    const [windowSeconds, setWindowSeconds] = useState(LIVE_WINDOWS[0].seconds);
    const [offset, setOffset] = useState(0);
    const [answer, setAnswer] = useState<LiveRunsResponse | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const [stopping, setStopping] = useState<LiveRun | null>(null);
    const [now, setNow] = useState(() => Date.now());

    // Bumped to read the list again now (Refresh, after a stop).
    const [reload, setReload] = useState(0);

    useEffect(() => {
        let current = true;
        const read = () => {
            fetchLiveRuns({ aiSystemId, windowSeconds, offset, limit: PAGE_SIZE }).then(
                (next) => {
                    if (!current) return;
                    setAnswer(next);
                    setError(null);
                    setLoading(false);
                    setNow(Date.now());
                },
                (err: unknown) => {
                    if (!current) return;
                    setError(errorMessage(err, 'Failed to load the runs in flight'));
                    setLoading(false);
                    setNow(Date.now());
                },
            );
        };
        read();
        const timer = window.setInterval(read, LIVE_RUNS_REFRESH_MS);
        return () => {
            current = false;
            window.clearInterval(timer);
        };
    }, [fetchLiveRuns, aiSystemId, windowSeconds, offset, reload]);

    // Another AI System's runs start on their first page.
    useEffect(() => setOffset(0), [aiSystemId]);

    const stop = async (run: LiveRun, reason: string) => {
        const res = await abortRun(run.root_task_id, reason);
        setStopping(null);
        if (res.already_requested) toast.info('Already stopping', 'An abort was already in force on this run.');
        else toast.success('Stop requested', 'The run is refused at its next governed action.');
        setReload((n) => n + 1);
    };

    const runs = answer?.runs ?? [];

    return (
        <section data-testid="live-runs-panel" className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                    <h3 className="text-sm font-semibold text-default flex items-center gap-2">
                        <Radio className="w-4 h-4 text-primary-600" /> Live runs
                    </h3>
                    <p className="text-xs text-muted mt-0.5 max-w-2xl">
                        Runs that have not ended. Counts, tokens and cost are so far; the credential is
                        the weakest that made a step of the run.
                    </p>
                </div>
                <div className="flex items-center gap-2">
                    <select
                        aria-label="Live window"
                        value={windowSeconds}
                        onChange={(e) => {
                            setWindowSeconds(Number(e.target.value));
                            setOffset(0);
                        }}
                        className="px-2 py-1.5 text-xs border border-strong rounded-md bg-surface"
                    >
                        {LIVE_WINDOWS.map((w) => (
                            <option key={w.seconds} value={w.seconds}>{w.label}</option>
                        ))}
                    </select>
                    <button
                        type="button"
                        onClick={() => setReload((n) => n + 1)}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs border border-strong rounded-md hover:bg-surface-hover"
                    >
                        <RefreshCw className="w-3.5 h-3.5" /> Refresh
                    </button>
                </div>
            </div>

            {error && (
                <div role="alert" className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-md px-3 py-2">
                    {error}
                </div>
            )}

            {loading && !answer ? (
                <div className="flex items-center gap-2 text-muted py-6 justify-center text-sm">
                    <Loader2 className="w-4 h-4 animate-spin" /> Loading the runs in flight…
                </div>
            ) : runs.length === 0 ? (
                <p className="text-sm text-muted py-6 text-center border border-dashed border-strong rounded-md" data-testid="live-runs-empty">
                    No run in flight{aiSystemId ? ' for this AI System' : ''}.
                </p>
            ) : (
                <div className="overflow-x-auto">
                    <table className="w-full text-sm">
                        <thead className={TABLE_THEAD}>
                            <tr className="text-left">
                                <th className={`px-3 py-2 ${TABLE_TH_TYPE}`}>Run</th>
                                {!aiSystemId && <th className={`px-3 py-2 ${TABLE_TH_TYPE}`}>AI System</th>}
                                <th className={`px-3 py-2 ${TABLE_TH_TYPE}`}>Started</th>
                                <th className={`px-3 py-2 ${TABLE_TH_TYPE}`}>Last step</th>
                                <th className={`px-3 py-2 ${TABLE_TH_TYPE}`}>Steps</th>
                                <th className={`px-3 py-2 ${TABLE_TH_TYPE}`}>Credential</th>
                                <th className={`px-3 py-2 ${TABLE_TH_TYPE}`}>Tokens · cost</th>
                                <th className={`px-3 py-2 ${TABLE_TH_TYPE}`}>Stop</th>
                            </tr>
                        </thead>
                        <tbody className={TABLE_TBODY}>
                            {runs.map((run) => (
                                <tr key={run.root_task_id} data-testid={`live-run-${run.root_task_id}`}>
                                    <td className="px-3 py-2 align-top">
                                        <code className="font-mono text-xs">{run.root_task_id}</code>
                                        {forWhom(run) && <div className="text-xs text-muted">{forWhom(run)}</div>}
                                        {run.agent_impl_name && (
                                            <div className="text-xs text-muted">
                                                {run.agent_impl_name}{run.agent_impl_version ? ` ${run.agent_impl_version}` : ''}
                                            </div>
                                        )}
                                    </td>
                                    {!aiSystemId && (
                                        <td className="px-3 py-2 align-top">
                                            {run.ai_system_id ? (
                                                setActiveTab ? (
                                                    <button
                                                        type="button"
                                                        className="text-primary-600 hover:underline text-left"
                                                        onClick={() => setActiveTab(`ai-systems:${run.ai_system_id}:runs`)}
                                                    >
                                                        {run.ai_system_name ?? run.ai_system_id}
                                                    </button>
                                                ) : (run.ai_system_name ?? run.ai_system_id)
                                            ) : (
                                                <span className="text-muted" title="No AI System at or above the group this run started in">
                                                    Unattributed
                                                </span>
                                            )}
                                        </td>
                                    )}
                                    <td className="px-3 py-2 align-top text-xs" title={run.started_at ?? undefined}>{since(run.started_at, now)}</td>
                                    <td className="px-3 py-2 align-top text-xs" title={run.last_step_at ?? undefined}>{since(run.last_step_at, now)}</td>
                                    <td className="px-3 py-2 align-top text-xs">
                                        {run.step_count}
                                        <div className="text-muted">
                                            {run.llm_call_count} LLM · {run.tool_call_count} tool
                                            {run.error_count > 0 && <span className="text-red-700"> · {run.error_count} failed</span>}
                                        </div>
                                    </td>
                                    <td className="px-3 py-2 align-top text-xs">
                                        <div data-testid={`live-run-level-${run.root_task_id}`}>
                                            {levelLabel(run.credential_assurance_min)}
                                            {run.credential_mixed && <span className="text-muted" title={(run.credential_refs ?? []).join('\n')}> · several credentials</span>}
                                        </div>
                                        <CredentialAttributionChip run={run} id={run.root_task_id} />
                                    </td>
                                    <td className="px-3 py-2 align-top text-xs">
                                        {run.total_tokens.toLocaleString()}
                                        <div className="text-muted">${run.total_cost_usd.toFixed(4)}</div>
                                    </td>
                                    <td className="px-3 py-2 align-top text-xs">
                                        {run.intervention ? (
                                            <span
                                                data-testid={`live-run-intervention-${run.root_task_id}`}
                                                title={run.intervention.reason}
                                                className={`inline-flex px-2 py-0.5 rounded font-medium ${run.intervention.status === 'effective' ? 'bg-red-50 text-red-800' : 'bg-amber-50 text-amber-800'}`}
                                            >
                                                {run.intervention.status === 'effective' ? 'Stopped at a step' : 'Stop requested'}
                                            </span>
                                        ) : canStop ? (
                                            <button
                                                type="button"
                                                onClick={() => setStopping(run)}
                                                className="inline-flex items-center gap-1 px-2 py-1 rounded-md border border-red-200 text-red-700 hover:bg-red-50"
                                            >
                                                <Square className="w-3 h-3" /> Stop run
                                            </button>
                                        ) : (
                                            <span className="text-muted">—</span>
                                        )}
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}

            {answer && answer.total > 0 && (
                <Pagination
                    offset={offset}
                    pageSize={PAGE_SIZE}
                    total={answer.total}
                    onChange={setOffset}
                    testIdPrefix="live-runs"
                    noun="runs"
                />
            )}

            {stopping && (
                <AbortRunDialog
                    rootTaskId={stopping.root_task_id}
                    aiSystemName={stopping.ai_system_name}
                    onConfirm={(reason) => stop(stopping, reason)}
                    onCancel={() => setStopping(null)}
                />
            )}
        </section>
    );
}
