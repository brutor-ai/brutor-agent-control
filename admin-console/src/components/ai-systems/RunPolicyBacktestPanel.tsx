/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What a run policy would have refused over the system's recent runs. A
 * backtest is a job: "Backtest" starts it, the panel polls it (runs done of
 * runs total), and a succeeded job shows the sentence, the refusals by
 * reason and a few of the refused steps; "Show all refused steps" pages the
 * rest. A service that is busy or unavailable is said so: nothing is ever
 * shown as "would refuse nothing" without a result that says it.
 */

import { useCallback, useEffect, useRef, useState } from 'react';

import { useAuth } from '../../hooks/useAuth';
import { errorStatus } from '../../lib/narrow';
import { reasonText, RUN_POLICY_MANAGE, type RunPolicyRule } from '../../lib/runPolicies';
import {
    BACKTEST_POLL_MS,
    BACKTEST_WINDOWS,
    backtestFailure,
    backtestSentence,
    jobEndSentence,
    SAMPLES_PAGE_SIZE,
    type BacktestFailure,
    type BacktestJob,
    type BacktestResult,
    type BacktestSample,
} from '../../lib/runPolicyBacktest';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';

interface Props {
    aiSystemId: string;
    /** The stored policy to backtest, or null for an unsaved draft (then `prepare` makes its definition). */
    policyId: string | null;
    /** The definition to run in place of the stored rule (an editor's draft), or a problem to show instead of starting. */
    prepare?: () => RunPolicyRule | string;
    /** Opens a run (its root task id) in the run details. */
    onOpenRun?: (rootTaskId: string) => void;
    /** The window the select starts on. */
    initialWindow?: number;
}

const FINAL: readonly string[] = ['succeeded', 'failed', 'cancelled'];

export function SampleRows({ samples, onOpenRun }: { samples: readonly BacktestSample[]; onOpenRun?: (rootTaskId: string) => void }) {
    return (
        <div className={`overflow-x-auto ${TABLE_CONTAINER}`}>
            <table className="w-full text-xs" data-testid="bt-samples">
                <thead className={TABLE_THEAD}>
                    <tr>
                        <th className={TABLE_TH}>Run</th><th className={TABLE_TH}>Step</th><th className={TABLE_TH}>Action</th><th className={TABLE_TH}>Reason</th><th className={TABLE_TH}>When</th>
                    </tr>
                </thead>
                <tbody className={TABLE_TBODY}>
                    {samples.map((s) => (
                        <tr key={`${s.rootTaskId}-${s.seq}`} className="align-top" data-testid={`bt-sample-${s.rootTaskId}-${s.seq}`}>
                            <td className="px-2 py-1 font-mono break-all">
                                {onOpenRun ? (
                                    <button type="button" className="underline text-primary-600" data-testid={`bt-open-${s.rootTaskId}-${s.seq}`} onClick={() => onOpenRun(s.rootTaskId)}>{s.rootTaskId}</button>
                                ) : (
                                    s.rootTaskId
                                )}
                            </td>
                            <td className="px-2 py-1 font-mono">{s.seq}</td>
                            <td className="px-2 py-1 font-mono break-all">{s.action}</td>
                            <td className="px-2 py-1">{reasonText(s.reason)}</td>
                            <td className="px-2 py-1">{s.requestedAt}</td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    );
}

export function BacktestResultView({ result, samples, onOpenRun, extra }: { result: BacktestResult; samples?: readonly BacktestSample[]; onOpenRun?: (rootTaskId: string) => void; extra?: React.ReactNode }) {
    const reasons = Object.entries(result.byReason).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
    return (
        <div className="space-y-2" data-testid="bt-result">
            <p className="text-sm text-default" data-testid="bt-sentence">{backtestSentence(result)}</p>
            {result.wouldHold.steps > 0 && <p className="text-xs text-secondary" data-testid="bt-hold">It would have held {result.wouldHold.steps.toLocaleString()} calls in {result.wouldHold.runs.toLocaleString()} runs for approval.</p>}
            {result.wouldWarn.steps > 0 && <p className="text-xs text-secondary" data-testid="bt-warn">It would have warned on {result.wouldWarn.steps.toLocaleString()} calls in {result.wouldWarn.runs.toLocaleString()} runs.</p>}
            {result.wouldRefuse.steps > 0 && <p className="text-xs text-muted">{result.newlyRefused.steps.toLocaleString()} of the refused calls were allowed at the time.</p>}
            {result.truncated && (
                <p className="text-xs text-amber-700" data-testid="bt-truncated">Only the newest {result.maxRuns.toLocaleString()} runs of the window were evaluated.</p>
            )}
            {result.unreadableRuns > 0 && (
                <p className="text-xs text-amber-700" data-testid="bt-unreadable">{result.unreadableRuns.toLocaleString()} runs could not be read and are not counted either way.</p>
            )}
            {result.unreadableSteps > 0 && (
                <p className="text-xs text-amber-700" data-testid="bt-unreadable-steps">{result.unreadableSteps.toLocaleString()} steps could not be judged and are not counted either way.</p>
            )}
            {result.undetermined > 0 && (
                <div className="space-y-1" data-testid="bt-undetermined">
                    <p className="text-xs text-amber-700" data-testid="bt-undetermined-sentence">
                        {result.undetermined.toLocaleString()} {result.undetermined === 1 ? 'decision' : 'decisions'} could not be judged: the condition reads an input that was not recorded when the step ran. They are counted neither way.
                    </p>
                    <div className="flex flex-wrap gap-1.5">
                        {Object.entries(result.undeterminedReasons).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).map(([reason, n]) => (
                            <span key={reason} className="px-2 py-0.5 text-xs rounded-full border border-default" data-testid={`bt-undetermined-${reason}`} title={reasonText(reason)}>
                                {reasonText(reason)} <span className="font-mono">{n.toLocaleString()}</span>
                            </span>
                        ))}
                    </div>
                </div>
            )}
            {reasons.length > 0 && (
                <div className="flex flex-wrap gap-1.5" data-testid="bt-reasons">
                    {reasons.map(([reason, n]) => (
                        <span key={reason} className="px-2 py-0.5 text-xs rounded-full border border-default" data-testid={`bt-reason-${reason}`} title={reasonText(reason)}>
                            {reasonText(reason)} <span className="font-mono">{n.toLocaleString()}</span>
                        </span>
                    ))}
                </div>
            )}
            {(samples ?? result.samples).length > 0 && <SampleRows samples={samples ?? result.samples} onOpenRun={onOpenRun} />}
            {extra}
        </div>
    );
}

export default function RunPolicyBacktestPanel({ aiSystemId, policyId, prepare, onOpenRun, initialWindow = 7 }: Props) {
    const { gatewayClient, hasPermission } = useAuth();
    const canManage = hasPermission(RUN_POLICY_MANAGE);
    const [windowDays, setWindowDays] = useState<number>(initialWindow);
    const [job, setJob] = useState<BacktestJob | null>(null);
    const [failure, setFailure] = useState<BacktestFailure | null>(null);
    const [problem, setProblem] = useState('');
    const [starting, setStarting] = useState(false);
    const [all, setAll] = useState<{ samples: BacktestSample[]; next: string | null; total: number } | null>(null);
    const [paging, setPaging] = useState(false);
    // The job the poll belongs to: a poll of an earlier job is dropped.
    const current = useRef<string | null>(null);

    const fail = useCallback((e: unknown) => setFailure(backtestFailure(e, errorStatus(e))), []);

    // `tick` restarts the poll after a failed read. Each read is a new `job`, which schedules the next one.
    const [tick, setTick] = useState(0);
    useEffect(() => {
        if (!job || FINAL.includes(job.state)) return;
        const jobId = job.jobId;
        const timer = setTimeout(() => {
            gatewayClient.fetchRunPolicyBacktest(aiSystemId, jobId).then(
                (next) => {
                    if (current.current === jobId) setJob(next);
                },
                (e: unknown) => {
                    if (current.current === jobId) fail(e);
                },
            );
        }, BACKTEST_POLL_MS);
        return () => clearTimeout(timer);
    }, [gatewayClient, aiSystemId, job, tick, fail]);

    const start = async () => {
        setProblem('');
        setFailure(null);
        setAll(null);
        let definition: RunPolicyRule | undefined;
        if (prepare) {
            const made = prepare();
            if (typeof made === 'string') {
                setProblem(made);
                return;
            }
            definition = made;
        }
        setStarting(true);
        try {
            const started = await gatewayClient.startRunPolicyBacktest(aiSystemId, policyId, windowDays, definition);
            current.current = started.jobId;
            setJob(started);
        } catch (e) {
            current.current = null;
            setJob(null);
            fail(e);
        } finally {
            setStarting(false);
        }
    };

    const cancel = async () => {
        if (!job) return;
        try {
            setJob(await gatewayClient.cancelRunPolicyBacktest(aiSystemId, job.jobId));
        } catch (e) {
            fail(e);
        }
    };

    const page = async (after?: string) => {
        if (!job) return;
        setPaging(true);
        try {
            const p = await gatewayClient.fetchRunPolicyBacktestSamples(aiSystemId, job.jobId, { after, limit: SAMPLES_PAGE_SIZE });
            setAll((prev) => ({ samples: [...(after && prev ? prev.samples : []), ...p.samples], next: p.next, total: p.total }));
        } catch (e) {
            fail(e);
        } finally {
            setPaging(false);
        }
    };

    const running = job !== null && !FINAL.includes(job.state);
    const result = job?.state === 'succeeded' ? job.result : null;

    return (
        <section className="space-y-2 border border-default rounded-lg p-3" data-testid="bt-panel">
            <div className="flex flex-wrap items-end gap-2">
                <div>
                    <label className="block text-xs font-medium text-secondary mb-1" htmlFor="bt-window">Backtest over the last</label>
                    <select id="bt-window" data-testid="bt-window" value={windowDays} disabled={running || starting} onChange={(e) => setWindowDays(Number(e.target.value))} className="px-2 py-1.5 text-sm border border-default rounded-lg bg-surface">
                        {BACKTEST_WINDOWS.map((d) => <option key={d} value={d}>{d} days</option>)}
                    </select>
                </div>
                <button type="button" data-testid="bt-start" disabled={running || starting} onClick={() => void start()} className="px-3 py-1.5 text-sm border border-strong rounded-lg hover:bg-surface-hover disabled:opacity-50">
                    Backtest
                </button>
                {running && canManage && (
                    <button type="button" data-testid="bt-cancel" onClick={() => void cancel()} className="px-3 py-1.5 text-sm border border-strong rounded-lg hover:bg-surface-hover">Cancel</button>
                )}
            </div>
            <p className="text-[11px] text-muted">Replays this system&apos;s recent runs through the rule. Nothing is saved and nothing is refused.</p>
            {problem && <p className="text-xs text-red-700" data-testid="bt-problem">{problem}</p>}
            {failure && (
                <div className="text-xs text-red-700 space-y-1" role="alert" data-testid={`bt-failure-${failure.kind}`}>
                    <p>{failure.message}</p>
                    {(failure.kind === 'busy' || failure.kind === 'unavailable') && (
                        <button type="button" data-testid="bt-retry" className="underline" onClick={() => (job && running ? (setFailure(null), setTick((n) => n + 1)) : void start())}>Try again</button>
                    )}
                </div>
            )}
            {job && running && (
                <div className="space-y-1" data-testid="bt-progress">
                    <p className="text-xs text-secondary">
                        {job.state === 'queued' ? 'Waiting for a free slot' : job.runsTotal === null ? 'Reading the runs' : `${job.runsDone.toLocaleString()} of ${job.runsTotal.toLocaleString()} runs`}
                    </p>
                    <div
                        className="h-2 rounded bg-surface-alt border border-default"
                        role="progressbar"
                        aria-label="Backtest progress"
                        aria-valuemin={0}
                        aria-valuemax={job.runsTotal ?? undefined}
                        aria-valuenow={job.runsDone}
                    >
                        <div className="h-full rounded bg-primary-600" style={{ width: job.runsTotal ? `${Math.min(100, Math.round((job.runsDone / job.runsTotal) * 100))}%` : '0%' }} />
                    </div>
                </div>
            )}
            {job && (job.state === 'failed' || job.state === 'cancelled') && (
                <p className="text-xs text-red-700" data-testid={`bt-${job.state}`}>{jobEndSentence(job)}</p>
            )}
            {result && (
                <BacktestResultView
                    result={result}
                    samples={all?.samples}
                    onOpenRun={onOpenRun}
                    extra={
                        <>
                            {all === null && result.wouldRefuse.steps > result.samples.length && (
                                <button type="button" data-testid="bt-all" disabled={paging} onClick={() => void page()} className="px-3 py-1 text-xs border border-strong rounded-lg hover:bg-surface-hover">
                                    Show all refused steps ({result.wouldRefuse.steps.toLocaleString()})
                                </button>
                            )}
                            {all && (
                                <p className="text-xs text-muted" data-testid="bt-all-count">Showing {all.samples.length.toLocaleString()} of {all.total.toLocaleString()} refused steps.</p>
                            )}
                            {all?.next && (
                                <button type="button" data-testid="bt-more" disabled={paging} onClick={() => void page(all.next ?? undefined)} className="px-3 py-1 text-xs border border-strong rounded-lg hover:bg-surface-hover">
                                    Load more
                                </button>
                            )}
                        </>
                    }
                />
            )}
        </section>
    );
}
