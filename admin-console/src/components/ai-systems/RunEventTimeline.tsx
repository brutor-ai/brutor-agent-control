/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A run's history, as the Control Plane records it for AI Systems with a run
 * policy or a fact extractor: the history bar (events and bytes against the
 * published limit, the 80 % mark, "incomplete" when rows were lost), each
 * recorded step with its decision, phase, facts (a sensitive value is shown
 * masked), the trust of its source and how durably it was written, and each
 * run-policy verdict linked to the events it relied on.
 */

import { useEffect, useState } from 'react';

import ReadFailureNotice from '../common/ReadFailureNotice';
import { useAuth } from '../../hooks/useAuth';
import { useReadFailures } from '../../hooks/useRead';
import { errorMessage } from '../../lib/narrow';
import {
    delegateOutcomeOf,
    historyStanding,
    reasonClause,
    type RunEvent,
    type RunHistoryState,
    type RunPolicyDecision,
} from '../../lib/runPolicies';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';

const PAGE = 200;

const BAR: Record<string, string> = { ok: 'bg-primary-600', warning: 'bg-amber-500', critical: 'bg-red-600' };

function HistoryBar({ history }: { history: RunHistoryState }) {
    const s = historyStanding(history);
    return (
        <div data-testid="rev-history" className="space-y-1">
            <p className="text-xs text-secondary">
                {history.events.toLocaleString()} of {history.maxEvents.toLocaleString()} events
                {history.totalBytes !== null && <> · {history.totalBytes.toLocaleString()} bytes</>}
                {' · '}{s.percent} % of the limit
            </p>
            <div className="relative h-2 rounded bg-surface-alt border border-default" role="progressbar" aria-valuenow={s.percent} aria-valuemin={0} aria-valuemax={100} aria-label="Run history against the limit">
                <div className={`h-full rounded ${BAR[s.level]}`} style={{ width: `${s.percent}%` }} />
                <div data-testid="rev-history-mark" title="80 % of the limit" className="absolute top-[-2px] bottom-[-2px] w-px bg-default" style={{ left: '80%' }} />
            </div>
            <p className="text-[11px] text-muted">The mark is 80 % of the limit; the Inbox is told when a run reaches it.</p>
            {s.sentence && (
                <p className={`text-xs ${s.level === 'critical' ? 'text-red-700' : 'text-amber-700'}`} data-testid={history.incomplete ? 'rev-history-incomplete' : 'rev-history-warning'}>
                    {s.sentence}
                </p>
            )}
        </div>
    );
}

function factsText(facts: Record<string, unknown>): string {
    return Object.entries(facts).map(([k, v]) => `${k}=${typeof v === 'string' ? v : JSON.stringify(v)}`).join(', ');
}

/** What a delegate reported for a delegated step: its outcome and what the outcome rests on, or that it is still in flight. */
function DelegateFacts({ event }: { event: RunEvent }) {
    const d = delegateOutcomeOf(event);
    if (d.pending) {
        return <span className="text-amber-700" data-testid={`rev-delegate-pending-${event.seq}`}>The delegation is in flight: the delegate&apos;s outcome is not recorded yet.</span>;
    }
    if (d.finalWithoutOutcome) {
        return <span className="text-muted" data-testid={`rev-delegate-none-${event.seq}`}>The delegate reported no outcome for this step.</span>;
    }
    return (
        <dl className="grid grid-cols-[auto_1fr] gap-x-2" data-testid={`rev-delegate-${event.seq}`}>
            <dt className="text-muted">Outcome</dt>
            <dd className="font-mono">{d.outcome}{d.conformance && <span className="font-sans text-muted"> ({d.conformance})</span>}</dd>
            {d.basis && (<><dt className="text-muted">Basis</dt><dd>{d.basis}</dd></>)}
            {d.records.length > 0 && (<><dt className="text-muted">Record</dt><dd className="font-mono">{d.records.join(', ')}</dd></>)}
            {d.ruleset && (<><dt className="text-muted">Ruleset</dt><dd className="font-mono">{d.ruleset}</dd></>)}
            {d.asOf && (<><dt className="text-muted">As of</dt><dd>{d.asOf}</dd></>)}
            {d.expires && (<><dt className="text-muted">Expires</dt><dd>{d.expires}</dd></>)}
        </dl>
    );
}

function EventRow({ event, relied }: { event: RunEvent; relied: boolean }) {
    const delegate = event.provenance === 'delegate_reported';
    return (
        <tr data-testid={`rev-row-${event.seq}`} data-relied={relied ? 'true' : 'false'} className={`border-b border-default align-top ${relied ? 'bg-amber-50 dark:bg-amber-950/30' : ''}`}>
            <td className="px-2 py-1 font-mono">{event.seq}</td>
            <td className="px-2 py-1 font-mono break-all">{event.action}</td>
            <td className="px-2 py-1">{event.decision}</td>
            <td className="px-2 py-1">{event.phase}</td>
            <td className="px-2 py-1 break-all">
                {delegate ? (
                    <DelegateFacts event={event} />
                ) : event.facts ? (
                    <span className="font-mono">{factsText(event.facts)}</span>
                ) : event.factsState === 'untrusted' ? (
                    <span className="text-muted">No facts: the source is not a trusted fact source.</span>
                ) : event.factsState === 'none' ? (
                    <span className="text-muted">-</span>
                ) : (
                    <span className="text-muted">No facts ({event.factsState}).</span>
                )}
                {event.finalReason === 'a2a_pending_timeout' && (
                    <span className="block text-amber-700">Final without an outcome: the A2A pending timeout passed.</span>
                )}
            </td>
            <td className="px-2 py-1">
                {delegate ? 'Reported by the delegate' : event.sourceTrusted === null ? '-' : event.sourceTrusted ? 'Trusted source' : 'Not trusted'}
                <span className="block text-muted">{event.provenance}</span>
            </td>
            <td className="px-2 py-1">{event.durability === 'sync' ? 'Written before the step acted' : 'Written by the background writer'}</td>
        </tr>
    );
}

export default function RunEventTimeline({ runId, onOpenPolicy }: { runId: string; onOpenPolicy?: (policyId: string) => void }) {
    const { gatewayClient } = useAuth();
    const [events, setEvents] = useState<RunEvent[]>([]);
    const [history, setHistory] = useState<RunHistoryState | null>(null);
    const [next, setNext] = useState<number | null>(null);
    const [decisions, setDecisions] = useState<RunPolicyDecision[]>([]);
    const [selected, setSelected] = useState<string | null>(null);
    const [error, setError] = useState('');
    const [loaded, setLoaded] = useState(false);
    const [loadingMore, setLoadingMore] = useState(false);
    const [decisionsFailure, reads] = useReadFailures<'decisions'>();

    useEffect(() => {
        let cancelled = false;
        gatewayClient
            .fetchRunEvents(runId, { limit: PAGE })
            .then((page) => {
                if (cancelled) return;
                setEvents(page.events);
                setHistory(page.history);
                setNext(page.nextAfterSeq);
                setError('');
                setLoaded(true);
            })
            .catch((e: unknown) => {
                if (cancelled) return;
                setError(errorMessage(e, 'Failed to load the run history'));
                setLoaded(true);
            });
        gatewayClient
            .fetchRunPolicyDecisions(runId)
            .then(
                (d) => {
                    if (cancelled) return;
                    setDecisions(d);
                    reads.loaded('decisions');
                },
                (e: unknown) => {
                    if (cancelled) return;
                    setDecisions([]);
                    reads.lost('decisions', 'Failed to load the run policy decisions of this run; the steps they refused or held are not marked', e);
                },
            );
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, runId, reads]);

    const loadMore = async (after: number) => {
        setLoadingMore(true);
        try {
            const page = await gatewayClient.fetchRunEvents(runId, { afterSeq: after, limit: PAGE });
            setEvents((prev) => [...prev, ...page.events]);
            // The bytes are on the first page only; later pages keep them.
            setHistory((prev) => ({ ...page.history, totalBytes: prev?.totalBytes ?? page.history.totalBytes }));
            setNext(page.nextAfterSeq);
            setError('');
        } catch (e) {
            setError(errorMessage(e, 'Failed to load more of the run history'));
        } finally {
            setLoadingMore(false);
        }
    };

    const reliedOn = new Set(decisions.filter((d) => `${d.policyId}-${d.seq}` === selected).flatMap((d) => d.reliedOnSeqs));

    return (
        <section data-testid="run-event-timeline" className="space-y-3">
            <h3 className="text-xs font-semibold text-default">History</h3>
            {error && <p className="text-xs text-red-700" data-testid="rev-error">{error}</p>}
            {history && <HistoryBar history={history} />}
            <ReadFailureNotice failure={decisionsFailure('decisions')} compact />
            {decisions.length > 0 && (
                <div data-testid="rev-decisions" className="space-y-1">
                    <h4 className="text-xs font-medium text-default">Run policy verdicts</h4>
                    <p className="text-[11px] text-muted">Select a verdict to highlight the events it relied on.</p>
                    <ul className="space-y-1">
                        {decisions.map((d) => {
                            const key = `${d.policyId}-${d.seq}`;
                            return (
                                <li key={key}>
                                    <button type="button" data-testid={`rev-decision-${key}`} onClick={() => setSelected(selected === key ? null : key)} className={`text-left text-xs px-2 py-1 rounded border ${selected === key ? 'border-primary-600' : 'border-default'}`}>
                                        step {d.seq}: <span className="font-mono">{d.policyId}</span> v{d.policyVersion} {d.verdict} ({d.mode}){d.reason ? `, ${d.reason}` : ''}
                                        {d.reliedOnSeqs.length > 0 && <> · relied on {d.reliedOnSeqs.join(', ')}</>}
                                    </button>
                                    {onOpenPolicy && (
                                        <button type="button" data-testid={`rev-policy-link-${key}`} onClick={() => onOpenPolicy(d.policyId)} className="ml-2 text-xs text-primary-600 hover:underline">
                                            View policy
                                        </button>
                                    )}
                                    {d.reason && (
                                        <p className="text-[11px] text-secondary px-2 pt-0.5" data-testid={`rev-clause-${key}`}>{reasonClause(d, events)}</p>
                                    )}
                                </li>
                            );
                        })}
                    </ul>
                </div>
            )}
            {!error && loaded && events.length === 0 && (
                <p className="text-xs text-muted" data-testid="rev-empty">No history is recorded for this run. It is kept for AI Systems with a run policy or a fact extractor.</p>
            )}
            {events.length > 0 && (
                <div className={`overflow-x-auto ${TABLE_CONTAINER}`}>
                    <table className="w-full text-xs" data-testid="rev-table">
                        <thead className={TABLE_THEAD}>
                            <tr>
                                <th className={TABLE_TH}>Seq</th><th className={TABLE_TH}>Action</th><th className={TABLE_TH}>Decision</th>
                                <th className={TABLE_TH}>Phase</th><th className={TABLE_TH}>Facts</th><th className={TABLE_TH}>Source</th><th className={TABLE_TH}>Durability</th>
                            </tr>
                        </thead>
                        <tbody className={TABLE_TBODY}>
                            {events.map((e) => (
                                <EventRow key={e.seq} event={e} relied={reliedOn.has(e.seq)} />
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
            {next !== null && (
                <button type="button" data-testid="rev-more" disabled={loadingMore} onClick={() => void loadMore(next)} className="px-3 py-1 text-xs border border-strong rounded-lg hover:bg-surface-hover">
                    Load more events
                </button>
            )}
        </section>
    );
}
