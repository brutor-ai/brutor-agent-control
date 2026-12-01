/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "Propose a policy": run policies drafted from what the system usually does.
 * Each draft comes with its backtest already run, so what it would have
 * refused is read before anything is saved. Choosing a draft opens the run
 * policy editor on it (an envelope ceiling opens the envelope form); the save
 * is the normal one, in audit first.
 */

import { useEffect, useState } from 'react';
import { X } from 'lucide-react';

import { useAuth } from '../../hooks/useAuth';
import { errorStatus } from '../../lib/narrow';
import type { RunPolicyRule } from '../../lib/runPolicies';
import { backtestFailure, percent, rationaleText, type PolicyProposal } from '../../lib/runPolicyBacktest';
import { BacktestResultView } from './RunPolicyBacktestPanel';

interface Props {
    aiSystemId: string;
    /** The baseline metric: `tool_call_count`, `tool_mix` or `cost_per_run`. */
    metricKey: string;
    metricLabel: string;
    onUseRule: (rule: RunPolicyRule) => void;
    onUseEnvelope: (term: string, value: string) => void;
    onClose: () => void;
}

export default function ProposePolicyDialog({ aiSystemId, metricKey, metricLabel, onUseRule, onUseEnvelope, onClose }: Props) {
    const { gatewayClient } = useAuth();
    const [windowDays, setWindowDays] = useState(14);
    const [margin, setMargin] = useState(0.2);
    const [proposal, setProposal] = useState<PolicyProposal | null>(null);
    const [message, setMessage] = useState('');
    const [busy, setBusy] = useState(false);
    // Bumped to ask again.
    const [asked, setAsked] = useState(0);

    useEffect(() => {
        let cancelled = false;
        gatewayClient
            .proposeRunPolicies(aiSystemId, metricKey, windowDays, margin)
            .then(
                (p) => {
                    if (cancelled) return;
                    setProposal(p);
                    setMessage('');
                },
                (e: unknown) => {
                    if (cancelled) return;
                    setProposal(null);
                    setMessage(backtestFailure(e, errorStatus(e)).message);
                },
            )
            .finally(() => {
                if (!cancelled) setBusy(false);
            });
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, aiSystemId, metricKey, windowDays, margin, asked]);

    const ask = (patch: { windowDays?: number; margin?: number }) => {
        setBusy(true);
        if (patch.windowDays !== undefined) setWindowDays(patch.windowDays);
        if (patch.margin !== undefined) setMargin(patch.margin);
        if (patch.windowDays === undefined && patch.margin === undefined) setAsked((n) => n + 1);
    };

    return (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/40 p-4" role="dialog" aria-modal="true" aria-label="Propose a policy" data-testid="pp-dialog">
            <div className="bg-surface border border-default rounded-xl shadow-xl w-full max-w-3xl max-h-[88vh] flex flex-col">
                <div className="flex items-center justify-between px-5 py-3 border-b border-default">
                    <h2 className="text-sm font-semibold text-default">Propose a policy from {metricLabel}</h2>
                    <button type="button" aria-label="Close" onClick={onClose}><X className="w-4 h-4" /></button>
                </div>
                <div className="overflow-y-auto px-5 py-4 space-y-4">
                    <div className="flex flex-wrap gap-3 items-end">
                        <div>
                            <label className="block text-xs font-medium text-secondary mb-1" htmlFor="pp-window">Read the last</label>
                            <select id="pp-window" data-testid="pp-window" value={windowDays} onChange={(e) => ask({ windowDays: Number(e.target.value) })} className="px-2 py-1.5 text-sm border border-default rounded-lg bg-surface">
                                {[7, 14, 30].map((d) => <option key={d} value={d}>{d} days</option>)}
                            </select>
                        </div>
                        {metricKey !== 'tool_mix' && (
                            <div>
                                <label className="block text-xs font-medium text-secondary mb-1" htmlFor="pp-margin">Headroom above the 99th percentile</label>
                                <select id="pp-margin" data-testid="pp-margin" value={margin} onChange={(e) => ask({ margin: Number(e.target.value) })} className="px-2 py-1.5 text-sm border border-default rounded-lg bg-surface">
                                    {[0, 0.1, 0.2, 0.5, 1].map((m) => <option key={m} value={m}>{percent(m)}</option>)}
                                </select>
                            </div>
                        )}
                    </div>
                    {(busy || (!proposal && !message)) && <p className="text-xs text-muted" data-testid="pp-loading">Reading the runs and backtesting the drafts. This can take a minute.</p>}
                    {message && !busy && <p className="text-xs text-red-700" role="alert" data-testid="pp-error">{message}</p>}
                    {proposal && !busy && (
                        <>
                            <p className="text-xs text-secondary" data-testid="pp-summary">Read {proposal.runs.toLocaleString()} runs of the last {proposal.windowDays} days. Nothing is saved until you save a draft.</p>
                            {proposal.drafts.length === 0 && !proposal.envelopeDraft && (
                                <p className="text-sm text-muted" data-testid="pp-none">Nothing in this system's runs suggests a policy for this metric.</p>
                            )}
                            {proposal.drafts.map((d) => (
                                <article key={String(d.definition.id)} className="border border-default rounded-lg p-3 space-y-2" data-testid={`pp-draft-${String(d.definition.id)}`}>
                                    <div className="flex items-start justify-between gap-3">
                                        <div>
                                            <p className="text-sm font-mono text-default">{String(d.definition.id)}</p>
                                            <p className="text-xs text-secondary" data-testid="pp-rationale">{rationaleText(d, proposal.runs)}</p>
                                        </div>
                                        <button type="button" data-testid={`pp-use-${String(d.definition.id)}`} onClick={() => onUseRule(d.definition)} className="shrink-0 px-3 py-1.5 text-sm border border-strong rounded-lg hover:bg-surface-hover">
                                            Open in the editor
                                        </button>
                                    </div>
                                    <BacktestResultView result={d.backtest} />
                                </article>
                            ))}
                            {proposal.envelopeDraft && (
                                <article className="border border-default rounded-lg p-3 space-y-2" data-testid="pp-envelope">
                                    <p className="text-sm text-default">
                                        Cap one run at <span className="font-mono">${(proposal.envelopeDraft.value / 100).toFixed(2)}</span>
                                    </p>
                                    <p className="text-xs text-secondary">
                                        The 99th percentile of cost per run is {(proposal.envelopeDraft.rationale.p99 / 100).toFixed(2)} dollars, plus {percent(proposal.envelopeDraft.rationale.margin)} headroom.{' '}
                                        <span data-testid="pp-runs-above">{proposal.envelopeDraft.runsAbove.toLocaleString()} of {proposal.runs.toLocaleString()} runs in the window cost more than that.</span>
                                    </p>
                                    <button type="button" data-testid="pp-use-envelope" onClick={() => onUseEnvelope('max_cost_per_run_usd', String(proposal.envelopeDraft ? proposal.envelopeDraft.value / 100 : ''))} className="px-3 py-1.5 text-sm border border-strong rounded-lg hover:bg-surface-hover">
                                        Open in the envelope
                                    </button>
                                </article>
                            )}
                        </>
                    )}
                </div>
            </div>
        </div>
    );
}
