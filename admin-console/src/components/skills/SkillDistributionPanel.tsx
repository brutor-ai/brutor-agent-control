/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The skill page's Distribution tab: the version's "Standard distribution"
 * switch (off by default, agent_skill:publish), what turning it on means (a
 * distributed copy runs outside Brutor and its execution is unobserved),
 * admission's distribution clearance with its reasons, whether the gateway
 * distributes the version now and why not, how a forgotten clearance
 * recovers, and the version against the MCP Skills extension's limits.
 */

import React, { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, Loader2, RefreshCw, Share2 } from 'lucide-react';
import toast from 'react-hot-toast';
import { useGateway } from '../../hooks/useGateway';
import { errorMessage } from '../../lib/narrow';
import { SKILL_PUBLISH, type Tone } from '../../lib/skillAdmission';
import {
    blockWords,
    CLEARANCE_HELP,
    CLEARANCE_RECOVERY_HELP,
    clearanceSummary,
    deciderWords,
    DISTRIBUTION_HELP,
    refusalWords,
    sizeWords,
    type DistributionState,
} from '../../lib/skillDistribution';

const TONE_STYLE: Record<Tone, string> = {
    ok: 'border-green-300 bg-green-50 text-green-800',
    warn: 'border-amber-300 bg-amber-50 text-amber-900',
    bad: 'border-red-300 bg-red-50 text-red-800',
    neutral: 'border-dashed border-gray-400 bg-gray-50 text-gray-700',
};

const Row: React.FC<{ label: string; testId: string; children: React.ReactNode }> = ({ label, testId, children }) => (
    <div className="grid grid-cols-1 sm:grid-cols-[11rem_1fr] gap-1 text-xs" data-testid={testId}>
        <dt className="text-muted">{label}</dt>
        <dd className="text-default break-all">{children}</dd>
    </div>
);

const when = (iso: string | null): string => (iso ? new Date(iso).toLocaleString() : 'never');

interface Props {
    skillId: string;
    /** agent_skill:publish: switching distribution and deciding the clearance now. */
    canPublish: boolean;
}

const SkillDistributionPanel: React.FC<Props> = ({ skillId, canPublish }) => {
    const { gatewayClient } = useGateway();
    const [state, setState] = useState<DistributionState | null>(null);
    const [error, setError] = useState('');
    const [problem, setProblem] = useState('');
    const [busy, setBusy] = useState(false);
    const [confirming, setConfirming] = useState(false);
    const [attempt, setAttempt] = useState(0);
    const reload = useCallback(() => setAttempt((a) => a + 1), []);

    useEffect(() => {
        let cancelled = false;
        gatewayClient.getAgentSkillDistribution(skillId).then(
            (s) => {
                if (cancelled) return;
                setState(s);
                setError('');
            },
            (err: unknown) => {
                if (!cancelled) setError(errorMessage(err, 'The distribution state could not be read'));
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, skillId, attempt]);

    /** Run a write; its answer is the new state. */
    const write = async (done: string, run: () => Promise<DistributionState>) => {
        setBusy(true);
        setProblem('');
        try {
            setState(await run());
            setConfirming(false);
            toast.success(done);
        } catch (err) {
            setProblem(errorMessage(err, 'The change failed'));
        } finally {
            setBusy(false);
        }
    };

    const switchTo = (enabled: boolean) =>
        write(
            enabled ? 'Standard distribution is on for this version' : 'Standard distribution is off for this version',
            () => gatewayClient.setAgentSkillDistribution(skillId, enabled),
        );

    const evaluate = () => write('Admission decided the distribution clearance again', () => gatewayClient.evaluateAgentSkillDistribution(skillId));

    if (error) {
        return (
            <div className="p-6 space-y-2" data-testid="skill-distribution">
                <p className="text-sm text-red-700" data-testid="skill-distribution-error">{error}</p>
                <button onClick={reload} className="text-xs text-primary-700 underline">Try again</button>
            </div>
        );
    }
    if (!state) {
        return (
            <div className="p-6" data-testid="skill-distribution">
                <Loader2 className="w-5 h-5 text-primary-600 animate-spin" />
            </div>
        );
    }

    const summary = clearanceSummary(state);
    const c = state.clearance;
    const on = state.distribution_enabled;

    return (
        <div className="p-6 space-y-5 max-w-4xl" data-testid="skill-distribution">
            <section className="space-y-3">
                <div className="flex flex-wrap items-center gap-3">
                    <Share2 className="w-4 h-4 text-secondary" />
                    <h4 className="text-sm font-semibold text-default">Standard distribution</h4>
                    <label className={`inline-flex items-center gap-2 text-sm ${canPublish ? 'cursor-pointer' : 'opacity-60'}`}>
                        <input
                            type="checkbox"
                            role="switch"
                            aria-checked={on}
                            checked={on || confirming}
                            disabled={!canPublish || busy}
                            onChange={(e) => {
                                setProblem('');
                                if (e.target.checked) setConfirming(true);
                                else if (confirming) setConfirming(false);
                                else void switchTo(false);
                            }}
                            data-testid="skill-distribution-switch"
                        />
                        <span data-testid="skill-distribution-switch-state">{on ? 'On' : 'Off'}</span>
                    </label>
                    <span className="text-xs text-muted">Off by default</span>
                </div>
                <p className="text-xs text-secondary" data-testid="skill-distribution-help">{DISTRIBUTION_HELP}</p>
                <div className="flex items-start gap-2 p-3 rounded-lg border border-amber-300 bg-amber-50 text-xs text-amber-900" data-testid="skill-distribution-unobserved">
                    <AlertTriangle className="w-4 h-4 mt-0.5 flex-shrink-0" />
                    <span>
                        A distributed copy runs outside Brutor. Its execution is unobserved: no guardrail, egress control, approval or execution record applies to it,
                        and revoking or switching off the version stops further distribution, not the copies already retrieved.
                    </span>
                </div>
                {!canPublish && (
                    <p className="text-xs text-muted" data-testid="skill-distribution-no-publish">
                        Switching standard distribution and deciding its clearance need the permission {SKILL_PUBLISH}; this account does not hold it.
                    </p>
                )}
                {confirming && (
                    <div className="p-3 rounded-lg border border-default space-y-2" data-testid="skill-distribution-confirm">
                        <p className="text-xs text-default">
                            Turn on standard distribution of {state.name} v{state.version}? Callers who may use this version can then retrieve its complete files and run them
                            on their own hosts, unobserved, while admission clears it.
                        </p>
                        <div className="flex gap-2">
                            <button
                                onClick={() => void switchTo(true)}
                                disabled={busy}
                                className="px-3 py-1.5 text-xs font-medium text-white bg-primary-600 hover:bg-primary-700 rounded-lg disabled:opacity-50"
                                data-testid="skill-distribution-confirm-on"
                            >
                                Turn on distribution
                            </button>
                            <button
                                onClick={() => setConfirming(false)}
                                disabled={busy}
                                className="px-3 py-1.5 text-xs font-medium text-secondary bg-surface-alt hover:bg-surface-raised rounded-lg"
                                data-testid="skill-distribution-confirm-cancel"
                            >
                                Cancel
                            </button>
                        </div>
                    </div>
                )}
                {problem && <p className="text-xs text-red-700" role="alert" data-testid="skill-distribution-problem">{problem}</p>}
            </section>

            <section className="space-y-2" data-testid="skill-distribution-now">
                <h4 className="text-sm font-semibold text-default">Distributed now</h4>
                {state.distributable ? (
                    <p className="text-xs text-green-800" data-testid="skill-distribution-distributable">
                        Yes: a caller who may use this version can retrieve its files.
                    </p>
                ) : (
                    <ul className="text-xs text-secondary list-disc pl-5" data-testid="skill-distribution-blocked">
                        {state.blocked_by.map((b) => (
                            <li key={b} data-testid={`skill-distribution-blocked-${b}`}>{blockWords(b)}</li>
                        ))}
                    </ul>
                )}
            </section>

            <section className="space-y-2" data-testid="skill-clearance">
                <div className="flex items-center justify-between gap-2">
                    <h4 className="text-sm font-semibold text-default">Admission clearance</h4>
                    {canPublish && on && (
                        <button
                            onClick={() => void evaluate()}
                            disabled={busy}
                            className="px-2.5 py-1.5 text-xs font-medium text-secondary bg-surface-alt hover:bg-surface-raised rounded-lg flex items-center space-x-1 disabled:opacity-50"
                            data-testid="skill-clearance-evaluate"
                        >
                            <RefreshCw className="w-3.5 h-3.5" /><span>Evaluate now</span>
                        </button>
                    )}
                </div>
                <p className={`p-3 rounded-lg border text-sm ${TONE_STYLE[summary.tone]}`} data-testid="skill-clearance-summary" data-tone={summary.tone}>
                    {summary.headline}
                </p>
                {c && c.refused.length > 0 && (
                    <div data-testid="skill-clearance-refused">
                        <p className="text-xs font-medium text-default">Why it is refused</p>
                        <ul className="text-xs text-red-800 list-disc pl-5">
                            {c.refused.map((r) => (
                                <li key={`${r.requirement}-${r.state}`}>{refusalWords(r)}</li>
                            ))}
                        </ul>
                    </div>
                )}
                {c && (
                    <dl className="space-y-1" data-testid="skill-clearance-details">
                        <Row label="Content hash" testId="skill-clearance-hash"><code className="font-mono">{c.content_hash}</code></Row>
                        <Row label="Policy version" testId="skill-clearance-policy">{c.policy_version === 0 ? '0 (the default policy)' : c.policy_version}</Row>
                        <Row label="Decided" testId="skill-clearance-decided">{when(c.decided_at)} by {deciderWords(c.decided_by)}</Row>
                        <Row label="Valid until" testId="skill-clearance-valid-until">{c.valid_until ? when(c.valid_until) : 'no time bound'}</Row>
                        <Row label="Scanner versions" testId="skill-clearance-scanners">
                            {Object.entries(c.scanner_versions).map(([id, v]) => `${id} ${v}`).join(', ') || 'none'}
                        </Row>
                    </dl>
                )}
                <p className="text-xs text-muted" data-testid="skill-clearance-help">{CLEARANCE_HELP}</p>
                <p className="text-xs text-muted" data-testid="skill-clearance-recovery">{CLEARANCE_RECOVERY_HELP}</p>
            </section>

            {state.mcp_limits && (
                <section className="space-y-1" data-testid="skill-distribution-mcp-limits">
                    <h4 className="text-sm font-semibold text-default">MCP Skills extension limits</h4>
                    <p className={`text-xs ${state.mcp_limits.within ? 'text-secondary' : 'text-red-700'}`}>
                        {state.mcp_limits.resources} of {state.mcp_limits.max_resources} files, {sizeWords(state.mcp_limits.bytes)} of {sizeWords(state.mcp_limits.max_bytes)}.
                        {state.mcp_limits.within
                            ? ' Within the extension\'s per-skill limits.'
                            : ' Over the extension\'s per-skill limits: this version is not served over the MCP Skills extension.'}
                    </p>
                </section>
            )}
        </div>
    );
};

export default SkillDistributionPanel;
