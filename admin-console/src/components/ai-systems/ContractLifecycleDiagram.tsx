/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The two state machines on an AI System, drawn separately because they are
 * separate — and, since the Lifecycle tab, drawn *live*.
 *
 *   * `StageDiagram` — the **system's stage** (proposed → approved → active →
 *     deprecated → retired), where every arrow is a gate with named
 *     requirements. It takes the gate's actual state from
 *     `GET /ai-systems/{id}/lifecycle`: the current stage is marked, the
 *     gate leaving it shows each requirement as met or unmet, and every
 *     unmet requirement that has a single fix carries a button that does
 *     the fix (mint the contract, set the owner, open the evidence tab…).
 *   * `ContractStatesDiagram` — one **contract version** (draft → active →
 *     superseded, or rejected), with the sentence that resolves the
 *     confusion these two share: promoting a contract is not a lifecycle
 *     transition.
 *
 * Everything drawn here mirrors `ai_system_lifecycle_gate.DEFAULT_REQUIREMENTS`
 * and `ai_system_contract_service`. If either changes, change this too — a
 * diagram that lies about the gate is worse than no diagram. The requirement
 * *keys* are the control plane's; only the short labels are ours.
 *
 * Both are rails (`RailDiagram`): HTML text in the theme's colours, laid
 * out by the width they are given, never an SVG with its own stylesheet.
 */

import { useState, type ReactNode } from 'react';
import { Check, ChevronDown, ChevronRight, HelpCircle, X } from 'lucide-react';

import { type ComplianceFrameworks, isHighRiskTier } from '../../lib/aiAssetTypes';
import type { GateRequirement, TransitionOption } from '../../lib/aiSystemTypes';
import {
    GATE_ACTIONS,
    REQUIREMENT_SHORT,
    backwardTransition,
    forwardTransition,
    type Stage,
} from '../../lib/lifecycleGates';
import { OffendingCredentials } from './OffendingCredentials';
import { RailDiagram, type RailItem, type RailLink, type RailStep } from './RailDiagram';

const STAGES: Stage[] = ['proposed', 'approved', 'active', 'deprecated', 'retired'];

/** Each gate's requirements when it is not the live one. Keys are the
 *  control plane's. */
const GATES: Array<{ to: Stage; keys: string[] }> = [
    { to: 'approved', keys: ['contract_minted', 'owner_set', 'intended_use_set'] },
    {
        to: 'active',
        keys: ['contract_minted', 'approver_recorded', 'liveness_expectation_set', 'replay_passed', 'workload_identity_enforced'],
    },
    { to: 'deprecated', keys: ['successor_named'] },
    { to: 'retired', keys: ['no_recent_runs'] },
];

function shortLabel(key: string): string {
    return REQUIREMENT_SHORT[key] ?? key.replace(/_/g, ' ');
}

interface StageDiagramProps {
    /** The system's current stage. */
    currentStage?: string | null;
    /** The reachable transitions with their live checklists. */
    transitions?: TransitionOption[];
    /** A high-risk system (`riskTier` with `frameworks`) draws the floor as
     *  applying, not as a footnote. */
    riskTier?: string | null;
    /** The compliance profile's framework blocks (Korea's classification). */
    frameworks?: ComplianceFrameworks | null;
    /** An operator clicked the operation that opens a gate. */
    onAction?: (requirementKey: string, toStage: string) => void;
    /** The action currently in flight, so its button reads as such. */
    busy?: string;
    /** What stands in place of a requirement's button when pressing it could
     *  only be refused (the minter cannot approve their own contract). */
    instead?: Record<string, ReactNode>;
}

export function StageDiagram({
    currentStage,
    transitions,
    riskTier,
    frameworks,
    onAction,
    busy,
    instead,
}: StageDiagramProps) {
    const forward = forwardTransition(currentStage, transitions);
    const backward = backwardTransition(currentStage, transitions);
    const high = isHighRiskTier(riskTier, frameworks);

    // The live gate's requirements come from the API; every other gate is
    // drawn from the pinned defaults so the whole road stays visible.
    const liveByKey = new Map<string, GateRequirement>(
        (forward?.requirements ?? []).map((r) => [r.key, r]),
    );
    const open = (key: string) => liveByKey.get(key)?.satisfied === false;
    const approvalComesLast = open('approver_recorded') && open('workload_identity_enforced');
    return (
        <div data-testid="stage-diagram">
            <RailDiagram
                title="The system’s stage — every arrow is a gate"
                aside={<><span aria-hidden="true">↩ </span>Going back is always allowed — that is how you correct a mistake.</>}
                steps={STAGES.map((stage): RailStep => {
                    const current = stage === currentStage;
                    return {
                        key: stage,
                        label: stage,
                        tone: current ? 'ok' : 'neutral',
                        strong: current,
                        marker: current ? '▲ this system' : undefined,
                        markerTone: 'ok',
                        attrs: { 'data-testid': `stage-${stage}`, 'data-current': current ? 'true' : 'false' },
                    };
                })}
                links={GATES.map((g): RailLink => {
                    const live = forward?.to_stage === g.to;
                    // The live gate lists what the API says it needs (the
                    // high-risk floor adds requirements the defaults omit);
                    // the rest show the defaults, dimmed.
                    const keys = live ? (forward?.requirements ?? []).map((r) => r.key) : g.keys;
                    const items: RailItem[] = keys.map((k) => {
                        if (!live) return { key: k, text: shortLabel(k), tone: 'dim' };
                        const met = liveByKey.get(k)?.satisfied;
                        return { key: k, text: `${met ? '✓' : '✗'} ${shortLabel(k)}`, tone: met ? 'ok' : 'wait' };
                    });
                    return {
                        key: g.to,
                        strong: live,
                        items,
                        attrs: { 'data-testid': `gate-${g.to}`, 'data-live': live ? 'true' : 'false' },
                    };
                })}
            />

            {/* The live gate's operations. HTML rather than SVG so they are
                real buttons — focusable, labelled, and styled like every other
                creative action in the console. */}
            {forward && (
                <div
                    className="mt-2 border border-default rounded-lg bg-surface p-3 space-y-2"
                    data-testid={`gate-panel-${forward.to_stage}`}
                >
                    <div className="flex items-center justify-between gap-3 flex-wrap">
                        <p className="text-xs font-semibold text-default">
                            Gate: {currentStage} → {forward.to_stage}
                            {forward.allowed ? (
                                <span className="ml-2 text-green-700 font-medium">open</span>
                            ) : (
                                <span className="ml-2 text-amber-700 font-medium">
                                    {forward.unmet.length} requirement
                                    {forward.unmet.length === 1 ? '' : 's'} outstanding
                                </span>
                            )}
                        </p>
                        {backward && onAction && (
                            <button
                                type="button"
                                onClick={() => onAction('__back__', backward.to_stage)}
                                disabled={busy === `stage:${backward.to_stage}`}
                                className="text-xs text-secondary hover:text-default underline disabled:opacity-50"
                                data-testid={`gate-back-${backward.to_stage}`}
                            >
                                Move back to {backward.to_stage}
                            </button>
                        )}
                    </div>
                    <ul className="space-y-1.5">
                        {forward.requirements.map((r) => (
                            <li
                                key={r.key}
                                className="flex items-start gap-2 text-xs"
                                data-testid={`gate-req-${r.key}`}
                            >
                                {r.satisfied ? (
                                    <Check className="w-3.5 h-3.5 mt-0.5 text-green-600 shrink-0" />
                                ) : (
                                    <X className="w-3.5 h-3.5 mt-0.5 text-amber-600 shrink-0" />
                                )}
                                {/* The words wrap beside their mark, never under it. */}
                                <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
                                <span className={r.satisfied ? 'text-muted' : 'text-default'}>
                                    {r.label}
                                    {!r.satisfied && r.detail && (
                                        <span className="text-muted"> — {r.detail}</span>
                                    )}
                                </span>
                                {!r.satisfied && instead?.[r.key]}
                                {!r.satisfied && onAction && GATE_ACTIONS[r.key] && !instead?.[r.key] && (
                                    <button
                                        type="button"
                                        onClick={() => onAction(r.key, forward.to_stage)}
                                        disabled={busy === `action:${r.key}`}
                                        // White on the brand blue is 3.05:1; .rail-gate-action
                                        // darkens it to AA (globals.css).
                                        className="rail-gate-action"
                                        data-testid={`gate-action-${r.key}`}
                                    >
                                        {GATE_ACTIONS[r.key]}
                                    </button>
                                )}
                                <OffendingCredentials requirement={r} testId={`offending-gate-${forward.to_stage}`} className="basis-full" />
                                </div>
                            </li>
                        ))}
                    </ul>
                    {approvalComesLast && (
                        <p className="text-xs text-secondary" data-testid="gate-approval-last">
                            Set up how the agents sign in first, and approve last: a change to the system
                            after that needs a new contract and a new approval.
                        </p>
                    )}
                </div>
            )}

            {/* The floor. Drawn always, so an operator on a minimal-risk system
                still learns it exists; emphasised when it applies. Where it
                does not, it reads as a hypothetical and says why it does not
                apply: a bare "HIGH-RISK" heading read as this system's label. */}
            <div
                className={`mt-2 border rounded-lg p-3 ${
                    high ? 'border-red-300 bg-red-50' : 'border-default bg-surface'
                }`}
                data-testid="high-risk-floor"
                data-applies={high ? 'true' : 'false'}
            >
                {high ? (
                    <p className="text-[10px] font-extrabold tracking-wider font-mono text-amber-700">
                        HIGH-RISK (EU AI ACT: HIGH OR UNACCEPTABLE; KOREA: HIGH-IMPACT) — A FLOOR NO TENANT POLICY CAN LOWER
                        <span className="ml-2 text-red-700">· APPLIES TO THIS SYSTEM</span>
                    </p>
                ) : (
                    <>
                        <p className="text-[10px] font-extrabold tracking-wider font-mono text-muted">
                            IF THIS SYSTEM WERE HIGH-RISK (EU AI ACT: HIGH OR UNACCEPTABLE; KOREA: HIGH-IMPACT) — A FLOOR NO TENANT POLICY CAN LOWER
                        </p>
                        <p className="mt-1 text-xs text-secondary" data-testid="high-risk-floor-standing">
                            {riskTier
                                ? `Does not apply to this system: its EU AI Act risk tier is ${riskTier}.`
                                : 'Does not apply to this system: its risk class is not set.'}
                        </p>
                    </>
                )}
                <p className="mt-1 text-xs text-default">
                    A named approver on <strong>every</strong> transition, plus an unexpired impact
                    assessment at proposed → approved.
                </p>
                {/* Secondary, not muted: muted grey is 4.42:1 on the red floor. */}
                <p className="mt-1 text-xs text-secondary">
                    Only at the approval step: that is the review where a document like an Article 27
                    FRIA is actually read. Demanding it again later would be evidence theatre.
                </p>
            </div>
        </div>
    );
}

/** One frozen version of the rules, and the button that is not a gate. */
export function ContractStatesDiagram() {
    const [open, setOpen] = useState(true);

    return (
        <div
            className="border border-default rounded-lg bg-surface-alt"
            data-testid="contract-states-diagram"
        >
            <button
                type="button"
                onClick={() => setOpen((o) => !o)}
                // The words in the text colour: the brand blue is 2.9:1 on the
                // light theme's surface, under AA for text this size.
                className="w-full flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-default hover:underline"
                aria-expanded={open}
                data-testid="contract-states-toggle"
            >
                {open ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                <HelpCircle className="w-3.5 h-3.5 text-primary-600" />
                How a contract version moves — and why promoting one is not a lifecycle transition
            </button>

            {open && (
                <div className="px-3 pb-3 max-w-5xl" data-testid="contract-states-rail">
                    <RailDiagram
                        title="The contract — one frozen version of those rules"
                        // One row: rejected sits left of draft so the row
                        // reads as a line rather than an L.
                        steps={[
                            { key: 'rejected', label: 'rejected', tone: 'stop' },
                            { key: 'draft', label: 'draft', tone: 'wait' },
                            { key: 'active', label: 'active', tone: 'ok' },
                            { key: 'superseded', label: 'superseded', tone: 'past' },
                        ]}
                        links={[
                            { key: 'reject', label: 'reject', direction: 'back' },
                            { key: 'promote', label: 'promote' },
                            { key: 'next', label: 'v+1' },
                        ]}
                        footer={
                            <ul className="rail-key">
                                <li><strong>new version</strong> — freeze the live config into a version, and hash it</li>
                                <li><strong>approve</strong> — record who signed it. The status stays draft.</li>
                                <li><strong>promote</strong> — make it the governing version</li>
                            </ul>
                        }
                    />
                </div>
            )}
        </div>
    );
}

export default StageDiagram;
