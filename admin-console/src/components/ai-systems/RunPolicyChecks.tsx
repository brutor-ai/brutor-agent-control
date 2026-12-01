/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What the Control Plane found about a run policy from the AI System's
 * configuration alone: a prerequisite that can never happen, a rule that
 * applies to nothing, two rules that cancel each other. Findings that make
 * `enforce` impossible are shown first, as "Blocks enforce"; the rest is
 * advice. Each carries its sentence, the rules it names and a link to the
 * documentation of its code.
 */

import { AlertTriangle, Ban } from 'lucide-react';

import { blockingChecks, warningChecks, type OffendingRunPolicy, type RunPolicyCheck } from '../../lib/runPolicyChecks';

interface Props {
    checks: readonly RunPolicyCheck[];
    /** Opens a rule a check names; without it the rule's id is shown as text. */
    onOpenPolicy?: (policyId: string) => void;
    testId?: string;
}

const DOCS_ORIGIN = 'https://docs.brutor.ai/';

function CheckRow({ check, onOpenPolicy, testId }: { check: RunPolicyCheck; onOpenPolicy?: (id: string) => void; testId: string }) {
    const key = `${testId}-${check.code}${check.reason ? `-${check.reason}` : ''}`;
    return (
        <li className="space-y-0.5" data-testid={key}>
            <p className="text-xs text-default">
                {check.message}
                {check.field && <span className="text-muted font-mono"> ({check.field})</span>}
            </p>
            <p className="text-[11px] text-muted flex flex-wrap gap-x-2">
                <span className="font-mono">{check.code}{check.reason ? `: ${check.reason}` : ''}</span>
                {check.relatedPolicyIds.map((id) =>
                    onOpenPolicy ? (
                        <button key={id} type="button" className="underline text-primary-600" data-testid={`${key}-rule-${id}`} onClick={() => onOpenPolicy(id)}>
                            {id}
                        </button>
                    ) : (
                        <span key={id} className="font-mono" data-testid={`${key}-rule-${id}`}>{id}</span>
                    ),
                )}
                {check.docsUrl.startsWith(DOCS_ORIGIN) && (
                    <a href={check.docsUrl} target="_blank" rel="noopener noreferrer" className="underline text-primary-600" data-testid={`${key}-docs`}>
                        Documentation
                    </a>
                )}
            </p>
        </li>
    );
}

/** Renders nothing when there is nothing to say. */
export default function RunPolicyChecks({ checks, onOpenPolicy, testId = 'rp-checks' }: Props) {
    const blocking = blockingChecks(checks);
    const advice = warningChecks(checks);
    if (blocking.length === 0 && advice.length === 0) return null;
    return (
        <div className="space-y-2" data-testid={testId}>
            {blocking.length > 0 && (
                <div className="rounded-lg border border-red-300 bg-red-50 p-3 space-y-1.5 dark:border-red-900 dark:bg-red-950/30" data-testid={`${testId}-blocking`}>
                    <p className="text-xs font-medium text-red-800 inline-flex items-center gap-1">
                        <Ban className="w-3.5 h-3.5" aria-hidden="true" />
                        <span data-testid={`${testId}-blocking-badge`}>Blocks enforce</span>
                    </p>
                    <ul className="space-y-1.5">
                        {blocking.map((c, i) => <CheckRow key={`${c.code}-${c.reason}-${c.field}-${i}`} check={c} onOpenPolicy={onOpenPolicy} testId={testId} />)}
                    </ul>
                </div>
            )}
            {advice.length > 0 && (
                <div className="rounded-lg border border-amber-300 bg-amber-50 p-3 space-y-1.5 dark:border-amber-800 dark:bg-amber-950/30" data-testid={`${testId}-warnings`}>
                    <p className="text-xs font-medium text-amber-900 inline-flex items-center gap-1">
                        <AlertTriangle className="w-3.5 h-3.5" aria-hidden="true" />
                        {advice.length === 1 ? 'Warning' : `${advice.length} warnings`}
                    </p>
                    <ul className="space-y-1.5">
                        {advice.map((c, i) => <CheckRow key={`${c.code}-${c.reason}-${c.field}-${i}`} check={c} onOpenPolicy={onOpenPolicy} testId={testId} />)}
                    </ul>
                </div>
            )}
        </div>
    );
}

/** The marks of a row of the list: how many checks it carries, and whether it blocks go-live. */
export function RunPolicyCheckBadges({ policyId, checks, goLive }: { policyId: string; checks: readonly RunPolicyCheck[]; goLive: OffendingRunPolicy | null }) {
    return (
        <span className="inline-flex flex-wrap gap-1 ml-2 align-middle">
            {goLive && (
                <span
                    className="px-1.5 py-0.5 text-[11px] rounded-full border border-red-400 text-red-800 bg-red-50 dark:bg-red-950/30"
                    title={goLive.message}
                    data-testid={`rp-golive-${policyId}`}
                >
                    Blocks go-live
                </span>
            )}
            {checks.length > 0 && (
                <span
                    className="px-1.5 py-0.5 text-[11px] rounded-full border border-amber-400 text-amber-900 bg-amber-50 dark:bg-amber-950/30"
                    title={checks.map((c) => c.message).join('\n')}
                    data-testid={`rp-checks-count-${policyId}`}
                >
                    {checks.length === 1 ? '1 check' : `${checks.length} checks`}
                </span>
            )}
        </span>
    );
}
