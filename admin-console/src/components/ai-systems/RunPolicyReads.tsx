/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "reads: ..." chips: the arguments, event inputs, event facts and variables
 * a condition reads, as the core's compile answered them. Nothing is shown
 * for a condition the core has not compiled (no answer is not "reads
 * nothing"), and a condition that reads nothing says so.
 */

import { readChips, type ConditionReferences, type RuleReferences } from '../../lib/runPolicyChecks';

export function ReadsChips({ refs, testId }: { refs: ConditionReferences | null | undefined; testId: string }) {
    if (!refs) return null;
    const chips = readChips(refs);
    return (
        <p className="flex flex-wrap items-center gap-1 text-[11px] text-muted" data-testid={testId}>
            <span>reads:</span>
            {chips.length === 0 && <span data-testid={`${testId}-none`}>nothing from the call</span>}
            {chips.map((c) => (
                <span key={c} className="font-mono rounded bg-surface-secondary border border-default px-1.5 py-0.5 text-secondary" data-testid={`${testId}-chip`}>{c}</span>
            ))}
        </p>
    );
}

/** What every condition of the rule reads, beside the checks: one line per condition path. */
export default function RunPolicyReads({ references, testId = 'rp-reads' }: { references: RuleReferences; testId?: string }) {
    const known = Object.entries(references).filter(([, r]) => r !== null);
    if (known.length === 0) return null;
    return (
        <div className="space-y-1" data-testid={testId}>
            {known.map(([path, refs]) => (
                <div key={path} className="flex flex-wrap items-baseline gap-2">
                    <span className="font-mono text-[11px] text-secondary">{path}</span>
                    <ReadsChips refs={refs} testId={`${testId}-${path}`} />
                </div>
            ))}
        </div>
    );
}
