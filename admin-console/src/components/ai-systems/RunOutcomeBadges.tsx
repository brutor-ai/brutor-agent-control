/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * How a run's declared outcome, run class and error cause read — one
 * rendering for the run list, run details and the Signals tables.
 *
 * Three questions, three marks: the error cause answers "did it complete
 * without errors"; the conformance chip "was the outcome one the contract
 * declares"; the baseline marker "does that outcome count as work". The run
 * class combines them (the control plane's call, never re-derived here).
 */

import type { OutcomeConformance, RunSummary } from '../../lib/aiSystemTypes';
import {
    BASIS_CONFORMANCE_CLASSES,
    BASIS_CONFORMANCE_HELP,
    BASIS_CONFORMANCE_LABELS,
    CONFORMANCE_CLASSES,
    CONFORMANCE_HELP,
    CONFORMANCE_LABELS,
    ERROR_CAUSE_HELP,
    RUN_CLASS_CLASSES,
    RUN_CLASS_HELP,
    RUN_CLASS_LABELS,
    SIGNATURE_VERDICT_HELP,
    errorCauseLabel,
    isErrorCause,
    isRunClass,
    sealedIdDigits,
    signatureVerdictText,
    type BasisConformance,
    type BasisSignature,
    type ClearBasis,
    type SealedBasis,
} from '../../lib/runOutcomes';

const CHIP = 'inline-flex items-center px-1.5 py-0.5 rounded text-[11px] font-medium whitespace-nowrap';

/** `cls` is a string, not `RunClass`: a class this build does not know is
 *  shown verbatim rather than dropped. */
export function RunClassChip({ cls, testId }: { cls: string | null | undefined; testId?: string }) {
    if (!cls) return <span className="text-xs text-muted" data-testid={testId}>—</span>;
    const known = isRunClass(cls);
    return (
        <span
            className={`${CHIP} ${known ? RUN_CLASS_CLASSES[cls] : 'bg-surface-alt text-muted'}`}
            title={known ? RUN_CLASS_HELP[cls] : undefined}
            data-testid={testId}
            data-class={cls}
        >
            {known ? RUN_CLASS_LABELS[cls] : cls}
        </span>
    );
}

export function ConformanceChip({ conformance, testId }: { conformance: OutcomeConformance | null | undefined; testId?: string }) {
    if (!conformance) return null;
    return (
        <span className={`${CHIP} ${CONFORMANCE_CLASSES[conformance]}`} title={CONFORMANCE_HELP[conformance]} data-testid={testId}>
            {CONFORMANCE_LABELS[conformance]}
        </span>
    );
}

/** Whether a declared outcome counts toward the baseline: "no work" in the
 *  neutral grey (an empty poll ended as designed), "counts" otherwise. */
export function BaselineMarker({ counts, testId }: { counts: boolean | null | undefined; testId?: string }) {
    if (counts === null || counts === undefined) return null;
    return counts ? (
        <span
            className="text-[11px] text-muted"
            title="This declared outcome counts toward the operating baseline: it is the work."
            data-testid={testId}
        >
            counts
        </span>
    ) : (
        <span
            className={`${CHIP} bg-slate-100 text-slate-700`}
            title="This declared outcome does not count toward the operating baseline (for example nothing to do): no-work overhead, never a success."
            data-testid={testId}
        >
            no work
        </span>
    );
}

/** The outcome column: the id the agent reported (verbatim), its
 *  conformance, and the baseline marker. */
export function RunOutcomeCell({
    run,
}: {
    run: Pick<RunSummary, 'id' | 'outcome_id' | 'outcome_conformance' | 'outcome_counts_toward_baseline'>;
}) {
    return (
        <span className="flex flex-wrap items-center gap-1 min-w-0" data-testid={`outcome-${run.id}`}>
            {run.outcome_id ? (
                <code className="truncate font-mono text-xs text-default" title={run.outcome_id}>
                    {run.outcome_id}
                </code>
            ) : (
                run.outcome_conformance && <span className="text-xs italic text-muted">none</span>
            )}
            <ConformanceChip conformance={run.outcome_conformance} testId={`outcome-conformance-${run.id}`} />
            {run.outcome_conformance === 'declared' && (
                <BaselineMarker counts={run.outcome_counts_toward_baseline} testId={`outcome-baseline-${run.id}`} />
            )}
            {!run.outcome_id && !run.outcome_conformance && <span className="text-xs text-muted">—</span>}
        </span>
    );
}

/** An error cause in words, with what it means on hover. */
export function ErrorCauseText({ cause, testId }: { cause: string | null | undefined; testId?: string }) {
    if (!cause) return <span className="text-xs text-muted" data-testid={testId}>—</span>;
    return (
        <span
            className="text-xs text-red-700 dark:text-red-300"
            title={isErrorCause(cause) ? ERROR_CAUSE_HELP[cause] : undefined}
            data-testid={testId}
        >
            {errorCauseLabel(cause)}
        </span>
    );
}

/** How the gateway judged the basis a delegate reported beside its outcome.
 *  Shown only when there is a value. */
export function BasisConformanceBadge({
    conformance,
    testId,
}: {
    conformance: BasisConformance | null | undefined;
    testId?: string;
}) {
    if (!conformance) return null;
    return (
        <span
            className={`${CHIP} ${BASIS_CONFORMANCE_CLASSES[conformance]}`}
            title={BASIS_CONFORMANCE_HELP[conformance]}
            data-testid={testId}
            data-conformance={conformance}
        >
            {BASIS_CONFORMANCE_LABELS[conformance]}
        </span>
    );
}

/** The verdict on the delegate's signature over its basis. Shown only when there is one. */
export function BasisSignatureBadge({ signature, testId }: { signature: BasisSignature | null | undefined; testId?: string }) {
    if (!signature) return null;
    return (
        <span
            className={`${CHIP} ${SIGNATURE_CLASSES[signature.verdict]}`}
            title={SIGNATURE_VERDICT_HELP[signature.verdict]}
            data-testid={testId}
            data-verdict={signature.verdict}
        >
            {signatureVerdictText(signature)}
        </span>
    );
}

/** Invalid reads as a deviation, verified as sound, absent as neutral. */
const SIGNATURE_CLASSES: Record<BasisSignature['verdict'], string> = {
    verified: CONFORMANCE_CLASSES.declared,
    invalid: CONFORMANCE_CLASSES.undeclared,
    absent: CONFORMANCE_CLASSES.unreported,
};

interface BasisDetailsProps {
    /** `clear`: an outbound action (the clear id when the API returned it);
     *  `sealed`: a segment, which holds only the keyed hash. */
    mode: 'clear' | 'sealed';
    sealed: SealedBasis | null;
    clear?: ClearBasis | null;
    erased?: boolean;
    withheld?: boolean;
    unreadable?: boolean;
    testId: string;
}

/** One record of a basis: kind, version and the id as far as it may be shown. */
function recordText(props: BasisDetailsProps, i: number): string {
    const rec = props.sealed?.records[i];
    if (!rec) return '';
    if (props.mode === 'clear') {
        const clearId = props.clear?.records[i];
        if (clearId) return `${clearId.kind} · ${clearId.id} · version ${clearId.version}`;
        if (props.erased) return `record id erased · ${rec.kind} · version ${rec.version}`;
        if (props.withheld) return `record id withheld (needs permission to read stored bodies) · ${rec.kind} · version ${rec.version}`;
    }
    return `${rec.kind} · version ${rec.version} · ${sealedIdDigits(rec.idHmac)} sealed id`;
}

/** The basis a delegate reported, expandable. Every value is text, never markup. */
export function BasisDetails(props: BasisDetailsProps) {
    const { sealed, clear, erased, withheld, unreadable, testId, mode } = props;
    const rows: [string, string, string][] = [];
    if (sealed?.asOf) rows.push(['as-of', 'As of', sealed.asOf]);
    if (sealed?.ruleset) rows.push(['ruleset', 'Ruleset', sealed.ruleset]);
    if (sealed?.expires) rows.push(['expires', 'Reported expiry', sealed.expires]);
    if (sealed?.expiresEffective) rows.push(['effective', 'Effective expiry', sealed.expiresEffective]);
    if (sealed?.receivedAt) rows.push(['received', 'Received at', sealed.receivedAt]);
    if (sealed?.carrier) rows.push(['carrier', 'Carrier', sealed.carrier]);
    const showRaw = mode === 'clear' && sealed?.problem && (sealed.rawHmac || clear?.raw);
    return (
        <details
            className="text-[11px] text-secondary"
            data-testid={testId}
            onClick={(e) => e.stopPropagation()}
        >
            <summary className="cursor-pointer text-muted">Basis</summary>
            <div className="mt-1 space-y-0.5">
                {unreadable && <p className="text-amber-700">The stored basis is not readable; nothing of it is shown.</p>}
                {sealed?.records.map((_, i) => (
                    <p key={i} data-testid={`${testId}-record-${i}`}>
                        {recordText(props, i)}
                    </p>
                ))}
                {rows.map(([key, label, value]) => (
                    <p key={key} data-testid={`${testId}-${key}`}>
                        <span className="text-muted">{label}</span> {value}
                    </p>
                ))}
                {sealed?.signature && (
                    <p data-testid={`${testId}-signature`} title={SIGNATURE_VERDICT_HELP[sealed.signature.verdict]}>
                        {signatureVerdictText(sealed.signature)}
                    </p>
                )}
                {sealed && sealed.missing.length > 0 && (
                    <p className="text-red-700 dark:text-red-300" data-testid={`${testId}-missing`}>
                        Missing: {sealed.missing.join(', ')}
                    </p>
                )}
                {sealed?.problem && (
                    <p className="text-red-700 dark:text-red-300" data-testid={`${testId}-problem`}>
                        Problem: {sealed.problem}
                    </p>
                )}
                {showRaw && (
                    <p data-testid={`${testId}-raw`}>
                        <span className="text-muted">Reported text</span>{' '}
                        {clear?.raw ? <code className="font-mono break-all">{clear.raw}</code> : erased ? 'erased' : withheld ? 'withheld' : 'not kept'}
                    </p>
                )}
            </div>
        </details>
    );
}
