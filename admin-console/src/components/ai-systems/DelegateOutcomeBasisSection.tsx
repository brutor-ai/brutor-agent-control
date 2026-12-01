/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The assurance report's "Delegate outcomes missing a required basis"
 * section (spec 1.14): how the outcomes this system returned as a delegate
 * were judged against the basis its contract asks for. Counts only: the
 * report carries no record id, clear or hashed. The section is frozen in the
 * report; this renders what was sealed.
 */

import {
    BASIS_CONFORMANCES,
    type BasisConformance,
    type DelegateOutcomeBasis,
} from '../../lib/runOutcomes';
import { HelpTip } from '../ui/HelpTip';

const WORDS: Record<BasisConformance, string> = {
    none: 'no basis required',
    ok: 'ok',
    capped: 'capped',
    missing: 'missing',
    invalid: 'invalid',
};

export function DelegateOutcomeBasisSection({ section }: { section: DelegateOutcomeBasis }) {
    const counts = BASIS_CONFORMANCES.filter((c) => section.byConformance[c] > 0)
        .map((c) => `${section.byConformance[c]} ${WORDS[c]}`)
        .join(' · ');
    const h = section.health;
    return (
        <div className="bg-surface border border-default rounded-lg p-4 space-y-2" data-testid="report-delegate-basis">
            <div className="flex items-center gap-2">
                <h4 className="text-sm font-semibold text-default">{section.title}</h4>
                <HelpTip
                    title="Delegate outcomes missing a required basis"
                    text="The outcomes this system returned to its callers, judged against the basis its contract asks for (the record the verdict rests on, as of when, under which ruleset, valid until). Brutor records and judges what the delegate asserts; it does not check the system of record."
                />
            </div>
            {section.statement && <p className="text-xs text-secondary">{section.statement}</p>}
            <dl className="flex flex-wrap gap-x-6 gap-y-1 text-xs">
                <div className="flex gap-1.5">
                    <dt className="text-muted">Judged</dt>
                    <dd className="text-default">{section.segmentsJudged}</dd>
                </div>
                <div className="flex gap-1.5">
                    <dt className="text-muted">Asking for a basis</dt>
                    <dd className="text-default">{section.requiringBasis}</dd>
                </div>
                <div className="flex gap-1.5">
                    <dt className="text-muted">Deviations</dt>
                    <dd className="text-default">{section.deviations}</dd>
                </div>
                <div className="flex gap-1.5">
                    <dt className="text-muted">Findings</dt>
                    <dd className="text-default">
                        {section.inbox.open} open · {section.inbox.raisedInPeriod} raised in the period
                    </dd>
                </div>
            </dl>
            <p className="text-xs text-secondary" data-testid="delegate-basis-conformance">
                {counts || 'No outcome judged.'}
            </p>
            {section.keyUnavailable > 0 && (
                <p className="text-xs text-muted">
                    {section.keyUnavailable} of the deviations are a gateway key fault, not the delegate’s: they stay out of
                    health and the finding.
                </p>
            )}
            {section.byOutcome.length > 0 && (
                <ul className="text-xs text-secondary space-y-0.5">
                    {section.byOutcome.map((o) => (
                        <li key={o.outcomeId} data-testid={`delegate-basis-outcome-${o.outcomeId}`}>
                            <code className="font-mono text-default">{o.outcomeId}</code>:{' '}
                            {(['ok', 'capped', 'missing', 'invalid'] as const)
                                .filter((k) => o[k] > 0)
                                .map((k) => `${o[k]} ${WORDS[k]}`)
                                .join(' · ')}
                        </li>
                    ))}
                </ul>
            )}
            <p className="text-xs text-muted" data-testid="delegate-basis-health-line">
                {h.enabled
                    ? `Counted in health: ${h.measuredSegments ?? 0} measured${
                          h.score === null ? ', not scored' : `, ${Math.round(h.score * 100)}%`
                      }.`
                    : 'Not counted in health (the system has not opted in).'}
            </p>
        </div>
    );
}
