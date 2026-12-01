/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The assurance report's "Commits that relied on a delegate's verdict"
 * section: per `consumes` run policy, the commits that passed on the
 * delegate's outcome, what was refused, held or would have been refused in
 * audit, and how old the delegate's data was. Frozen in the report; this
 * renders what was sealed. Wording is shared with the printed report
 * (`lib/consumptions.ts`).
 */

import { CONSUMPTIONS_STATEMENT, CONSUMPTIONS_TITLE, consumptionLines, type ConsumptionEntry } from '../../lib/consumptions';

export default function ConsumptionsReportSection({ entries }: { entries: readonly ConsumptionEntry[] }) {
    return (
        <div className="bg-surface border border-default rounded-lg p-4 space-y-3" data-testid="report-consumptions">
            <h4 className="text-sm font-semibold text-default">{CONSUMPTIONS_TITLE}</h4>
            <p className="text-xs text-muted" data-testid="report-consumptions-statement">{CONSUMPTIONS_STATEMENT}</p>
            <ul className="space-y-3">
                {entries.map((e) => (
                    <li key={e.policyId} className="text-sm space-y-0.5" data-testid={`report-consumption-${e.policyId}`}>
                        <p className="text-default">
                            <span className="font-mono">{e.policyId}</span>
                            {e.mode && <span className="ml-2 text-xs text-muted">{e.mode}</span>}
                            {e.mode === null && <span className="ml-2 text-xs text-muted">deleted since</span>}
                        </p>
                        {e.action && <p className="text-xs text-muted font-mono break-all">{e.action}{e.outcomeId ? ` · ${e.outcomeId}` : ''}</p>}
                        {consumptionLines(e).map((line) => (
                            <p key={line} className="text-xs text-secondary">{line}</p>
                        ))}
                    </li>
                ))}
            </ul>
        </div>
    );
}
