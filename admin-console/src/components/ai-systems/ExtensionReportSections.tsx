/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Report spec 1.13: the sections an extension adds to the assurance report.
 * Rendered generically (title, statement, facts, what it does not cover);
 * a section that could not be produced says so instead of showing an empty
 * table. The component knows no section key.
 */

import type { ExtensionSection } from '../../lib/extensionSections';
import { factText } from '../../lib/extensionSections';

export function ExtensionReportSections({ sections }: { sections: ExtensionSection[] }) {
    return (
        <>
            {sections.map((s) => (
                <div
                    key={s.key}
                    className="bg-surface border border-default rounded-lg p-4 space-y-2"
                    data-testid={`report-extension-${s.key}`}
                >
                    <h4 className="text-sm font-semibold text-default">{s.title}</h4>
                    {s.summary && <p className="text-xs text-default">{s.summary}</p>}
                    {s.unavailable ? (
                        <p className="text-xs italic text-muted" data-testid={`report-extension-${s.key}-unavailable`}>
                            This section could not be produced for this report.
                        </p>
                    ) : (
                        s.facts.length > 0 && (
                            <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-xs">
                                {s.facts.map((f, i) => (
                                    <div key={i} className="contents" data-testid={`report-extension-${s.key}-fact`}>
                                        <dt className="text-muted">{f.label}</dt>
                                        <dd className="text-default">{factText(f)}</dd>
                                    </div>
                                ))}
                            </dl>
                        )
                    )}
                    {s.notCovered.length > 0 && (
                        <ul className="space-y-1" data-testid={`report-extension-${s.key}-not-covered`}>
                            {s.notCovered.map((l, i) => (
                                <li key={i} className="text-xs text-muted">
                                    {l}
                                </li>
                            ))}
                        </ul>
                    )}
                </div>
            ))}
        </>
    );
}
