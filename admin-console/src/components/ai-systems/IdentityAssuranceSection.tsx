/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The assurance report's identity assurance section, as the report sealed
 * it: the effective identity policy and where its minimum level comes from,
 * the calls by credential level with the share that was network-attributed
 * (`bound_key`), the gate exceptions in force and the tenant setting for
 * network-bound keys during the period. What traffic at `bound_key` means
 * is stated every time. Then the identity findings of the period (per
 * finding, with their resolutions, and the open ones), the calls by network
 * class with the cloud labels and how the ranges stood at report time,
 * whether the network findings were always on, and what partners reported,
 * per source, stated as not verified by Brutor. The printout says the same
 * sentences (`identityAssuranceText`, `lib/identityPolicy.ts`). A partner's
 * name and every label are text, never markup.
 */

import {
    REPORT_CALL_CLASSES,
    callsByLevelRows,
    identityFindingLabel,
    identityAssuranceText,
    networkClassText,
    reportClassificationText,
    reportFindingRows,
    type IdentityAssuranceSection as Section,
} from '../../lib/identityPolicy';
import { HelpTip } from '../ui/HelpTip';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';

export function IdentityAssuranceSection({ section }: { section: Section }) {
    const text = identityAssuranceText(section);
    return (
        <div className="bg-surface border border-default rounded-lg p-4 space-y-3" data-testid="report-identity-assurance">
            <div className="flex items-center gap-2">
                <h4 className="text-sm font-semibold text-default">Identity assurance</h4>
                <HelpTip
                    title="Identity assurance"
                    text="The credential level this AI System's identity policy required, where it came from, the level of the calls that reached it, and what lowered its production floor during the period: a gate exception, or the tenant setting that accepts network-bound keys in production."
                />
            </div>

            <p className="text-sm text-secondary" data-testid="report-identity-level">
                Minimum credential level: <span className="text-default font-medium">{text.level}</span>
                {text.levelSource ? ` (${text.levelSource})` : ''}.
            </p>

            <div className={TABLE_CONTAINER}>
                <table className="w-full text-sm">
                    <thead className={TABLE_THEAD}>
                        <tr>
                            <th className={TABLE_TH}>Level</th>
                            <th className={`${TABLE_TH} text-right`}>Calls</th>
                        </tr>
                    </thead>
                    <tbody className={TABLE_TBODY}>
                        {callsByLevelRows(section.calls_by_level).map((row) => (
                            <tr key={row.key} data-testid={`report-identity-calls-${row.key}`}>
                                <td className={`px-3 py-1.5 ${row.key === 'outside_ladder' ? 'text-muted' : 'text-secondary'}`}>{row.label}</td>
                                <td className={`px-3 py-1.5 text-right ${row.key === 'outside_ladder' ? 'text-muted' : 'text-default'}`}>{row.calls}</td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>

            <p className="text-sm text-secondary" data-testid="report-identity-share">
                {text.share}
            </p>

            <div className="text-sm text-secondary" data-testid="report-identity-exceptions">
                {text.exceptions.length === 0 ? (
                    <p>{text.noExceptions}</p>
                ) : (
                    <ul className="space-y-1">
                        {text.exceptions.map((line, i) => (
                            <li key={section.exceptions[i].id}>{line}</li>
                        ))}
                    </ul>
                )}
            </div>

            <p className="text-sm text-secondary" data-testid="report-identity-setting">
                {text.setting}
            </p>

            <p className="text-sm text-amber-800" data-testid="report-identity-statement">
                {section.statement}
            </p>

            {section.findings && (
                <div className="space-y-2" data-testid="report-identity-findings">
                    <h5 className="text-sm font-medium text-default">Identity findings</h5>
                    <div className={TABLE_CONTAINER}>
                        <table className="w-full text-sm">
                            <thead className={TABLE_THEAD}>
                                <tr>
                                    <th className={TABLE_TH}>Finding</th>
                                    <th className={`${TABLE_TH} text-right`}>Raised</th>
                                    <th className={`${TABLE_TH} text-right`}>Open</th>
                                    <th className={TABLE_TH}>Resolved (true / false positive, expected, fixed)</th>
                                </tr>
                            </thead>
                            <tbody className={TABLE_TBODY}>
                                {reportFindingRows(section.findings).map(({ finding, label, counts }) => (
                                    <tr key={finding} data-testid={`report-identity-finding-${finding}`}>
                                        <td className="px-3 py-1.5 text-secondary">{label}</td>
                                        <td className="px-3 py-1.5 text-right text-default">{counts.raised}</td>
                                        <td className="px-3 py-1.5 text-right text-default">{counts.open}</td>
                                        <td className="px-3 py-1.5 text-secondary">
                                            {counts.resolved.true_positive} / {counts.resolved.false_positive}, {counts.resolved.expected}, {counts.resolved.fixed}
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                    {section.findings.open.length > 0 && (
                        <ul className="text-sm text-secondary space-y-0.5" data-testid="report-identity-open">
                            {section.findings.open.map((item) => (
                                <li key={item.inbox_item_id}>
                                    {item.severity}: {identityFindingLabel(item.finding)}
                                    {item.credential_ref && <span className="font-mono text-xs"> {item.credential_ref}</span>}
                                    {item.guarded_key && <span className="text-amber-800"> (network finding on a network-bound production key, always on)</span>}
                                </li>
                            ))}
                        </ul>
                    )}
                </div>
            )}

            {section.network_findings_guardrail?.applies && (
                <p className="text-sm text-amber-800" data-testid="report-identity-guardrail">
                    {section.network_findings_guardrail.statement}
                </p>
            )}

            {section.networks && (
                <div className="space-y-1 text-sm text-secondary" data-testid="report-identity-networks">
                    <h5 className="text-sm font-medium text-default">Networks</h5>
                    <p>
                        Calls by network class:{' '}
                        {REPORT_CALL_CLASSES.map((cls) => `${cls === 'unknown' ? 'no client address' : networkClassText(cls)}: ${section.networks?.calls_by_class[cls] ?? 0}`).join(' · ')}.
                    </p>
                    <p>
                        {section.networks.distinct_source_networks} distinct source networks
                        {section.networks.runs_source_network_count.max !== null &&
                            `; networks per run: median ${section.networks.runs_source_network_count.p50 ?? 0}, at most ${section.networks.runs_source_network_count.max}`}
                        .
                    </p>
                    {section.networks.top_cloud_labels.length > 0 && (
                        <p data-testid="report-identity-cloud-labels">
                            Cloud labels: {section.networks.top_cloud_labels.map((l) => `${l.label} (${l.calls})`).join(', ')}.
                        </p>
                    )}
                    <p data-testid="report-identity-classification">{reportClassificationText(section.networks)}</p>
                </div>
            )}

            {section.external_findings && (
                <div className="space-y-1 text-sm text-secondary" data-testid="report-identity-external">
                    <h5 className="text-sm font-medium text-default">Partner findings</h5>
                    {Object.keys(section.external_findings.by_source).length === 0 ? (
                        <p>No partner reported a finding about this system in the period.</p>
                    ) : (
                        <ul className="space-y-0.5">
                            {Object.entries(section.external_findings.by_source).map(([source, counts]) => (
                                <li key={source}>
                                    <span className="font-mono">{source}</span>: {counts.raised} raised, {counts.open} open, {counts.capped} capped to{' '}
                                    {counts.max_severity ?? 'its maximum'}; {counts.affects_health ? 'affects health' : 'does not affect health'}.
                                </li>
                            ))}
                        </ul>
                    )}
                    <p className="text-amber-800">{section.external_findings.statement}</p>
                </div>
            )}
        </div>
    );
}

export default IdentityAssuranceSection;
