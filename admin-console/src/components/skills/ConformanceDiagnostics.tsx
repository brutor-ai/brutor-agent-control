/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The dry-run conformance report as per-rule diagnostics: the rule, whether
 * it comes from the Agent Skills specification (`agentskills`) or from this
 * product's limits and safety rules (`brutor`), the field and the file it is
 * about, and the message. Used by the import dialog (a zip) and the skill
 * page (a stored version).
 */

import React from 'react';
import { CheckCircle2, XCircle } from 'lucide-react';
import type { ConformanceArchive, ConformanceDiagnostic, ConformanceUploadReport } from '../../lib/skillAdmission';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';

const SOURCE_LABEL: Record<ConformanceDiagnostic['source'], string> = {
    agentskills: 'Agent Skills spec',
    brutor: 'Brutor',
};

const SOURCE_STYLE: Record<ConformanceDiagnostic['source'], string> = {
    agentskills: 'bg-blue-100 text-blue-700',
    brutor: 'bg-purple-100 text-purple-700',
};

export const ConformanceDiagnosticsTable: React.FC<{ diagnostics: ConformanceDiagnostic[]; testId?: string }> = ({ diagnostics, testId = 'conformance-diagnostics' }) => {
    if (diagnostics.length === 0) return null;
    return (
        <div className={`overflow-x-auto ${TABLE_CONTAINER}`} data-testid={testId}>
            <table className="min-w-full text-xs">
                <thead className={TABLE_THEAD}>
                    <tr>
                        <th className={TABLE_TH}>Rule</th>
                        <th className={TABLE_TH}>Source</th>
                        <th className={TABLE_TH}>Field</th>
                        <th className={TABLE_TH}>Path</th>
                        <th className={TABLE_TH}>Message</th>
                    </tr>
                </thead>
                <tbody className={TABLE_TBODY}>
                    {diagnostics.map((d, i) => (
                        <tr key={`${d.rule}-${d.path ?? ''}-${d.field ?? ''}-${i}`} className="align-top" data-testid="conformance-diagnostic">
                            <td className="px-4 py-3 font-mono text-default" data-testid="diagnostic-rule">{d.rule}</td>
                            <td className="px-4 py-3">
                                <span className={`px-1.5 py-0.5 rounded-full ${SOURCE_STYLE[d.source] ?? 'bg-gray-100 text-gray-700'}`} data-testid="diagnostic-source">
                                    {SOURCE_LABEL[d.source] ?? d.source}
                                </span>
                            </td>
                            <td className="px-4 py-3 font-mono" data-testid="diagnostic-field">{d.field ?? ''}</td>
                            <td className="px-4 py-3 font-mono break-all" data-testid="diagnostic-path">{d.path ?? ''}</td>
                            <td className="px-4 py-3 text-default" data-testid="diagnostic-message">{d.message}</td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    );
};

export const ConformanceVerdict: React.FC<{ conforms: boolean; subject: string }> = ({ conforms, subject }) => (
    <div className={`flex items-center gap-1.5 text-sm font-medium ${conforms ? 'text-green-700' : 'text-red-700'}`} data-testid="conformance-verdict">
        {conforms ? <CheckCircle2 className="w-4 h-4" /> : <XCircle className="w-4 h-4" />}
        <span>{conforms ? `${subject} conforms to the Agent Skills format` : `${subject} does not conform to the Agent Skills format`}</span>
    </div>
);

const Archive: React.FC<{ archive: ConformanceArchive }> = ({ archive }) => (
    <div className="space-y-2 border border-default rounded-lg p-3" data-testid="conformance-archive">
        <ConformanceVerdict conforms={archive.conforms} subject={archive.zip_filename} />
        <ConformanceDiagnosticsTable diagnostics={archive.diagnostics} testId="conformance-archive-diagnostics" />
        {archive.skills.map((skill) => (
            <div key={`${skill.folder}/${skill.name}`} className="ml-3 space-y-1" data-testid="conformance-skill">
                <ConformanceVerdict conforms={skill.conforms} subject={skill.folder ? `${skill.name} (${skill.folder})` : skill.name || skill.directory} />
                <ConformanceDiagnosticsTable diagnostics={skill.diagnostics} testId="conformance-skill-diagnostics" />
            </div>
        ))}
    </div>
);

/** A dry-run report over uploaded zips. Nothing was written. */
export const ConformanceUploadReportView: React.FC<{ report: ConformanceUploadReport }> = ({ report }) => (
    <div className="space-y-2" data-testid="conformance-report">
        {report.archives.map((a) => <Archive key={a.zip_filename} archive={a} />)}
        <p className="text-xs text-muted">
            Checked against the Agent Skills specification at revision{' '}
            <code className="font-mono">{report.upstream.revision.slice(0, 12)}</code> and this product&apos;s limits. Nothing was imported.
            A skill with no diagnostic is what an import accepts, except what a check cannot judge: a version that already exists and the tenant&apos;s quota.
        </p>
    </div>
);
