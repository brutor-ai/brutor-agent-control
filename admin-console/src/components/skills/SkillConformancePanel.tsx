/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The skill page's Conformance tab: every rule of the Agent Skills format
 * the stored version breaks (`GET /v1/admin/agent-skills/{id}/conformance`),
 * as per-rule diagnostics. A version that does not conform cannot be
 * validated, published or exported.
 */

import React, { useEffect, useState } from 'react';
import { Loader2, RefreshCw } from 'lucide-react';
import { useGateway } from '../../hooks/useGateway';
import { errorMessage } from '../../lib/narrow';
import type { ConformanceRowReport } from '../../lib/skillAdmission';
import { ConformanceDiagnosticsTable, ConformanceVerdict } from './ConformanceDiagnostics';

const SkillConformancePanel: React.FC<{ skillId: string; version: string }> = ({ skillId, version }) => {
    const { gatewayClient } = useGateway();
    const [report, setReport] = useState<ConformanceRowReport | null>(null);
    const [error, setError] = useState('');
    // Loading is what is not yet known: neither a report nor a failure.
    const loading = report === null && !error;

    const [attempt, setAttempt] = useState(0);

    useEffect(() => {
        let cancelled = false;
        gatewayClient.getAgentSkillConformance(skillId).then(
            (r) => {
                if (!cancelled) setReport(r);
            },
            (e: unknown) => {
                if (!cancelled) setError(errorMessage(e, 'Failed to check the skill against the format'));
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, skillId, attempt]);

    return (
        <div className="p-6 space-y-4 max-w-5xl" data-testid="skill-conformance">
            <div className="flex items-center justify-between">
                <div>
                    <h3 className="text-sm font-semibold text-default">Agent Skills conformance</h3>
                    <p className="text-xs text-muted mt-0.5">
                        Every rule of the format that version {version} breaks: its six fields, its body, its version and gateway settings, its files&apos;
                        paths and sizes, and whether its stored SKILL.md is the rendering of its fields. Nothing is written. A version that does not conform
                        cannot be validated, published or exported.
                    </p>
                </div>
                <button
                    onClick={() => { setReport(null); setError(''); setAttempt((a) => a + 1); }}
                    disabled={loading}
                    className="px-2.5 py-1.5 text-xs font-medium text-secondary bg-surface-alt hover:bg-surface-raised rounded-lg flex items-center space-x-1 disabled:opacity-50"
                    data-testid="skill-conformance-recheck"
                >
                    <RefreshCw className="w-3.5 h-3.5" /><span>Check again</span>
                </button>
            </div>
            {loading && <Loader2 className="w-5 h-5 text-primary-600 animate-spin" />}
            {error && <p className="text-sm text-red-700" data-testid="skill-conformance-error">{error}</p>}
            {report && !loading && (
                <div className="space-y-2">
                    <ConformanceVerdict conforms={report.conforms} subject={`${report.name} ${report.version}`} />
                    <ConformanceDiagnosticsTable diagnostics={report.diagnostics} />
                    <p className="text-xs text-muted">
                        Specification: <code className="font-mono">{report.upstream.repository}</code> at{' '}
                        <code className="font-mono">{report.upstream.revision.slice(0, 12)}</code>.
                    </p>
                </div>
            )}
        </div>
    );
};

export default SkillConformancePanel;
