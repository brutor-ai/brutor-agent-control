/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { AlertTriangle } from 'lucide-react';
import { NOT_RECALLED, rescanSentence, type RescanFinding } from '../../lib/skillAdmission';

/**
 * The mark of a published version that a new scan would no longer admit:
 * shown wherever the version is listed. In full it also says what to do and
 * that copies already handed out stay where they are.
 */
const SkillRescanNotice: React.FC<{ finding: RescanFinding; compact?: boolean }> = ({ finding, compact = false }) => (
    <div
        className={`flex items-start gap-1.5 text-red-800 ${compact ? 'text-xs' : 'text-sm p-3 rounded-lg border border-red-300 bg-red-50'}`}
        data-testid="skill-rescan-finding"
    >
        <AlertTriangle className="w-3.5 h-3.5 mt-0.5 shrink-0" aria-hidden="true" />
        {compact ? (
            <span title={rescanSentence(finding)}>{finding.switched_off ? 'Switched off: a new scan has findings' : 'A new scan has findings'}</span>
        ) : (
            <div className="space-y-1">
                <p>{rescanSentence(finding)}</p>
                <p className="text-xs">
                    Scanned {new Date(finding.scanned_at).toLocaleString()}. The Admission tab has the findings.{' '}
                    {finding.switched_off
                        ? 'Grant an exception there before you switch the version on again, or publish a corrected version.'
                        : 'Switch the version off or revoke it, publish a corrected version, or grant an exception there.'}
                    {' '}{NOT_RECALLED}
                </p>
            </div>
        )}
    </div>
);

export default SkillRescanNotice;
