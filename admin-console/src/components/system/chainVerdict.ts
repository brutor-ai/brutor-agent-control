/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import type { AuditChainReport } from '../../lib/types';

/**
 * What the pane shows for a report. The core's verdict, with its `gap`
 * split by what the report says about the missing rows, and calls recorded as
 * interrupted shown as their own state: four different facts an operator
 * acts on differently.
 */
export type DisplayVerdict =
    | 'verified'
    | 'unattested'
    | 'pruned'
    | 'interrupted'
    | 'unwritten'
    | 'deleted'
    | 'broken'
    | 'forged'
    | 'unchained';

/** The worst of what the report says. */
export function displayVerdict(report: AuditChainReport): DisplayVerdict {
    switch (report.verdict) {
        case 'forged':
        case 'broken':
        case 'unchained':
            return report.verdict;
        case 'gap':
            // A gap is a deletion unless every hole is one the writer declared.
            return (report.undeclared_gaps?.length ?? 0) > 0 ||
                (report.unwritten_gaps?.length ?? 0) === 0
                ? 'deleted'
                : 'unwritten';
        default:
            return (report.interrupted_rows ?? 0) > 0 ? 'interrupted' : report.verdict;
    }
}
