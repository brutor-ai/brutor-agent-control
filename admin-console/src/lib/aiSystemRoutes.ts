/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Deep links into an AI System's detail view, in the app's route form
 * (`ai-systems:{id}:{section}[:{arg}[:{arg2}]]`, see `screens.tsx`).
 *
 *   ai-systems:{id}:composition:{runId}                 the run on the Composition graph
 *   ai-systems:{id}:contract:run-policies[:{policyId}]  the Run policies sub-tab, a policy selected
 *   ai-systems:{id}:runs:{runId}                        one run's details, on its timeline
 *
 * Arguments are percent-encoded so an id holding a `:` cannot shift a segment.
 */

export interface AiSystemRoute {
    systemId: string;
    section?: string;
    /** The run a `composition` or `runs` route names. */
    runId: string | null;
    /** The Contract sub-tab a `contract` route names. */
    contractSub: string | null;
    /** The policy a `contract:run-policies` route selects. */
    policyId: string | null;
}

const enc = encodeURIComponent;

function safeDecode(v: string | undefined): string | null {
    if (!v) return null;
    try {
        return decodeURIComponent(v);
    } catch {
        return v;
    }
}

/** The Run policies sub-tab of a system's Contract, with one policy selected when given. */
export function runPoliciesRoute(systemId: string, policyId?: string | null): string {
    const base = `ai-systems:${systemId}:contract:run-policies`;
    return policyId ? `${base}:${enc(policyId)}` : base;
}

/** One run's details on its timeline, in the system's Runs tab. */
export function runTimelineRoute(systemId: string, runId: string): string {
    return `ai-systems:${systemId}:runs:${enc(runId)}`;
}

/** Splits an `ai-systems:` route; null when it is not one. */
export function parseAiSystemRoute(tab: string): AiSystemRoute | null {
    if (!tab.startsWith('ai-systems:')) return null;
    const [, systemId, section, a, b] = tab.split(':');
    return {
        systemId: systemId ?? '',
        section: section || undefined,
        runId: section === 'composition' || section === 'runs' ? safeDecode(a) : null,
        contractSub: section === 'contract' ? safeDecode(a) : null,
        policyId: section === 'contract' ? safeDecode(b) : null,
    };
}
