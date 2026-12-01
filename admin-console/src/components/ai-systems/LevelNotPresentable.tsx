/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Why the lifecycle gate refuses to put a system into service: the
 * credential level it would require there cannot be presented, whatever the
 * traffic. Either this installation offers no credential form at that level
 * (proof of possession, before its forms are available), or some agents of
 * the system are not configured to present one. Promoted anyway, the system
 * would refuse every call below the level, so the gate holds it. The fix is
 * on the system's Governance → Identity tab (its policy and floors) and on
 * its agents' identity providers.
 */

import React from 'react';

import type { GateRequirement } from '../../lib/aiSystemTypes';
import {
    LEVEL_LABELS,
    REQUIRED_LEVEL_NOT_PRESENTABLE,
    agentUnableText,
    presentabilityOf,
    unmetReasonsOf,
} from '../../lib/identityPolicy';
import { agentFormReasonText } from '../../lib/credentialForms';

interface Props {
    requirement: GateRequirement;
    aiSystemId: string;
    testId: string;
    /** Navigate in the console; the Identity link shows only with it. */
    setActiveTab?: (tab: string) => void;
}

/** Renders nothing unless the requirement is unmet because its level cannot be presented. */
export const LevelNotPresentable: React.FC<Props> = ({ requirement, aiSystemId, testId, setActiveTab }) => {
    if (requirement.satisfied || !unmetReasonsOf(requirement).includes(REQUIRED_LEVEL_NOT_PRESENTABLE)) return null;
    const p = presentabilityOf(requirement);
    if (!p) return null;
    const level = LEVEL_LABELS[p.required];
    const unlisted = p.agents_unable_total - p.agents_unable.length;
    return (
        <div className="mt-1 ml-5 text-xs text-secondary space-y-1" data-testid={testId}>
            <p className="text-default">
                <span className="font-medium" data-testid={`${testId}-reason`}>Level cannot be presented</span>
                {' '}({REQUIRED_LEVEL_NOT_PRESENTABLE}): in {p.stage} this system requires {level}
                {p.lowered_by.length > 0 ? ` (lowered by ${p.lowered_by.map((l) => l.replace('_', ' ')).join(' and ')})` : ''}.
                {' '}Promoted, it would refuse every call below that level.
            </p>
            {!p.installation_offers_level && (
                <p data-testid={`${testId}-installation`}>
                    This installation offers no credential form at {level}. It offers:{' '}
                    {p.offered_forms.length > 0
                        ? p.offered_forms.map((f) => `${f.label} (${LEVEL_LABELS[f.level]})`).join(', ')
                        : 'nothing'}
                    .
                </p>
            )}
            {p.agents_unable.length > 0 && (
                <div data-testid={`${testId}-agents`}>
                    <p>
                        {p.agents_unable_total} of the system&apos;s {p.agents_total} agent(s) cannot present it:
                    </p>
                    <ul className="space-y-0.5">
                        {p.agents_unable.map((a) => (
                            <li key={`${a.agent_id}|${a.group_id}`}>
                                <span className="text-default">{a.name}</span>: {agentUnableText(a)}
                                {a.form_verdicts.some((v) => !v.presentable) && (
                                    <ul className="ml-4 list-disc">
                                        {a.form_verdicts
                                            .filter((v) => !v.presentable)
                                            .map((v) => (
                                                <li key={v.form} data-testid={`${testId}-${a.agent_id}-${v.form}`}>
                                                    {p.offered_forms.find((f) => f.form === v.form)?.label ?? v.form}
                                                    {v.reasons.length > 0 && <>: {agentFormReasonText(v.reasons)}</>}
                                                </li>
                                            ))}
                                    </ul>
                                )}
                            </li>
                        ))}
                    </ul>
                    {unlisted > 0 && <p className="text-muted">{unlisted} more not listed.</p>}
                </div>
            )}
            <p className="flex flex-wrap gap-x-3">
                {setActiveTab && (
                    <button
                        type="button"
                        onClick={() => setActiveTab(`groups:${aiSystemId}:governance:identity`)}
                        className="text-primary-600 hover:underline font-medium"
                        data-testid={`${testId}-identity-link`}
                    >
                        Open Governance → Identity &rarr;
                    </button>
                )}
                {p.docs_url && (
                    <a href={p.docs_url} target="_blank" rel="noopener noreferrer" className="text-primary-600 underline">
                        What production requires
                    </a>
                )}
            </p>
        </div>
    );
};

export default LevelNotPresentable;
