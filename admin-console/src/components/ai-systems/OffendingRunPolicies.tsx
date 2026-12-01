/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The run policies that keep the lifecycle gate's `run_policies_enforceable`
 * requirement unmet: enforced rules a check proves can never pass (a
 * prerequisite nobody can satisfy, two rules that cancel). The fix is to
 * correct the rule, switch it to audit, or disable it.
 */

import React from 'react';

import type { GateRequirement } from '../../lib/aiSystemTypes';
import { offendingRunPoliciesOf } from '../../lib/runPolicyChecks';

/** Renders nothing unless the requirement is unmet and names rules. `onOpen` opens the run policies. */
export const OffendingRunPolicies: React.FC<{ requirement: GateRequirement; testId: string; onOpen?: () => void; className?: string }> = ({ requirement, testId, onOpen, className = '' }) => {
    if (requirement.satisfied) return null;
    const offending = offendingRunPoliciesOf(requirement);
    if (offending.length === 0) return null;
    return (
        <div className={`mt-1 ml-5 text-xs text-secondary space-y-1 ${className}`} data-testid={testId}>
            <p className="text-muted">Enforced rules that can never pass. Fix each, switch it to audit, or disable it.</p>
            <ul className="space-y-0.5">
                {offending.map((p) => (
                    <li key={p.policyId} className="flex flex-wrap gap-x-2" data-testid={`${testId}-${p.policyId}`}>
                        {onOpen ? (
                            <button type="button" className="font-mono underline text-primary-600 break-all" onClick={onOpen}>{p.policyId}</button>
                        ) : (
                            <code className="font-mono break-all text-default">{p.policyId}</code>
                        )}
                        <span>{p.message}</span>
                    </li>
                ))}
            </ul>
        </div>
    );
};

export default OffendingRunPolicies;
