/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * One advanced condition of a run policy (of the rule, or of an event it
 * reads): collapsed until it has text or a problem, a textarea, the Control
 * Plane's errors for it beneath, and the help of what it can read. The
 * editor checks the whole draft (debounced) and hands each field the problems
 * at its path.
 */

import { useId, useState } from 'react';
import { ChevronDown, ChevronRight } from 'lucide-react';

import type { ConditionReferences, ConditionSchema } from '../../lib/runPolicyChecks';
import { ReadsChips } from './RunPolicyReads';
import RunPolicyConditionHelp, { type ConditionProfileName } from './RunPolicyConditionHelp';

interface Props {
    value: string;
    onChange: (value: string) => void;
    profile: ConditionProfileName;
    /** What the editor calls this field in test ids: `rule`, `event`, `side-b`, `invalidated`. */
    name: string;
    title: string;
    schema: ConditionSchema | null;
    schemaError?: string;
    /** The Control Plane's sentences for this condition. */
    problems: readonly string[];
    /** What the condition reads, from the Control Plane's check of the draft (or the stored rule). */
    reads?: ConditionReferences | null;
    action?: string;
    phase?: string;
}

export const CONDITION_MAX_BYTES_HINT = 'Up to 4096 bytes.';

export default function RunPolicyConditionField({ value, onChange, profile, name, title, schema, schemaError, problems, reads, action, phase }: Props) {
    const id = `rp-cond-${useId().replace(/[^a-z0-9]/gi, '')}`;
    const [opened, setOpened] = useState(false);
    const [helpOpen, setHelpOpen] = useState(false);
    // A condition that exists or is refused is never hidden.
    const open = opened || value.trim() !== '' || problems.length > 0;
    return (
        <div className="space-y-1.5" data-testid={`rp-cond-${name}`}>
            <button
                type="button"
                className="text-xs font-medium text-secondary inline-flex items-center gap-1"
                aria-expanded={open}
                data-testid={`rp-cond-${name}-toggle`}
                onClick={() => setOpened(!open)}
            >
                {open ? <ChevronDown className="w-3.5 h-3.5" aria-hidden="true" /> : <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />}
                {title}
            </button>
            {open && (
                <div className="space-y-1.5">
                    <textarea
                        id={id}
                        aria-label={title}
                        data-testid={`rp-cond-${name}-text`}
                        rows={3}
                        spellCheck={false}
                        value={value}
                        onChange={(e) => onChange(e.target.value)}
                        className="w-full px-2 py-1.5 text-xs font-mono border border-default rounded-lg bg-surface"
                        placeholder='has(action.args.amount) && action.args.amount > 10000'
                    />
                    <div className="flex items-center justify-between">
                        <span className="text-[11px] text-muted">{CONDITION_MAX_BYTES_HINT} It can only narrow the rule.</span>
                        <button
                            type="button"
                            className="text-[11px] underline text-secondary"
                            aria-expanded={helpOpen}
                            data-testid={`rp-cond-${name}-help-toggle`}
                            onClick={() => setHelpOpen(!helpOpen)}
                        >
                            {helpOpen ? 'Hide what a condition can read' : 'What can a condition read?'}
                        </button>
                    </div>
                    {value.trim() !== '' && <ReadsChips refs={reads} testId={`rp-cond-${name}-reads`} />}
                    {problems.map((p) => (
                        <p key={p} className="text-xs text-red-700" role="alert" data-testid={`rp-cond-${name}-problem`}>{p}</p>
                    ))}
                    {helpOpen && <RunPolicyConditionHelp schema={schema} unavailable={schemaError} profile={profile} action={action} phase={phase} />}
                </div>
            )}
        </div>
    );
}
