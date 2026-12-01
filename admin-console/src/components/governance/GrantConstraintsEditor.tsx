/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The constraints of a new agent grant. Only the constraints the Control
 * Plane lists for the grant's action type are offered; each field shows the
 * problems the Control Plane answered for it when a save was refused.
 */

import React from 'react';

import {
    DAY_NAMES,
    RATE_WINDOWS,
    riskClassLabel,
    type ConstraintDraft,
} from '../../lib/grantConstraints';

/** How the targets of a grant of each action type get their risk classes. */
const RISK_HELP: Record<string, string> = {
    mcp_tool:
        "A call is refused when its tool has any class ticked here. A tool's classes come from its annotations; a tool without annotations counts as destructive and open world, and a tool the gateway has no definition of is refused whatever is ticked.",
    skill_exec:
        'Skills declare no risk classes, so their risk is not known: with any class ticked, this constraint refuses every skill call this grant covers.',
    a2a_call:
        "An agent card's skills declare no risk classes, so their risk is not known: with any class ticked, this constraint refuses every agent call this grant covers.",
};

interface Props {
    /** The grant's action type. */
    actionType: string;
    /** The constraint keys the grant's action type takes. */
    keys: readonly string[];
    riskClasses: readonly string[];
    draft: ConstraintDraft;
    onChange: (next: ConstraintDraft) => void;
    /** Problems per constraint from a refused save. */
    problems: Readonly<Record<string, string[]>>;
}

function Problems({ field, problems }: { field: string; problems: Readonly<Record<string, string[]>> }) {
    const list = problems[field];
    if (!list || list.length === 0) return null;
    return (
        <ul className="mt-1 text-xs text-red-700" data-testid={`grant-constraint-problems-${field}`}>
            {list.map((p) => (
                <li key={p}>{p}</li>
            ))}
        </ul>
    );
}

const inputClass = 'border border-strong rounded px-2 py-1 text-sm bg-surface';

export const GrantConstraintsEditor: React.FC<Props> = ({ actionType, keys, riskClasses, draft, onChange, problems }) => {
    const set = (patch: Partial<ConstraintDraft>) => onChange({ ...draft, ...patch });
    const toggleIn = <T,>(list: readonly T[], item: T): T[] => (list.includes(item) ? list.filter((x) => x !== item) : [...list, item]);

    if (keys.length === 0) {
        return <p className="text-xs text-muted">A grant of this action type takes no constraints.</p>;
    }
    return (
        <div className="space-y-3 rounded-md border border-default bg-surface-alt/40 p-3" data-testid="grant-constraints-editor">
            {keys.includes('deny_tool_risk') && (
                <fieldset data-testid="grant-constraint-deny_tool_risk">
                    <legend className="text-xs font-semibold text-default">Refuse targets of these risk classes</legend>
                    <div className="mt-1 flex flex-wrap gap-3">
                        {riskClasses.map((riskClass) => (
                            <label key={riskClass} className="flex items-center gap-1.5 text-sm">
                                <input
                                    type="checkbox"
                                    checked={draft.denyToolRisk.includes(riskClass)}
                                    onChange={() => set({ denyToolRisk: toggleIn(draft.denyToolRisk, riskClass) })}
                                />
                                {riskClassLabel(riskClass)}
                            </label>
                        ))}
                    </div>
                    <p className="mt-1 text-[11px] text-muted">
                        {RISK_HELP[actionType] ??
                            'A call is refused when its target has any class ticked here, and when its risk is not known.'}
                    </p>
                    <Problems field="deny_tool_risk" problems={problems} />
                </fieldset>
            )}
            {keys.includes('rate') && (
                <fieldset data-testid="grant-constraint-rate">
                    <legend className="text-xs font-semibold text-default">Rate</legend>
                    <div className="mt-1 flex flex-wrap items-center gap-2 text-sm">
                        <label className="flex items-center gap-1.5">
                            Most calls
                            <input
                                type="text"
                                inputMode="numeric"
                                value={draft.rateMax}
                                onChange={(e) => set({ rateMax: e.target.value })}
                                placeholder="none"
                                className={`${inputClass} w-28`}
                            />
                        </label>
                        <label className="flex items-center gap-1.5">
                            Per
                            <select
                                value={draft.rateWindow}
                                onChange={(e) => {
                                    const window = RATE_WINDOWS.find((w) => w === e.target.value);
                                    if (window) set({ rateWindow: window });
                                }}
                                className={inputClass}
                            >
                                {RATE_WINDOWS.map((w) => (
                                    <option key={w} value={w}>
                                        {w}
                                    </option>
                                ))}
                            </select>
                        </label>
                    </div>
                    <Problems field="rate" problems={problems} />
                </fieldset>
            )}
            {keys.includes('time_window') && (
                <fieldset data-testid="grant-constraint-time_window">
                    <legend className="text-xs font-semibold text-default">Only at these times</legend>
                    <div className="mt-1 flex flex-wrap items-center gap-3 text-sm">
                        {DAY_NAMES.map((name, day) => (
                            <label key={name} className="flex items-center gap-1">
                                <input type="checkbox" checked={draft.days.includes(day)} onChange={() => set({ days: toggleIn(draft.days, day) })} />
                                {name}
                            </label>
                        ))}
                        <label className="flex items-center gap-1.5">
                            From
                            <input type="time" value={draft.start} onChange={(e) => set({ start: e.target.value })} className={inputClass} />
                        </label>
                        <label className="flex items-center gap-1.5">
                            Until
                            <input type="time" value={draft.end} onChange={(e) => set({ end: e.target.value })} className={inputClass} />
                        </label>
                    </div>
                    <p className="mt-1 text-[11px] text-muted">No day ticked: every day. Times are the gateway&apos;s clock (UTC).</p>
                    <Problems field="time_window" problems={problems} />
                </fieldset>
            )}
            {keys.includes('max_delegation_depth') && (
                <fieldset data-testid="grant-constraint-max_delegation_depth">
                    <legend className="text-xs font-semibold text-default">Delegation depth</legend>
                    <label className="mt-1 flex items-center gap-1.5 text-sm">
                        Deepest delegation
                        <input
                            type="text"
                            inputMode="numeric"
                            value={draft.maxDelegationDepth}
                            onChange={(e) => set({ maxDelegationDepth: e.target.value })}
                            placeholder="any"
                            className={`${inputClass} w-20`}
                        />
                    </label>
                    <p className="mt-1 text-[11px] text-muted">0 allows the call only at the top of a run, never inside a delegation; at most 32.</p>
                    <Problems field="max_delegation_depth" problems={problems} />
                </fieldset>
            )}
        </div>
    );
};

export default GrantConstraintsEditor;
