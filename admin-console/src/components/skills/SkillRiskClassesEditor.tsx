/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState } from 'react';
import { AlertTriangle } from 'lucide-react';
import { SKILL_RISK_CLASSES, type SkillRiskClass } from '../../lib/agentSkillTypes';
import { asyncHandler } from '../../lib/asyncSafe';
import { RoleButton } from '../common/RoleButton';

/**
 * A skill version's declared tool-risk classes.
 *
 * Not declared (null, the default) is different from "declared: none" ([]):
 * the Core Gateway treats an undeclared skill's risk as unknown, so a group
 * whose grants deny a risk class (`deny_tool_risk`) refuses the skill. The
 * declaration is part of the version's content: read-only once the version
 * is not a draft.
 */

const LABELS: Record<SkillRiskClass, { label: string; hint: string }> = {
    destructive: { label: 'Destructive', hint: 'It can delete or overwrite data.' },
    idempotent: { label: 'Idempotent', hint: 'Running it again with the same input changes nothing more.' },
    open_world: { label: 'Open world', hint: 'It reaches systems outside your organisation.' },
    read_only: { label: 'Read-only', hint: 'It changes nothing.' },
};

interface Props {
    value: SkillRiskClass[] | null | undefined;
    readOnly: boolean;
    saving?: boolean;
    /** Save the declaration (draft) or, in create mode, keep it for the create call. */
    onSave?: (value: SkillRiskClass[] | null) => Promise<void> | void;
    saveLabel?: string;
}

const SkillRiskClassesEditor: React.FC<Props> = ({ value, readOnly, saving, onSave, saveLabel = 'Save risk classes' }) => {
    const [classes, setClasses] = useState<SkillRiskClass[]>(() => value ?? []);
    const [declaredNone, setDeclaredNone] = useState(() => Array.isArray(value) && value.length === 0);
    const [dirty, setDirty] = useState(false);
    const declared = declaredNone || classes.length > 0;

    const toggle = (c: SkillRiskClass) => {
        setDeclaredNone(false);
        setClasses((prev) =>
            prev.includes(c) ? prev.filter((x) => x !== c) : [...prev, c].sort(),
        );
        setDirty(true);
    };

    const toggleNone = () => {
        setDeclaredNone((prev) => !prev);
        setClasses([]);
        setDirty(true);
    };

    const save = async () => {
        await onSave?.(declaredNone ? [] : classes.length > 0 ? classes : null);
        setDirty(false);
    };

    return (
        <div className="space-y-3" data-testid="skill-risk-editor">
            <p className="text-sm text-secondary">
                What running this skill can do. A group&apos;s grants can refuse skills by risk class.
            </p>
            <div className="space-y-2">
                {SKILL_RISK_CLASSES.map((c) => (
                    <label key={c} className="flex items-start space-x-2 text-sm text-default">
                        <input
                            type="checkbox"
                            className="mt-0.5"
                            checked={classes.includes(c)}
                            disabled={readOnly}
                            onChange={() => toggle(c)}
                            aria-label={LABELS[c].label}
                        />
                        <span>
                            <span className="font-medium">{LABELS[c].label}</span>
                            <span className="text-secondary"> — {LABELS[c].hint}</span>
                        </span>
                    </label>
                ))}
                <label className="flex items-start space-x-2 text-sm text-default">
                    <input
                        type="checkbox"
                        className="mt-0.5"
                        checked={declaredNone}
                        disabled={readOnly}
                        onChange={toggleNone}
                        aria-label="Declared: none"
                    />
                    <span>
                        <span className="font-medium">Declared: none</span>
                        <span className="text-secondary"> — the skill has none of these risks.</span>
                    </span>
                </label>
            </div>
            {!declared && (
                <div
                    className="flex items-start space-x-2 px-3 py-2 text-sm text-secondary bg-surface-alt border border-default rounded-md"
                    data-testid="skill-risk-undeclared"
                >
                    <AlertTriangle className="w-4 h-4 mt-0.5 flex-shrink-0" />
                    <span>
                        Not declared. The gateway treats this skill&apos;s risk as unknown, so a group whose
                        grants deny any risk class (deny_tool_risk) refuses it.
                    </span>
                </div>
            )}
            {!readOnly && onSave && (
                <div className="pt-2">
                    <RoleButton needs="agent_skill:update"
                        type="button"
                        onClick={asyncHandler(save, 'click')}
                        disabled={saving || !dirty}
                        className="px-4 py-2 text-sm font-medium bg-primary text-white rounded-md hover:bg-primary-600 disabled:opacity-50"
                    >
                        {saving ? 'Saving…' : saveLabel}
                    </RoleButton>
                </div>
            )}
        </div>
    );
};

export default SkillRiskClassesEditor;
