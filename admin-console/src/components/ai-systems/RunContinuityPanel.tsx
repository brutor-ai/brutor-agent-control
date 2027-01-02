/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Run continuity of one AI System: how strictly its callers must keep their
 * steps in one gateway run.
 *
 * Four answers on one screen, because each changes what the others mean.
 *
 * **What the gateway enforces, and why.** The effective value is the
 * strictest of this system's declared value, the default of its stage and
 * the values of the AI Systems it is nested in. A declared "optional" never
 * relaxes the others, so the panel names where the effective value comes
 * from rather than letting an operator believe the select box decides it.
 *
 * **What it protects.** Required-for-protected only bites on the actions an
 * enforced data-scope rule names, so the list is shown next to the value.
 *
 * **What promotion asks for.** When the system has an enforced data-scope
 * rule, the lifecycle gate asks for continuity to be enforced before a
 * production stage; the panel shows the gate's own verdict for each
 * reachable stage rather than restating the rule.
 *
 * **What each principal may do.** Enforcing continuity also bounds how many
 * runs one principal starts and holds open. The figures are the Control
 * Plane's, with where each comes from: a declared envelope term, or the
 * default that applies when the envelope declares nothing, whatever the
 * run continuity.
 */

import { useEffect, useState } from 'react';
import { AlertTriangle, Save } from 'lucide-react';

import { HelpTip } from '../ui/HelpTip';
import { useAuth } from '../../hooks/useAuth';
import { useAISystemNames } from '../../hooks/useAISystemNames';
import type { GateRequirement, LifecycleResponse } from '../../lib/aiSystemTypes';
import { LIFECYCLE_STAGE_LABELS, LIFECYCLE_STAGES, type LifecycleStage } from '../../lib/groupTypes';
import { errorMessage } from '../../lib/narrow';
import {
    PRINCIPAL_CEILING_LABELS,
    RUN_CONTINUITY_HELP,
    RUN_CONTINUITY_LABELS,
    RUN_CONTINUITY_VALUES,
    runContinuityRefusal,
    type PrincipalCeiling,
    type RunContinuitySettings,
    type RunContinuityValue,
} from '../../lib/runContinuity';
import { RoleButton } from '../common/RoleButton';

/** The lifecycle gate's requirement for run continuity. */
export const RUN_CONTINUITY_REQUIREMENT = 'run_continuity_enforced';

const stageLabel = (stage: string | null | undefined): string => {
    if (!stage) return 'unknown';
    return (LIFECYCLE_STAGES as readonly string[]).includes(stage) ? LIFECYCLE_STAGE_LABELS[stage as LifecycleStage] : stage;
};

interface RunContinuityPanelProps {
    aiSystemId: string;
    /** The contract and the gate render this setting; the host re-queries them after a change. */
    onChanged?: () => void;
    /** Opens the operating envelope, where the principal ceilings are declared. */
    onOpenEnvelope?: () => void;
}

function ceilingSource(ceiling: PrincipalCeiling): string {
    if (ceiling.source === 'envelope') return 'Declared in the operating envelope';
    if (ceiling.source === 'default') return 'Default, whatever the run continuity';
    return 'No ceiling';
}

function ceilingValue(ceiling: PrincipalCeiling): string {
    return ceiling.value === null ? '—' : ceiling.value.toLocaleString();
}

export function RunContinuityPanel({ aiSystemId, onChanged, onOpenEnvelope }: RunContinuityPanelProps) {
    const { gatewayClient } = useAuth();
    const [settings, setSettings] = useState<RunContinuitySettings | null>(null);
    const [lifecycle, setLifecycle] = useState<LifecycleResponse | null>(null);
    const [draft, setDraft] = useState<RunContinuityValue | null>(null);
    const [loadError, setLoadError] = useState('');
    const [lifecycleError, setLifecycleError] = useState('');
    const [saveError, setSaveError] = useState('');
    const [notice, setNotice] = useState('');
    const [saving, setSaving] = useState(false);

    useEffect(() => {
        let cancelled = false;
        void Promise.allSettled([
            gatewayClient.fetchAISystemRunContinuity(aiSystemId),
            gatewayClient.fetchAISystemLifecycle(aiSystemId),
        ]).then(([continuity, gate]) => {
            if (cancelled) return;
            if (continuity.status === 'fulfilled') {
                setSettings(continuity.value);
                setDraft(continuity.value.declared);
                setLoadError('');
            } else {
                setSettings(null);
                setLoadError(errorMessage(continuity.reason, 'Failed to load the run continuity of this AI System'));
            }
            // The gate's verdict qualifies the setting; without it the setting
            // still shows, and the panel says the verdict could not be read.
            if (gate.status === 'fulfilled') {
                setLifecycle(gate.value);
                setLifecycleError('');
            } else {
                setLifecycle(null);
                setLifecycleError(errorMessage(gate.reason, 'Failed to load the lifecycle gate'));
            }
        });
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, aiSystemId]);

    const sourceGroup = settings?.effectiveSource?.groupId ?? null;
    const nested = sourceGroup !== null && sourceGroup !== aiSystemId;
    const { names } = useAISystemNames(nested);

    const save = async () => {
        if (!settings || draft === null || draft === settings.declared) return;
        setSaving(true);
        setSaveError('');
        setNotice('');
        try {
            const saved = await gatewayClient.putAISystemRunContinuity(aiSystemId, draft);
            setSettings(saved);
            setDraft(saved.declared);
            setNotice(
                saved.configDrifted
                    ? 'Saved. Live configuration now differs from the active contract: mint a new version and have it approved to sign this change.'
                    : 'Saved.',
            );
            onChanged?.();
            // The gate's verdict depends on the value: read it again.
            void gatewayClient.fetchAISystemLifecycle(aiSystemId).then(
                (gate) => {
                    setLifecycle(gate);
                    setLifecycleError('');
                },
                (err: unknown) => {
                    setLifecycle(null);
                    setLifecycleError(errorMessage(err, 'Failed to load the lifecycle gate'));
                },
            );
        } catch (err: unknown) {
            setSaveError(runContinuityRefusal(err));
        } finally {
            setSaving(false);
        }
    };

    if (loadError) {
        return (
            <div className="flex items-start gap-2 p-3 border border-red-200 bg-red-50 rounded" data-testid="run-continuity-error">
                <AlertTriangle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                <span className="text-sm text-red-800">{loadError}</span>
            </div>
        );
    }
    if (!settings) {
        return <p className="text-sm text-muted">Loading run continuity…</p>;
    }

    const floor: { stage: string; requirement: GateRequirement }[] = (lifecycle?.transitions ?? []).flatMap((transition) => {
        const requirement = transition.requirements.find((r) => r.key === RUN_CONTINUITY_REQUIREMENT);
        return requirement ? [{ stage: transition.to_stage, requirement }] : [];
    });
    const sourceName = sourceGroup ? (names[sourceGroup] ?? sourceGroup) : null;
    const relaxedBelowEffective =
        draft !== null && RUN_CONTINUITY_VALUES.indexOf(draft) < RUN_CONTINUITY_VALUES.indexOf(settings.effective);

    return (
        <div className="space-y-4" data-testid="run-continuity-panel">
            <div className="flex items-start gap-2">
                <h3 className="text-sm font-semibold text-default">Run continuity</h3>
                <HelpTip text="Whether a caller's steps must prove they belong to the run the gateway opened for them: by echoing the run handle the gateway returns, or through a verified delegation chain. Without that proof, a caller can split its work across runs and no run limit sees the whole of it." />
            </div>

            <section className="bg-surface border border-default rounded-lg p-4 space-y-2" data-testid="run-continuity-effective">
                <p className="text-xs text-muted">Enforced by the gateway</p>
                <p className="text-base font-medium text-default" data-testid="run-continuity-effective-value">
                    {RUN_CONTINUITY_LABELS[settings.effective]}
                </p>
                <p className="text-xs text-secondary">{RUN_CONTINUITY_HELP[settings.effective]}</p>
                <p className="text-xs text-secondary" data-testid="run-continuity-effective-source">
                    {settings.effectiveSource?.kind === 'production_default'
                        ? nested
                            ? `Set by the production default of ${sourceName}, the AI System this one is nested in.`
                            : 'Set by the production default of this AI System’s stage.'
                        : settings.effectiveSource?.kind === 'setting'
                          ? nested
                              ? `Set by the value declared for ${sourceName}, the AI System this one is nested in: a parent's value binds the systems under it.`
                              : 'Set by the value declared for this AI System.'
                          : 'No AI System on the way up asks for more.'}
                </p>
            </section>

            <section className="bg-surface border border-default rounded-lg p-4 space-y-3" data-testid="run-continuity-declared">
                <div className="flex items-start justify-between gap-4">
                    <div>
                        <p className="text-sm font-medium text-default">Declared for this AI System</p>
                        <p className="text-[11px] text-muted">
                            The strictest value wins: what you declare here can tighten what the gateway enforces, never loosen it.
                        </p>
                    </div>
                    <RoleButton needs="resourcegroup:update"
                        type="button"
                        onClick={() => void save()}
                        disabled={saving || draft === settings.declared}
                        className="flex items-center gap-2 px-3 py-1.5 text-sm border border-strong rounded-lg hover:bg-surface-hover disabled:opacity-50"
                        data-testid="run-continuity-save"
                    >
                        <Save className="w-4 h-4" />
                        Save
                    </RoleButton>
                </div>
                <fieldset className="space-y-2">
                    <legend className="sr-only">Run continuity declared for this AI System</legend>
                    {RUN_CONTINUITY_VALUES.map((value) => (
                        <label key={value} className="flex items-start gap-2 text-sm" data-testid={`run-continuity-option-${value}`}>
                            <input
                                type="radio"
                                name="run-continuity"
                                value={value}
                                checked={draft === value}
                                onChange={() => setDraft(value)}
                                className="mt-1"
                            />
                            <span>
                                <span className="font-medium text-default">{RUN_CONTINUITY_LABELS[value]}</span>
                                <span className="block text-xs text-muted">{RUN_CONTINUITY_HELP[value]}</span>
                            </span>
                        </label>
                    ))}
                </fieldset>
                {relaxedBelowEffective && (
                    <p className="text-xs text-amber-700" data-testid="run-continuity-relax-note">
                        The gateway keeps enforcing {RUN_CONTINUITY_LABELS[settings.effective].toLowerCase()}: a declared value below the stage default or a parent&apos;s value does not lower it.
                    </p>
                )}
                {saveError && (
                    <p className="text-sm text-red-700" data-testid="run-continuity-save-error">
                        {saveError}
                    </p>
                )}
                {notice && !saveError && (
                    <p className="text-sm text-muted" data-testid="run-continuity-notice">
                        {notice}
                    </p>
                )}
            </section>

            <section className="bg-surface border border-default rounded-lg p-4 space-y-2" data-testid="run-continuity-stage-default">
                <p className="text-sm font-medium text-default">Stage default</p>
                <p className="text-xs text-secondary">
                    An AI System in Active or Deprecated that has an enforced data-scope rule asks for at least{' '}
                    <strong>{RUN_CONTINUITY_LABELS.required_for_protected.toLowerCase()}</strong>, whatever is declared. In any other
                    stage, or without such a rule, the default is optional.
                </p>
                <p className="text-xs text-muted" data-testid="run-continuity-stage">
                    This AI System is {lifecycle?.current_stage ? `in ${stageLabel(lifecycle.current_stage)}` : 'in an unknown stage'}.
                </p>
            </section>

            <section className="bg-surface border border-default rounded-lg p-4 space-y-2" data-testid="run-continuity-floor">
                <p className="text-sm font-medium text-default">Promotion gate</p>
                {lifecycleError ? (
                    <p className="text-xs text-red-700" data-testid="run-continuity-floor-error">
                        {lifecycleError}
                    </p>
                ) : floor.length === 0 ? (
                    <p className="text-xs text-secondary" data-testid="run-continuity-floor-none">
                        No reachable stage asks for run continuity now. The gate asks for it before a production stage when the system
                        has an enforced data-scope rule.
                    </p>
                ) : (
                    <ul className="space-y-2">
                        {floor.map(({ stage, requirement }) => (
                            <li key={stage} className="text-xs" data-testid={`run-continuity-floor-${stage}`}>
                                <span className={requirement.satisfied ? 'text-green-700 font-medium' : 'text-red-700 font-medium'}>
                                    {requirement.satisfied ? 'Met' : 'Not met'}
                                </span>{' '}
                                <span className="text-default">for {stageLabel(stage)}:</span>{' '}
                                <span className="text-secondary">{requirement.label}</span>
                                {requirement.detail && <span className="block text-muted mt-0.5">{requirement.detail}</span>}
                            </li>
                        ))}
                    </ul>
                )}
            </section>

            <section className="bg-surface border border-default rounded-lg p-4 space-y-2" data-testid="run-continuity-protected">
                <p className="text-sm font-medium text-default">Protected actions</p>
                {settings.protectedActions.length === 0 ? (
                    <p className="text-xs text-secondary" data-testid="run-continuity-protected-none">
                        None: no enforced data-scope rule of this AI System names an action.
                    </p>
                ) : (
                    <>
                        <p className="text-[11px] text-muted">Named by the enforced data-scope rules of this AI System.</p>
                        <ul className="flex flex-wrap gap-1.5">
                            {settings.protectedActions.map((p) => (
                                <li key={p.action}>
                                    <code className="px-1.5 py-0.5 text-xs rounded bg-surface-alt border border-default font-mono">{p.action}</code>
                                </li>
                            ))}
                        </ul>
                    </>
                )}
            </section>

            <section className="bg-surface border border-default rounded-lg p-4 space-y-2" data-testid="run-continuity-ceilings">
                <div className="flex items-start justify-between gap-4">
                    <div>
                        <p className="text-sm font-medium text-default">Ceilings per principal</p>
                        <p className="text-[11px] text-muted">
                            A principal is the agent identity, API key or signed-in person a step acts as. Defaults apply whatever the run
                            continuity to the terms the operating envelope does not declare; a declared term wins, higher or lower.
                        </p>
                    </div>
                    {onOpenEnvelope && (
                        <button
                            type="button"
                            onClick={onOpenEnvelope}
                            className="shrink-0 px-2.5 py-1 text-xs border border-strong rounded-lg hover:bg-surface-hover"
                            data-testid="run-continuity-open-envelope"
                        >
                            Edit in the operating envelope
                        </button>
                    )}
                </div>
                <dl className="grid grid-cols-[minmax(200px,2fr)_1fr_2fr] gap-x-4 gap-y-1 text-xs">
                    {settings.ceilings.map((ceiling) => (
                        <div key={ceiling.term} className="contents" data-testid={`run-continuity-ceiling-${ceiling.term}`}>
                            <dt className="text-secondary">
                                {PRINCIPAL_CEILING_LABELS[ceiling.term]} <code className="font-mono text-muted">{ceiling.term}</code>
                            </dt>
                            <dd className="text-default tabular-nums">{ceilingValue(ceiling)}</dd>
                            <dd className="text-muted">{ceilingSource(ceiling)}</dd>
                        </div>
                    ))}
                </dl>
            </section>
        </div>
    );
}

export default RunContinuityPanel;
