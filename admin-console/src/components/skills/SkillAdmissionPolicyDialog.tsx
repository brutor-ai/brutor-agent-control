/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The tenant's Agent Skill admission policy: what a version needs before it
 * can be published. Anyone who reads skills sees it; changing it needs
 * `agent_skill:admission:manage`. Each save is the next version of the whole
 * policy and names the version it replaces, so two administrators never
 * overwrite each other unseen.
 */

import React, { useEffect, useState } from 'react';
import { Loader2, X } from 'lucide-react';
import toast from 'react-hot-toast';
import { useGateway } from '../../hooks/useGateway';
import { errorMessage } from '../../lib/narrow';
import { refusalCode } from '../../lib/serverRefusal';
import {
    ADMISSION_MANAGE,
    ORIGIN_LABELS,
    DEPENDENCY_PINNING_MODES,
    SCANNER_IDS,
    SEVERITIES,
    SKILL_ORIGINS,
    samePolicy,
    type AdmissionPolicy,
    type AdmissionPolicyInForce,
    type DependencyPinning,
    type Severity,
    type SkillOrigin,
} from '../../lib/skillAdmission';

interface Props {
    onClose: () => void;
    /** The caller holds agent_skill:admission:manage. */
    canManage: boolean;
}

const PINNING_LABELS: Record<DependencyPinning, string> = {
    off: 'not checked',
    pinned: 'every one pinned or locked',
    pinned_and_hashed: 'pinned or locked, and hashed',
};

const INPUT = 'px-2 py-1.5 text-sm border border-strong rounded bg-surface';

const SkillAdmissionPolicyDialog: React.FC<Props> = ({ onClose, canManage }) => {
    const { gatewayClient } = useGateway();
    const [inForce, setInForce] = useState<AdmissionPolicyInForce | null>(null);
    const [draft, setDraft] = useState<AdmissionPolicy | null>(null);
    const [reason, setReason] = useState('');
    const [error, setError] = useState('');
    const [saving, setSaving] = useState(false);
    const [history, setHistory] = useState<AdmissionPolicyInForce[]>([]);

    const [attempt, setAttempt] = useState(0);

    useEffect(() => {
        let cancelled = false;
        Promise.all([gatewayClient.getSkillAdmissionPolicy(), gatewayClient.listSkillAdmissionPolicyVersions()]).then(
            ([p, v]) => {
                if (cancelled) return;
                setInForce(p);
                setDraft(structuredClone(p.policy));
                setHistory(v);
            },
            (e: unknown) => {
                if (!cancelled) setError(errorMessage(e, 'Failed to load the admission policy'));
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, attempt]);

    const save = async () => {
        if (!inForce || !draft) return;
        setSaving(true);
        setError('');
        try {
            const saved = await gatewayClient.putSkillAdmissionPolicy({
                expected_version: inForce.version,
                policy: draft,
                ...(reason.trim() ? { reason: reason.trim() } : {}),
            });
            toast.success(`Admission policy saved as version ${saved.version}`);
            setReason('');
            setAttempt((a) => a + 1);
        } catch (e) {
            if (refusalCode(e) === 'policy_changed') {
                setAttempt((a) => a + 1);
                setError('Another administrator changed the policy meanwhile. It was reloaded: review it and save again.');
            } else {
                setError(errorMessage(e, 'Failed to save the admission policy'));
            }
        } finally {
            setSaving(false);
        }
    };

    const setOrigin = (o: SkillOrigin, patch: Partial<AdmissionPolicy['origins'][SkillOrigin]>) =>
        setDraft((d) => (d ? { ...d, origins: { ...d.origins, [o]: { ...d.origins[o], ...patch } } } : d));

    const toggle = <T extends string>(list: readonly T[], v: T, on: boolean): T[] =>
        on ? [...list.filter((x) => x !== v), v] : list.filter((x) => x !== v);

    const dirty = inForce && draft ? !samePolicy(inForce.policy, draft) : false;
    const readOnly = !canManage;

    return (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-4" role="dialog" aria-label="Skill admission policy">
            <div className="bg-surface rounded-xl shadow-xl w-full max-w-3xl max-h-[90vh] flex flex-col" data-testid="admission-policy">
                <div className="flex items-center justify-between px-6 py-4 border-b border-default">
                    <h2 className="text-lg font-semibold text-default">Skill admission policy</h2>
                    <button onClick={onClose} aria-label="Close" className="p-1 text-muted hover:text-default"><X className="w-5 h-5" /></button>
                </div>
                <div className="px-6 py-4 space-y-5 overflow-y-auto">
                    <p className="text-sm text-secondary">
                        What a skill version needs before it can be published. Evidence and exceptions bind to the version&apos;s exact content hash.
                        {inForce && (inForce.is_default
                            ? ' The default is in force (nothing stored): imported skills need a clean scan and a publisher who is not an author; skills written in the console need neither.'
                            : ` Version ${inForce.version} is in force${inForce.created_by ? `, saved by ${inForce.created_by}` : ''}.`)}
                    </p>
                    {readOnly && (
                        <p className="text-xs text-secondary" data-testid="policy-read-only">Changing the policy needs {ADMISSION_MANAGE}.</p>
                    )}
                    {error && <p className="text-sm text-red-700" data-testid="policy-error">{error}</p>}
                    {!draft && !error && <Loader2 className="w-5 h-5 text-primary-600 animate-spin" />}
                    {draft && (
                        <>
                            <section className="space-y-2">
                                <h3 className="text-sm font-semibold text-default">Per origin</h3>
                                <p className="text-xs text-muted">
                                    A required scanner needs a clean (or below-threshold) result that is fresh for the exact content; a scan that is missing, failed,
                                    timed out or partial blocks. Separation of duties: the publisher must be none of the version&apos;s authors (who created it, last changed it or
                                    one of its files, or imported or synchronised it). It is on by default for skills that were not written in the console, and no exception waives it.
                                    Dependencies: the skill runner never installs a skill&apos;s dependencies, so a declared dependency is inventory, not something Brutor fetches; the
                                    check is off by default. Turn it on when the skills are also installed elsewhere (an agent that runs pip install): it then needs a complete
                                    inventory with every dependency pinned (or locked), or also hashed. No exception waives it.
                                </p>
                                {SKILL_ORIGINS.map((o) => (
                                    <div key={o} className="border border-default rounded-lg p-3 space-y-1.5" data-testid={`policy-origin-${o}`}>
                                        <p className="text-sm font-medium text-default">{ORIGIN_LABELS[o]}</p>
                                        <div className="flex flex-wrap items-center gap-4 text-xs">
                                            {SCANNER_IDS.map((s) => (
                                                <label key={s} className="flex items-center gap-1.5">
                                                    <input
                                                        type="checkbox"
                                                        disabled={readOnly}
                                                        checked={draft.origins[o].required_scanners.includes(s)}
                                                        onChange={(e) => setOrigin(o, { required_scanners: toggle(draft.origins[o].required_scanners, s, e.target.checked) })}
                                                        data-testid={`policy-${o}-scanner-${s}`}
                                                    />
                                                    Require {s}
                                                </label>
                                            ))}
                                            <label className="flex items-center gap-1.5">
                                                <input
                                                    type="checkbox"
                                                    disabled={readOnly}
                                                    checked={draft.origins[o].separation_of_duties}
                                                    onChange={(e) => setOrigin(o, { separation_of_duties: e.target.checked })}
                                                    data-testid={`policy-${o}-sod`}
                                                />
                                                Author is not the publisher
                                            </label>
                                            <label className="flex items-center gap-1.5">
                                                Dependencies
                                                <select
                                                    disabled={readOnly}
                                                    value={draft.origins[o].dependency_pinning ?? 'off'}
                                                    onChange={(e) => setOrigin(o, { dependency_pinning: e.target.value as DependencyPinning })}
                                                    className={INPUT}
                                                    aria-label={`Dependency pinning for ${ORIGIN_LABELS[o]}`}
                                                    data-testid={`policy-${o}-pinning`}
                                                >
                                                    {DEPENDENCY_PINNING_MODES.map((m) => <option key={m} value={m}>{PINNING_LABELS[m]}</option>)}
                                                </select>
                                            </label>
                                            <label className="flex items-center gap-1.5">
                                                <input
                                                    type="checkbox"
                                                    disabled={readOnly}
                                                    checked={draft.trusted_origins.includes(o)}
                                                    onChange={(e) => setDraft({ ...draft, trusted_origins: toggle(draft.trusted_origins, o, e.target.checked) })}
                                                    data-testid={`policy-${o}-trusted`}
                                                />
                                                Trusted origin
                                            </label>
                                        </div>
                                    </div>
                                ))}
                                <p className="text-xs text-muted">A version of an origin that is not trusted is never published.</p>
                            </section>

                            <section className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                                <label className="text-xs text-secondary space-y-1">
                                    <span className="block font-medium text-default">Severity threshold</span>
                                    <select
                                        disabled={readOnly}
                                        value={draft.block_severity}
                                        onChange={(e) => setDraft({ ...draft, block_severity: e.target.value as Severity })}
                                        className={`${INPUT} w-full`}
                                        data-testid="policy-block-severity"
                                    >
                                        {SEVERITIES.map((s) => <option key={s} value={s}>{s} and above</option>)}
                                    </select>
                                    <span className="block text-muted">Findings at or above this block publication unless an exception accepts them.</span>
                                </label>
                                <label className="text-xs text-secondary space-y-1">
                                    <span className="block font-medium text-default">Evidence freshness (days)</span>
                                    <input
                                        type="number"
                                        min={1}
                                        max={365}
                                        disabled={readOnly}
                                        value={draft.max_evidence_age_days}
                                        onChange={(e) => setDraft({ ...draft, max_evidence_age_days: Number(e.target.value) })}
                                        className={`${INPUT} w-full`}
                                        data-testid="policy-evidence-age"
                                    />
                                    <span className="block text-muted">A scan older than this is out of date: scan again.</span>
                                </label>
                                <label className="text-xs text-secondary space-y-1">
                                    <span className="block font-medium text-default">Longest exception (days)</span>
                                    <input
                                        type="number"
                                        min={1}
                                        max={365}
                                        disabled={readOnly}
                                        value={draft.max_exception_days}
                                        onChange={(e) => setDraft({ ...draft, max_exception_days: Number(e.target.value) })}
                                        className={`${INPUT} w-full`}
                                        data-testid="policy-exception-days"
                                    />
                                    <span className="block text-muted">Exceptions bind to one content hash and expire within this many days.</span>
                                </label>
                            </section>

                            {canManage && (
                                <label className="block text-xs text-secondary space-y-1">
                                    <span className="block font-medium text-default">Reason for the change (optional, audited)</span>
                                    <input value={reason} onChange={(e) => setReason(e.target.value)} className={`${INPUT} w-full`} data-testid="policy-reason" />
                                </label>
                            )}

                            {history.length > 0 && (
                                <details className="text-xs text-secondary" data-testid="policy-history">
                                    <summary className="cursor-pointer font-medium text-default">Versions ({history.length})</summary>
                                    <ul className="mt-1 space-y-0.5">
                                        {history.map((h) => (
                                            <li key={h.version}>
                                                v{h.version}{h.is_default ? ' (default)' : ''} {h.created_at ? new Date(h.created_at).toLocaleString() : ''} {h.created_by ? `by ${h.created_by}` : ''}{h.reason ? `: ${h.reason}` : ''}
                                            </li>
                                        ))}
                                    </ul>
                                </details>
                            )}
                        </>
                    )}
                </div>
                <div className="flex justify-end gap-2 px-6 py-4 border-t border-default bg-surface-alt rounded-b-xl">
                    <button onClick={onClose} className="px-4 py-2 text-sm text-secondary bg-surface border border-strong rounded-lg">Close</button>
                    {canManage && (
                        <button
                            onClick={() => void save()}
                            disabled={!dirty || saving}
                            className="px-4 py-2 text-sm font-medium text-white bg-primary-600 rounded-lg disabled:opacity-50"
                            data-testid="policy-save"
                        >
                            {saving ? 'Saving...' : 'Save policy'}
                        </button>
                    )}
                </div>
            </div>
        </div>
    );
};

export default SkillAdmissionPolicyDialog;
