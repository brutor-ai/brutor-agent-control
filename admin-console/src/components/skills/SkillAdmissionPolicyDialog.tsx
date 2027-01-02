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
import { useScannerTrouble } from '../../hooks/useScannerTrouble';
import { errorMessage } from '../../lib/narrow';
import { refusalCode } from '../../lib/serverRefusal';
import {
    ADMISSION_MANAGE,
    COMMANDS_ON_LOAD_HELP,
    CONTENT_RULE_HELP,
    CONTENT_RULES,
    DEFAULT_POLICY_HELP,
    DEPENDENCY_PINNING_HELP,
    NOT_RECALLED,
    ON_BAD_RESCAN,
    ON_BAD_RESCAN_HELP,
    ORIGIN_LABELS,
    POLICY_HELP,
    PREAPPROVED_SHELLS_HELP,
    REQUIRED_SCANNER_HELP,
    RESCAN_DAYS_HELP,
    SEPARATION_OF_DUTIES_HELP,
    TRUSTED_ORIGIN_HELP,
    DEPENDENCY_PINNING_MODES,
    SCANNER_IDS,
    SEVERITIES,
    SKILL_ORIGINS,
    samePolicy,
    type AdmissionPolicy,
    type AdmissionPolicyInForce,
    type ContentRule,
    type DependencyPinning,
    type OnBadRescan,
    type Severity,
    type SkillOrigin,
} from '../../lib/skillAdmission';
import { HelpTip } from '../ui/HelpTip';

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

const ON_BAD_RESCAN_LABELS: Record<OnBadRescan, string> = { alert: 'alert', switch_off: 'alert and switch the version off' };

const CONTENT_RULE_LABELS: Record<ContentRule, string> = { report: 'report', block: 'block' };

/** The two rules of the content check, each with what it is about. */
const CONTENT_CHECKS = [
    { key: 'commands_on_load', label: 'Commands run on load', help: COMMANDS_ON_LOAD_HELP },
    { key: 'preapproved_shells', label: 'Pre-approved shells', help: PREAPPROVED_SHELLS_HELP },
] as const;

const INPUT = 'min-w-0 px-2 py-1.5 text-sm border border-strong rounded bg-surface';

const SkillAdmissionPolicyDialog: React.FC<Props> = ({ onClose, canManage }) => {
    const { gatewayClient } = useGateway();
    const { byId: scannerTrouble, failure: scannerFailure } = useScannerTrouble();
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
                        What a skill version needs before it can be published.
                        {inForce && (inForce.is_default
                            ? ' The default is in force.'
                            : ` Version ${inForce.version} is in force${inForce.created_by ? `, saved by ${inForce.created_by}` : ''}.`)}
                        {' '}<HelpTip
                            title={inForce?.is_default ? 'The default policy' : 'The admission policy'}
                            text={inForce?.is_default ? `${DEFAULT_POLICY_HELP} ${POLICY_HELP}` : POLICY_HELP}
                            ariaLabel="What does the policy do?"
                            testId="policy-help"
                            className="align-middle"
                        />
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
                                {scannerFailure && <p className="text-xs text-amber-800" data-testid="policy-scanners-unknown">{scannerFailure}</p>}
                                {SKILL_ORIGINS.map((o) => (
                                    <div key={o} className="border border-default rounded-lg p-3 space-y-1.5" data-testid={`policy-origin-${o}`}>
                                        <p className="text-sm font-medium text-default">{ORIGIN_LABELS[o]}</p>
                                        <div className="flex flex-wrap items-center gap-4 text-xs">
                                            {SCANNER_IDS.map((s) => (
                                                <span key={s} className="flex min-w-0 max-w-full items-center gap-1.5">
                                                    <label className="flex min-w-0 max-w-full items-center gap-1.5">
                                                        <input
                                                            type="checkbox"
                                                            disabled={readOnly}
                                                            checked={draft.origins[o].required_scanners.includes(s)}
                                                            onChange={(e) => setOrigin(o, { required_scanners: toggle(draft.origins[o].required_scanners, s, e.target.checked) })}
                                                            data-testid={`policy-${o}-scanner-${s}`}
                                                        />
                                                        Require {s}
                                                    </label>
                                                    <HelpTip title={`Require ${s}`} text={REQUIRED_SCANNER_HELP} ariaLabel={`What does requiring ${s} mean?`} testId={`policy-${o}-scanner-${s}-help`} />
                                                </span>
                                            ))}
                                            <span className="flex min-w-0 max-w-full items-center gap-1.5">
                                                <label className="flex min-w-0 max-w-full items-center gap-1.5">
                                                    <input
                                                        type="checkbox"
                                                        disabled={readOnly}
                                                        checked={draft.origins[o].separation_of_duties}
                                                        onChange={(e) => setOrigin(o, { separation_of_duties: e.target.checked })}
                                                        data-testid={`policy-${o}-sod`}
                                                    />
                                                    Author is not the publisher
                                                </label>
                                                <HelpTip title="Author is not the publisher" text={SEPARATION_OF_DUTIES_HELP} ariaLabel="Who is an author?" testId={`policy-${o}-sod-help`} />
                                            </span>
                                            <span className="flex min-w-0 max-w-full items-center gap-1.5">
                                                <label className="flex min-w-0 max-w-full items-center gap-1.5">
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
                                                <HelpTip title="Dependencies" text={DEPENDENCY_PINNING_HELP} ariaLabel="What does the dependency check do?" testId={`policy-${o}-pinning-help`} />
                                            </span>
                                            {CONTENT_CHECKS.map(({ key, label, help }) => (
                                                <span key={key} className="flex min-w-0 max-w-full items-center gap-1.5">
                                                    <label className="flex min-w-0 max-w-full items-center gap-1.5">
                                                        {label}
                                                        <select
                                                            disabled={readOnly}
                                                            value={draft.origins[o][key]}
                                                            onChange={(e) => setOrigin(o, { [key]: e.target.value as ContentRule })}
                                                            className={INPUT}
                                                            aria-label={`${label} for ${ORIGIN_LABELS[o]}`}
                                                            data-testid={`policy-${o}-${key}`}
                                                        >
                                                            {CONTENT_RULES.map((m) => <option key={m} value={m}>{CONTENT_RULE_LABELS[m]}</option>)}
                                                        </select>
                                                    </label>
                                                    <HelpTip title={label} text={`${help} ${CONTENT_RULE_HELP}`} ariaLabel={`What are ${label.toLowerCase()}?`} testId={`policy-${o}-${key}-help`} />
                                                </span>
                                            ))}
                                            <span className="flex min-w-0 max-w-full items-center gap-1.5">
                                                <label className="flex min-w-0 max-w-full items-center gap-1.5">
                                                    <input
                                                        type="checkbox"
                                                        disabled={readOnly}
                                                        checked={draft.trusted_origins.includes(o)}
                                                        onChange={(e) => setDraft({ ...draft, trusted_origins: toggle(draft.trusted_origins, o, e.target.checked) })}
                                                        data-testid={`policy-${o}-trusted`}
                                                    />
                                                    Trusted origin
                                                </label>
                                                <HelpTip title="Trusted origin" text={TRUSTED_ORIGIN_HELP} ariaLabel="What is a trusted origin?" testId={`policy-${o}-trusted-help`} />
                                            </span>
                                        </div>
                                        {draft.origins[o].required_scanners.map((s) => scannerTrouble[s] && (
                                            <p key={s} className="text-xs text-amber-800" data-testid={`policy-${o}-scanner-${s}-trouble`}>
                                                <span className="font-mono">{s}</span> cannot scan here. {scannerTrouble[s].detail}
                                            </p>
                                        ))}
                                    </div>
                                ))}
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

                            <section className="space-y-2" data-testid="policy-rescan">
                                <h3 className="text-sm font-semibold text-default">Published versions are scanned again</h3>
                                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                                    <div className="text-xs text-secondary space-y-1">
                                        <span className="flex min-w-0 max-w-full items-center gap-1.5">
                                            <label htmlFor="policy-rescan-days" className="font-medium text-default">Scan again after (days)</label>
                                            <HelpTip title="Scan again after" text={RESCAN_DAYS_HELP} ariaLabel="When is a version scanned again?" testId="policy-rescan-days-help" />
                                        </span>
                                        <input
                                            id="policy-rescan-days"
                                            type="number"
                                            min={0}
                                            max={365}
                                            disabled={readOnly}
                                            value={draft.rescan_days}
                                            onChange={(e) => setDraft({ ...draft, rescan_days: Number(e.target.value) })}
                                            className={`${INPUT} w-full`}
                                            data-testid="policy-rescan-days"
                                        />
                                        {draft.rescan_days === 0
                                            ? <span className="block text-amber-800" data-testid="policy-rescan-off">Off: a published version is scanned again only when somebody asks.</span>
                                            : draft.rescan_days > draft.max_evidence_age_days
                                                ? <span className="block text-amber-800" data-testid="policy-rescan-late">Later than the evidence is fresh: a version is not distributed between the two.</span>
                                                : <span className="block text-muted">0 turns it off.</span>}
                                    </div>
                                    <div className="text-xs text-secondary space-y-1">
                                        <span className="flex min-w-0 max-w-full items-center gap-1.5">
                                            <label htmlFor="policy-on-bad-rescan" className="font-medium text-default">When a new scan has findings that block</label>
                                            <HelpTip title="When a new scan has findings that block" text={ON_BAD_RESCAN_HELP} ariaLabel="What happens then?" testId="policy-on-bad-rescan-help" />
                                        </span>
                                        <select
                                            id="policy-on-bad-rescan"
                                            disabled={readOnly}
                                            value={draft.on_bad_rescan}
                                            onChange={(e) => setDraft({ ...draft, on_bad_rescan: e.target.value as OnBadRescan })}
                                            className={`${INPUT} w-full`}
                                            data-testid="policy-on-bad-rescan"
                                        >
                                            {ON_BAD_RESCAN.map((v) => <option key={v} value={v}>{ON_BAD_RESCAN_LABELS[v]}</option>)}
                                        </select>
                                        <span className="block text-muted">{NOT_RECALLED}</span>
                                    </div>
                                </div>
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
