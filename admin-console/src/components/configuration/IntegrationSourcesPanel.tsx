/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings → Integrations → Sources: each partner and the trust policy of
 * its findings.
 *
 * A source is created by the first credential that names it, with the
 * narrow default: its findings are at most `warning` and never affect
 * health. Its card shows the policy (the highest severity, whether findings
 * affect health, the kinds it may post, its four limits, the automatic
 * suspension) and what it did in the last 24 hours. A change is sent member
 * by member; each widening (critical findings, findings that affect health)
 * is confirmed with its consequence stated, and the Control Plane audits it
 * with the values before and after.
 */

import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, Globe, Loader2, Save } from 'lucide-react';

import { useAuth } from '../../hooks/useAuth';
import { asyncHandler, runBackground } from '../../lib/asyncSafe';
import { errorMessage } from '../../lib/narrow';
import {
    FINDING_KINDS,
    FINDING_KIND_LABELS,
    INTEGRATION_CREDENTIALS_MANAGE,
    SEVERITIES,
    SOURCE_LIMITS,
    SOURCE_LIMIT_NAMES,
    integrationRefusal,
    sourceChangeOf,
    sourceChangeProblems,
    sourceDraftOf,
    sourceWidenings,
    type IntegrationSource,
    type SourceDraft,
} from '../../lib/integrations';
import ConfirmationDialog from '../common/ConfirmationDialog';

const SourceCard: React.FC<{ source: IntegrationSource; canManage: boolean; onSaved: (source: IntegrationSource) => void }> = ({ source, canManage, onSaved }) => {
    const { gatewayClient } = useAuth();
    const [draft, setDraft] = useState<SourceDraft>(() => sourceDraftOf(source));
    // A saved or re-read source starts the form again (state adjusted while rendering, not in an effect).
    const [shown, setShown] = useState(source);
    if (shown !== source) {
        setShown(source);
        setDraft(sourceDraftOf(source));
    }
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [notice, setNotice] = useState<string | null>(null);
    const [widenings, setWidenings] = useState<string[] | null>(null);

    const change = sourceChangeOf(source, draft);
    const problems = sourceChangeProblems(change);
    const changed = Object.keys(change).length > 0;
    const id = `source-${source.source_name}`;

    const send = async () => {
        setWidenings(null);
        setSaving(true);
        setError(null);
        setNotice(null);
        try {
            const saved = await gatewayClient.updateIntegrationSource(source.source_name, change);
            onSaved(saved);
            setNotice('Policy saved.');
        } catch (err) {
            setError(integrationRefusal(err)?.text ?? errorMessage(err, 'The policy was not saved'));
        } finally {
            setSaving(false);
        }
    };

    const save = async () => {
        const widen = sourceWidenings(source, change);
        if (widen.length > 0) {
            setWidenings(widen);
            return;
        }
        await send();
    };

    const edit = (next: Partial<SourceDraft>) => {
        setDraft((d) => ({ ...d, ...next }));
        setNotice(null);
        setError(null);
    };

    return (
        <div className="border border-default rounded-lg p-4 space-y-3 bg-surface" data-testid={id}>
            <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                    <Globe className="w-4 h-4 text-primary-600" />
                    <h4 className="text-sm font-semibold text-default">{source.display_name ?? source.source_name}</h4>
                    <code className="text-xs text-muted">external:{source.source_name}</code>
                </div>
                <p className="text-xs text-muted" data-testid={`${id}-counts`}>
                    {source.credentials} active {source.credentials === 1 ? 'credential' : 'credentials'} · {source.open_items} open items · last 24 h:{' '}
                    {source.findings_last_24h} new findings, {source.rate_limited_last_24h} rate-limited requests
                </p>
            </div>

            {error && (
                <p className="text-sm text-red-700 flex items-start gap-1" data-testid={`${id}-error`}>
                    <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" /> {error}
                </p>
            )}
            {notice && <p className="text-sm text-green-700">{notice}</p>}

            <fieldset disabled={!canManage || saving} className="grid grid-cols-1 md:grid-cols-2 gap-3 text-sm">
                <label className="space-y-1">
                    <span className="block text-xs font-medium text-secondary">Display name</span>
                    <input
                        value={draft.display_name}
                        onChange={(e) => edit({ display_name: e.target.value })}
                        maxLength={255}
                        placeholder={source.source_name}
                        className="w-full px-2 py-1 border border-strong rounded"
                    />
                </label>
                <label className="space-y-1">
                    <span className="block text-xs font-medium text-secondary">Highest severity of its findings</span>
                    <select
                        aria-label={`Highest severity of ${source.source_name}`}
                        value={draft.max_severity}
                        onChange={(e) => {
                            const severity = SEVERITIES.find((s) => s === e.target.value);
                            if (severity) edit({ max_severity: severity });
                        }}
                        className="px-2 py-1 border border-strong rounded"
                    >
                        {SEVERITIES.map((s) => (
                            <option key={s} value={s}>
                                {s}
                            </option>
                        ))}
                    </select>
                    <span className="block text-xs text-muted">A finding posted higher is capped to this.</span>
                </label>
                <label className="flex items-start gap-2">
                    <input type="checkbox" className="mt-1" checked={draft.affects_health} onChange={(e) => edit({ affects_health: e.target.checked })} aria-label={`Findings of ${source.source_name} affect health`} />
                    <span>
                        <span className="block text-secondary">Findings affect health</span>
                        <span className="block text-xs text-muted">
                            Off: its items are shown and notified, and never counted in health or review debt. A change re-stamps its open items at once.
                        </span>
                    </span>
                </label>
                <label className="flex items-start gap-2">
                    <input type="checkbox" className="mt-1" checked={draft.suspend_on_abuse} onChange={(e) => edit({ suspend_on_abuse: e.target.checked })} aria-label={`Suspend credentials of ${source.source_name} on abuse`} />
                    <span>
                        <span className="block text-secondary">Suspend a credential automatically on abuse</span>
                        <span className="block text-xs text-muted">
                            Too many requests over its limits, or too many rejected requests, suspend that credential until an administrator reinstates it.
                        </span>
                    </span>
                </label>
                <div className="md:col-span-2 space-y-1">
                    <span className="block text-xs font-medium text-secondary">Kinds of finding it may post</span>
                    <div className="flex flex-wrap gap-3" role="group" aria-label={`Kinds of finding ${source.source_name} may post`}>
                        {FINDING_KINDS.map((kind) => (
                            <label key={kind} className="flex items-center gap-1 text-secondary">
                                <input
                                    type="checkbox"
                                    checked={draft.allowed_kinds.includes(kind)}
                                    onChange={(e) =>
                                        edit({ allowed_kinds: e.target.checked ? [...draft.allowed_kinds, kind] : draft.allowed_kinds.filter((k) => k !== kind) })
                                    }
                                />
                                {FINDING_KIND_LABELS[kind]}
                            </label>
                        ))}
                    </div>
                    {problems.allowed_kinds && <p className="text-xs text-red-700">{problems.allowed_kinds}</p>}
                </div>
                {SOURCE_LIMIT_NAMES.map((limit) => (
                    <label key={limit} className="space-y-1">
                        <span className="block text-xs font-medium text-secondary">{SOURCE_LIMITS[limit].label}</span>
                        <input
                            type="number"
                            min={SOURCE_LIMITS[limit].min}
                            max={SOURCE_LIMITS[limit].max}
                            value={draft.limits[limit]}
                            onChange={(e) => edit({ limits: { ...draft.limits, [limit]: e.target.value } })}
                            className="w-32 px-2 py-1 border border-strong rounded"
                            aria-label={`${SOURCE_LIMITS[limit].label} of ${source.source_name}`}
                        />
                        {problems[limit] && <span className="block text-xs text-red-700">{problems[limit]}</span>}
                    </label>
                ))}
            </fieldset>

            {canManage && (
                <div className="flex items-center gap-2">
                    <button
                        type="button"
                        disabled={!changed || saving || Object.keys(problems).length > 0}
                        onClick={asyncHandler(save, 'save source policy')}
                        className="px-3 py-1.5 text-sm bg-primary-600 hover:bg-primary-700 text-white rounded-lg disabled:opacity-50 flex items-center gap-1.5"
                    >
                        {saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
                        Save policy
                    </button>
                    {changed && (
                        <button type="button" onClick={() => setDraft(sourceDraftOf(source))} className="px-3 py-1.5 text-sm border border-strong rounded-lg text-secondary">
                            Discard changes
                        </button>
                    )}
                </div>
            )}

            {widenings && (
                <ConfirmationDialog
                    title={`Widen what ${source.source_name} can do?`}
                    message={widenings.join('\n\n')}
                    note="The change is recorded in the admin audit trail with the values before and after."
                    variant="warning"
                    confirmLabel="Widen the policy"
                    onConfirm={() => runBackground(send(), 'save source policy')}
                    onCancel={() => setWidenings(null)}
                />
            )}
        </div>
    );
};

interface Props {
    /** Changes when a credential was created: a new source may exist. */
    refreshKey?: number;
}

const IntegrationSourcesPanel: React.FC<Props> = ({ refreshKey = 0 }) => {
    const { gatewayClient, hasPermission } = useAuth();
    const canManage = hasPermission(INTEGRATION_CREDENTIALS_MANAGE);
    const [sources, setSources] = useState<IntegrationSource[] | null>(null);
    const [error, setError] = useState<string | null>(null);

    const load = useCallback(
        () =>
            gatewayClient.listIntegrationSources().then(
                (list) => {
                    setSources(list);
                    setError(null);
                },
                (err: unknown) => setError(errorMessage(err, 'The integration sources could not be read')),
            ),
        [gatewayClient],
    );

    useEffect(() => {
        runBackground(load(), 'integration sources');
    }, [load, refreshKey]);

    return (
        <section className="space-y-3" data-testid="integration-sources">
            <div>
                <h3 className="text-lg font-semibold text-default">Sources</h3>
                <p className="text-sm text-secondary">
                    Each partner that posts findings, and how far its findings are trusted. Findings are reported by the partner and not
                    verified by Brutor; they never change enforcement.
                </p>
            </div>
            {error && <p className="text-sm text-red-700">{error}</p>}
            {sources && sources.length === 0 && (
                <p className="text-sm text-muted" data-testid="integration-sources-empty">
                    No partner yet. A source is created by its first credential, with findings at most warning and no effect on health.
                </p>
            )}
            {sources?.map((source) => (
                <SourceCard
                    key={source.source_name}
                    source={source}
                    canManage={canManage}
                    onSaved={(saved) => setSources((list) => (list ?? []).map((s) => (s.source_name === saved.source_name ? saved : s)))}
                />
            ))}
        </section>
    );
};

export default IntegrationSourcesPanel;
