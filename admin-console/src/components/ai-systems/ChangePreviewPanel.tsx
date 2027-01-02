/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Preview a change.
 *
 * A saved configuration change is live at the gateway at once. This panel
 * answers, before anything is saved, which recorded tasks a change would
 * block: the administrator drafts the change as a list of operations, the
 * Control Plane builds a draft contract from the current configuration plus
 * the change (nothing is written), and a replay of the suite re-decides
 * every recorded step under the configuration now and under the draft. The
 * comparison is draft against base, so what the configuration already
 * decides differently from the recorded runs is not blamed on the change.
 *
 * A preview is never a contract version: it is not approved, promoted or
 * read by the gateway's live decisions. Applying the change is a separate,
 * deliberate step, refused unless the configuration still is what the
 * preview was built on.
 */

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertTriangle, Eye, Loader2, Play, Plus, Trash2, X } from 'lucide-react';

import { HelpTip } from '../ui/HelpTip';
import { useGateway } from '../../hooks/useGateway';
import type {
    CaseChange,
    CaseChangeKind,
    ChangeOp,
    ChangeOpKind,
    ChangeOptions,
    ChangePreview,
} from '../../lib/aiSystemTypes';
import { CHANGE_LABELS, CHANGE_ORDER, OP_LABELS, describeOp } from '../../lib/changePreview';
import { errorMessage } from '../../lib/narrow';
import { useKeyedLoad } from '../../hooks/useKeyedLoad';
import { RoleButton } from '../common/RoleButton';

interface ChangePreviewPanelProps {
    aiSystemId: string;
    /** Poll interval while a preview's replay is running (tests shorten it). */
    pollMs?: number;
}

const POLL_MS = 4000;
const POLL_TIMEOUT_MS = 5 * 60 * 1000;

export function ChangePreviewPanel({ aiSystemId, pollMs = POLL_MS }: ChangePreviewPanelProps) {
    const {
        getChangeOptions,
        createChangePreview,
        listChangePreviews,
        getChangePreview,
        replayChangePreview,
        applyChangePreview,
        discardChangePreview,
    } = useGateway();

    const [open, setOpen] = useState(false);
    const [draft, setDraft] = useState<ChangeOp[]>([]);
    const [note, setNote] = useState('');
    const [selected, setSelected] = useState<ChangePreview | null>(null);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [polling, setPolling] = useState(false);
    const [confirmApply, setConfirmApply] = useState(false);
    const pollUntil = useRef(0);

    const listLoader = useCallback(async () => (await listChangePreviews(aiSystemId)).previews, [aiSystemId, listChangePreviews]);
    const {
        data: listed,
        error: listError,
        reload: loadList,
    } = useKeyedLoad(`change-previews:${aiSystemId}`, listLoader, 'Failed to load change previews');
    const previews = listed ?? [];

    // What a change can name, read once the form is opened.
    const optionsLoader = useCallback(
        async () => (open ? getChangeOptions(aiSystemId) : null),
        [open, aiSystemId, getChangeOptions]
    );
    const { data: options, error: optionsError } = useKeyedLoad(
        `change-options:${aiSystemId}:${open ? 'open' : 'closed'}`,
        optionsLoader,
        'Failed to load what a change can name'
    );

    const reloadSelected = useCallback(
        async (id: string) => {
            const p = await getChangePreview(aiSystemId, id);
            setSelected(p);
            return p;
        },
        [aiSystemId, getChangePreview]
    );

    useEffect(() => {
        if (!polling || !selected) return;
        const id = selected.id;
        const timer = setInterval(() => {
            if (Date.now() > pollUntil.current) {
                setPolling(false);
                return;
            }
            void reloadSelected(id)
                .then((p) => {
                    if (p.replay?.finished) setPolling(false);
                })
                .catch((err: unknown) => {
                    setError(errorMessage(err, 'Failed to read the preview'));
                    setPolling(false);
                });
        }, pollMs);
        return () => clearInterval(timer);
    }, [polling, selected, reloadSelected, pollMs]);

    const act = async (what: string, fn: () => Promise<void>) => {
        setBusy(true);
        setError('');
        try {
            await fn();
        } catch (err: unknown) {
            setError(errorMessage(err, what));
        } finally {
            setBusy(false);
        }
    };

    const onBuild = () =>
        act('Failed to build the preview', async () => {
            const p = await createChangePreview(aiSystemId, draft, note.trim() || undefined);
            setSelected(p);
            setDraft([]);
            setNote('');
            setOpen(false);
            loadList();
        });

    const onReplay = () =>
        act('Failed to request the replay', async () => {
            if (!selected) return;
            await replayChangePreview(aiSystemId, selected.id);
            pollUntil.current = Date.now() + POLL_TIMEOUT_MS;
            await reloadSelected(selected.id);
            setPolling(true);
        });

    const onApply = () =>
        act('Failed to apply the change', async () => {
            if (!selected) return;
            setSelected(await applyChangePreview(aiSystemId, selected.id));
            setConfirmApply(false);
            loadList();
        });

    const onDiscard = () =>
        act('Failed to discard the preview', async () => {
            if (!selected) return;
            await discardChangePreview(aiSystemId, selected.id);
            setSelected(null);
            loadList();
        });

    return (
        <div className="space-y-4" data-testid="change-preview-panel">
            <div className="flex items-start justify-between gap-4">
                <div className="flex items-start gap-2">
                    <h3 className="text-sm font-semibold text-default">Preview a change</h3>
                    <HelpTip
                        text={
                            'Draft a configuration change without saving it, and replay the suite ' +
                            'against it: which recorded tasks would the change block? The draft is ' +
                            'never live, never a contract version and never promotable. Applying ' +
                            'it is a separate step.'
                        }
                    />
                </div>
                <button
                    type="button"
                    onClick={() => setOpen((v) => !v)}
                    data-testid="toggle-preview-form"
                    className="flex items-center gap-2 px-3 py-1.5 text-sm border border-strong rounded-lg hover:bg-surface-hover"
                >
                    <Eye className="w-4 h-4" />
                    Preview change
                </button>
            </div>

            {(error || listError || optionsError) && (
                <div className="flex items-start gap-2 p-3 border border-red-200 bg-red-50 rounded">
                    <AlertTriangle className="w-4 h-4 text-red-600 shrink-0 mt-0.5" />
                    <span className="text-sm text-red-800" data-testid="preview-error">
                        {error || listError || optionsError}
                    </span>
                </div>
            )}

            {open && (
                <DraftForm
                    options={options}
                    draft={draft}
                    note={note}
                    busy={busy}
                    onAdd={(op) => setDraft((d) => [...d, op])}
                    onRemove={(i) => setDraft((d) => d.filter((_, j) => j !== i))}
                    onNote={setNote}
                    onBuild={() => void onBuild()}
                />
            )}

            {previews.length > 0 && (
                <ul className="divide-y divide-default border border-default rounded-lg" data-testid="preview-list">
                    {previews.map((p) => (
                        <li key={p.id} className="flex items-center gap-3 px-3 py-1.5 text-sm">
                            <button
                                type="button"
                                className="text-left flex-1 min-w-0 truncate text-default hover:underline"
                                onClick={() => void reloadSelected(p.id)}
                                data-testid={`open-preview-${p.id}`}
                            >
                                {p.note || `${p.changes.length} change${p.changes.length === 1 ? '' : 's'}`}
                            </button>
                            <span className="text-xs text-muted">{p.status}</span>
                        </li>
                    ))}
                </ul>
            )}

            {selected && (
                <PreviewDetail
                    preview={selected}
                    options={options}
                    busy={busy}
                    polling={polling}
                    confirmApply={confirmApply}
                    onReplay={() => void onReplay()}
                    onAskApply={() => setConfirmApply(true)}
                    onCancelApply={() => setConfirmApply(false)}
                    onApply={() => void onApply()}
                    onDiscard={() => void onDiscard()}
                    onClose={() => setSelected(null)}
                />
            )}
        </div>
    );
}

/** The form an administrator drafts a change in, one operation at a time. */
function DraftForm({
    options,
    draft,
    note,
    busy,
    onAdd,
    onRemove,
    onNote,
    onBuild,
}: {
    options: ChangeOptions | null;
    draft: ChangeOp[];
    note: string;
    busy: boolean;
    onAdd: (op: ChangeOp) => void;
    onRemove: (index: number) => void;
    onNote: (note: string) => void;
    onBuild: () => void;
}) {
    const [kind, setKind] = useState<ChangeOpKind>('set_autonomy_level');
    const [id, setId] = useState('');
    const [level, setLevel] = useState('');
    const [denyByDefault, setDenyByDefault] = useState(true);
    const [actionType, setActionType] = useState('mcp_tool');
    const [target, setTarget] = useState('*');
    const [effect, setEffect] = useState('allow');

    const choices = useMemo(() => {
        if (!options) return [] as { id: string; label: string }[];
        const named = (l: { id: string; name?: string | null }[]) => l.map((x) => ({ id: x.id, label: x.name ?? x.id }));
        switch (kind) {
            case 'bind_llm_model':
                return named(options.other_models);
            case 'unbind_llm_model':
                return named(options.bound_models);
            case 'bind_server_config':
                return named(options.other_server_configs);
            case 'unbind_server_config':
                return named(options.bound_server_configs);
            case 'add_agent':
                return named(options.other_agents);
            case 'remove_agent':
            case 'set_agent_default_deny':
            case 'add_agent_grant':
                return named(options.agents);
            case 'remove_agent_grant':
                return options.agents.flatMap((a) =>
                    a.grants.map((g) => ({
                        id: g.id,
                        label: `${a.name ?? a.id}: ${g.effect} ${g.action_type} ${g.target}`,
                    }))
                );
            default:
                return [];
        }
    }, [options, kind]);

    const build = (): ChangeOp | null => {
        switch (kind) {
            case 'set_autonomy_level':
                return { op: kind, level: level || null };
            case 'bind_llm_model':
            case 'unbind_llm_model':
                return id ? { op: kind, llm_model_id: id } : null;
            case 'bind_server_config':
            case 'unbind_server_config':
                return id ? { op: kind, server_config_id: id } : null;
            case 'add_agent':
            case 'remove_agent':
                return id ? { op: kind, agent_id: id } : null;
            case 'set_agent_default_deny':
                return id ? { op: kind, agent_id: id, default_deny: denyByDefault } : null;
            case 'add_agent_grant':
                return id ? { op: kind, agent_id: id, action_type: actionType, target: target || '*', effect } : null;
            case 'remove_agent_grant':
                return id ? { op: kind, grant_id: id } : null;
        }
    };
    const next = build();

    return (
        <div className="p-4 border border-default rounded-lg bg-surface space-y-3" data-testid="preview-form">
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <label className="block">
                    <span className="block text-xs text-muted uppercase tracking-wider mb-1">Change</span>
                    <select
                        value={kind}
                        onChange={(e) => {
                            setKind(e.target.value as ChangeOpKind);
                            setId('');
                        }}
                        data-testid="op-kind"
                        className="w-full px-3 py-1.5 border border-strong rounded-lg bg-surface text-sm"
                    >
                        {(Object.keys(OP_LABELS) as ChangeOpKind[]).map((k) => (
                            <option key={k} value={k}>
                                {OP_LABELS[k]}
                            </option>
                        ))}
                    </select>
                </label>
                {kind === 'set_autonomy_level' ? (
                    <label className="block">
                        <span className="block text-xs text-muted uppercase tracking-wider mb-1">
                            Level (now {options?.autonomy_level ?? 'inherited'})
                        </span>
                        <select
                            value={level}
                            onChange={(e) => setLevel(e.target.value)}
                            data-testid="op-level"
                            className="w-full px-3 py-1.5 border border-strong rounded-lg bg-surface text-sm"
                        >
                            <option value="">Inherit</option>
                            {(options?.autonomy_levels ?? []).map((l) => (
                                <option key={l} value={l}>
                                    {l}
                                </option>
                            ))}
                        </select>
                    </label>
                ) : (
                    <label className="block">
                        <span className="block text-xs text-muted uppercase tracking-wider mb-1">Which</span>
                        <select
                            value={id}
                            onChange={(e) => setId(e.target.value)}
                            data-testid="op-target"
                            className="w-full px-3 py-1.5 border border-strong rounded-lg bg-surface text-sm"
                        >
                            <option value="">Choose…</option>
                            {choices.map((c) => (
                                <option key={c.id} value={c.id}>
                                    {c.label}
                                </option>
                            ))}
                        </select>
                    </label>
                )}
                {kind === 'set_agent_default_deny' && (
                    <label className="flex items-center gap-2 text-sm text-secondary">
                        <input
                            type="checkbox"
                            checked={denyByDefault}
                            onChange={(e) => setDenyByDefault(e.target.checked)}
                        />
                        Deny what no grant matches
                    </label>
                )}
                {kind === 'add_agent_grant' && (
                    <>
                        <label className="block">
                            <span className="block text-xs text-muted uppercase tracking-wider mb-1">Action</span>
                            <select
                                value={actionType}
                                onChange={(e) => setActionType(e.target.value)}
                                className="w-full px-3 py-1.5 border border-strong rounded-lg bg-surface text-sm"
                            >
                                {['llm_call', 'mcp_tool', 'a2a_call', 'skill_exec'].map((a) => (
                                    <option key={a} value={a}>
                                        {a}
                                    </option>
                                ))}
                            </select>
                        </label>
                        <label className="block">
                            <span className="block text-xs text-muted uppercase tracking-wider mb-1">Target</span>
                            <input
                                value={target}
                                onChange={(e) => setTarget(e.target.value)}
                                className="w-full px-3 py-1.5 border border-strong rounded-lg bg-surface text-sm"
                            />
                        </label>
                        <label className="block">
                            <span className="block text-xs text-muted uppercase tracking-wider mb-1">Effect</span>
                            <select
                                value={effect}
                                onChange={(e) => setEffect(e.target.value)}
                                data-testid="op-effect"
                                className="w-full px-3 py-1.5 border border-strong rounded-lg bg-surface text-sm"
                            >
                                {['allow', 'approval_required', 'deny'].map((x) => (
                                    <option key={x} value={x}>
                                        {x}
                                    </option>
                                ))}
                            </select>
                        </label>
                    </>
                )}
            </div>
            <button
                type="button"
                disabled={!next}
                onClick={() => next && onAdd(next)}
                data-testid="add-op"
                className="flex items-center gap-2 px-3 py-1.5 text-sm border border-strong rounded-lg hover:bg-surface-hover disabled:opacity-50"
            >
                <Plus className="w-4 h-4" />
                Add to the change
            </button>

            {draft.length > 0 && (
                <ol className="list-decimal pl-5 space-y-1 text-sm" data-testid="drafted-ops">
                    {draft.map((op, i) => (
                        <li key={`${op.op}-${i}`} className="flex items-center gap-2">
                            <span className="flex-1 text-default">{describeOp(op, options)}</span>
                            <button
                                type="button"
                                aria-label={`Remove change ${i + 1}`}
                                onClick={() => onRemove(i)}
                                className="text-muted hover:text-default"
                            >
                                <X className="w-4 h-4" />
                            </button>
                        </li>
                    ))}
                </ol>
            )}
            <label className="block">
                <span className="block text-xs text-muted uppercase tracking-wider mb-1">What the change is for</span>
                <input
                    value={note}
                    onChange={(e) => onNote(e.target.value)}
                    placeholder="e.g. stop refunds without approval"
                    className="w-full px-3 py-1.5 border border-strong rounded-lg bg-surface text-sm"
                />
            </label>
            <p className="text-xs text-muted">
                Nothing is saved: the preview is built from the configuration as it is now plus this
                change, and expires after seven days.
            </p>
            <RoleButton needs="resourcegroup:update"
                type="button"
                onClick={onBuild}
                disabled={busy || draft.length === 0}
                data-testid="build-preview"
                className="px-3 py-1.5 text-sm rounded-lg bg-primary-600 text-white hover:bg-primary-700 disabled:opacity-50"
            >
                {busy ? 'Building…' : 'Build preview'}
            </RoleButton>
        </div>
    );
}

function PreviewDetail({
    preview,
    options,
    busy,
    polling,
    confirmApply,
    onReplay,
    onAskApply,
    onCancelApply,
    onApply,
    onDiscard,
    onClose,
}: {
    preview: ChangePreview;
    options: ChangeOptions | null;
    busy: boolean;
    polling: boolean;
    confirmApply: boolean;
    onReplay: () => void;
    onAskApply: () => void;
    onCancelApply: () => void;
    onApply: () => void;
    onDiscard: () => void;
    onClose: () => void;
}) {
    const isOpen = preview.status === 'open';
    const replay = preview.replay;
    const widened = preview.diff_summary?.widened ?? [];
    const narrowed = preview.diff_summary?.narrowed ?? [];
    const sharedAgents = Object.entries(preview.agents_also_act_for);
    const blocked = replay?.counts.blocked ?? 0;

    return (
        <div className="p-4 border border-default rounded-lg bg-surface space-y-3" data-testid="preview-detail">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
                <span className="text-default font-medium">{preview.note || 'Drafted change'}</span>
                <span className="text-secondary" data-testid="preview-status">
                    {preview.status}
                </span>
                {preview.expires_at && (
                    <span className="text-xs text-muted">expires {new Date(preview.expires_at).toLocaleString()}</span>
                )}
                <button type="button" onClick={onClose} aria-label="Close the preview" className="ml-auto text-muted">
                    <X className="w-4 h-4" />
                </button>
            </div>

            <ol className="list-decimal pl-5 space-y-0.5 text-sm text-default">
                {preview.changes.map((op, i) => (
                    <li key={`${op.op}-${i}`}>{describeOp(op, options)}</li>
                ))}
            </ol>

            {(widened.length > 0 || narrowed.length > 0) && (
                <p className="text-sm text-secondary" data-testid="preview-diff">
                    The change widens {widened.length} term{widened.length === 1 ? '' : 's'} and narrows{' '}
                    {narrowed.length} of the contract.
                </p>
            )}

            {preview.status === 'stale' && (
                <p className="text-sm text-amber-800" data-testid="preview-stale">
                    The configuration changed after this preview was built, so it no longer previews a
                    change to what is live. Build a new one.
                </p>
            )}
            {preview.status === 'applied' && (
                <p className="text-sm text-emerald-700" data-testid="preview-applied">
                    Applied{preview.applied_by ? ` by ${preview.applied_by}` : ''}. The configuration now is
                    the previewed draft; mint a contract for it before it can be promoted.
                </p>
            )}

            {sharedAgents.length > 0 && (
                <p className="text-sm text-amber-800" data-testid="shared-agents">
                    {sharedAgents.map(([agent, systems]) => `${agent} also acts for ${systems.join(', ')}`).join('; ')}
                    . The change reaches those AI Systems too; this preview replays this one’s suite only.
                </p>
            )}

            <div className="flex flex-wrap items-center gap-2">
                <RoleButton needs="resourcegroup:update"
                    type="button"
                    onClick={onReplay}
                    disabled={!isOpen || busy || polling}
                    data-testid="replay-preview"
                    className="flex items-center gap-2 px-3 py-1.5 text-sm border border-strong rounded-lg hover:bg-surface-hover disabled:opacity-50"
                >
                    {polling ? <Loader2 className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4" />}
                    {polling ? 'Replaying…' : 'Replay against the suite'}
                </RoleButton>
                {!confirmApply && (
                    <RoleButton needs="resourcegroup:update"
                        type="button"
                        onClick={onAskApply}
                        disabled={!isOpen || busy}
                        data-testid="apply-preview"
                        className="px-3 py-1.5 text-sm border border-strong rounded-lg hover:bg-surface-hover disabled:opacity-50"
                    >
                        Apply the change…
                    </RoleButton>
                )}
                <RoleButton needs="resourcegroup:update"
                    type="button"
                    onClick={onDiscard}
                    disabled={busy}
                    data-testid="discard-preview"
                    className="flex items-center gap-2 px-3 py-1.5 text-sm border border-strong rounded-lg hover:bg-surface-hover disabled:opacity-50"
                >
                    <Trash2 className="w-4 h-4" />
                    Discard
                </RoleButton>
            </div>

            {confirmApply && (
                <div className="p-3 border border-amber-200 bg-amber-50 rounded space-y-2" data-testid="confirm-apply">
                    <p className="text-sm text-amber-900">
                        Applying saves the change, and it is live at the gateway at once
                        {blocked > 0 ? `: the replay found ${blocked} recorded task${blocked === 1 ? '' : 's'} it would block` : ''}.
                        Every write is in the admin audit.
                    </p>
                    <div className="flex gap-2">
                        <RoleButton needs="resourcegroup:update"
                            type="button"
                            onClick={onApply}
                            disabled={busy}
                            data-testid="confirm-apply-button"
                            className="px-3 py-1.5 text-sm rounded-lg bg-primary-600 text-white hover:bg-primary-700 disabled:opacity-50"
                        >
                            Apply now
                        </RoleButton>
                        <button
                            type="button"
                            onClick={onCancelApply}
                            className="px-3 py-1.5 text-sm border border-strong rounded-lg hover:bg-surface-hover"
                        >
                            Cancel
                        </button>
                    </div>
                </div>
            )}

            {replay && !replay.finished && (
                <p className="text-sm text-muted" data-testid="preview-replay-running">
                    Replaying {replay.suite_name ?? replay.suite_id} under the configuration now and with the
                    change. Nothing is sent upstream.
                </p>
            )}
            {replay?.finished && <Comparison cases={replay.cases} counts={replay.counts} />}
        </div>
    );
}

/** The cases of a finished replay, worst change first, with the steps that changed. */
function Comparison({ cases, counts }: { cases: CaseChange[]; counts: Partial<Record<CaseChangeKind, number>> }) {
    return (
        <div className="space-y-3" data-testid="preview-comparison">
            <div className="grid grid-cols-2 md:grid-cols-3 gap-2">
                {CHANGE_ORDER.map((kind) => (
                    <div
                        key={kind}
                        className={`p-2 border rounded-lg ${CHANGE_LABELS[kind].tone}`}
                        title={CHANGE_LABELS[kind].hint}
                        data-testid={`change-count-${kind}`}
                    >
                        <div className="text-xs uppercase tracking-wider">{CHANGE_LABELS[kind].label}</div>
                        <div className="text-lg font-semibold tabular-nums">{counts[kind] ?? 0}</div>
                    </div>
                ))}
            </div>
            <ul className="divide-y divide-default border border-default rounded-lg">
                {cases
                    .filter((c) => c.change !== 'unchanged')
                    .map((c) => (
                        <li key={c.case_id} className="px-3 py-2 text-sm space-y-1" data-testid={`case-change-${c.case_id}`}>
                            <div className="flex items-center gap-2">
                                <span className="font-medium text-default">{CHANGE_LABELS[c.change].label}</span>
                                <span className="text-xs text-muted truncate">{c.source_run_id ?? c.case_id}</span>
                                {c.is_critical && <span className="text-xs text-red-700">critical</span>}
                            </div>
                            {c.steps.map((s) => (
                                <p key={s.index} className="text-xs text-secondary">
                                    Step {s.index + 1} {s.target ? `(${s.target})` : ''}: {s.base} now, {s.draft} with the
                                    change{s.reason ? `: ${s.reason}` : ''}
                                </p>
                            ))}
                        </li>
                    ))}
            </ul>
            <p className="text-xs text-muted">
                A replay re-decides the recorded steps; it does not run your agent. “Would be blocked” means the
                recorded path would be stopped at that step; the agent might take another route.
            </p>
        </div>
    );
}

export default ChangePreviewPanel;
