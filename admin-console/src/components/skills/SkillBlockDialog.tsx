/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Put something on the block list: opened on a version ("Block this skill",
 * with its content hash and its repository to choose from) or empty, for an
 * address. What it would match is shown before it can be saved, and revoking
 * is said to be final and confirmed.
 */

import React, { useCallback, useMemo, useState } from 'react';
import { Ban, Loader2, X } from 'lucide-react';
import toast from 'react-hot-toast';
import { useGateway } from '../../hooks/useGateway';
import { useRead } from '../../hooks/useRead';
import { errorMessage } from '../../lib/narrow';
import { refusalMessage } from '../../lib/serverRefusal';
import {
    BLOCK_HASH_HELP,
    BLOCK_OWNER_HELP,
    BLOCK_PREVIEW_HELP,
    BLOCK_REASON_HELP,
    BLOCK_REASON_MAX_LENGTH,
    BLOCK_REPOSITORY_HELP,
    BLOCK_REVOKE_HELP,
    REVOKE_IS_FINAL,
    plural,
    type BlockAdded,
    type BlockTarget,
} from '../../lib/skillBlockList';
import ReadFailureNotice from '../common/ReadFailureNotice';
import { HelpTip } from '../ui/HelpTip';
import SkillBlockPreview from './SkillBlockPreview';

type Choice = 'content_hash' | 'repository' | 'owner';

export interface BlockableVersion {
    name: string;
    version: string;
    content_hash?: string | null;
    source_repository?: string | null;
}

interface Props {
    /** The version it was opened on; without it, an address is typed. */
    version?: BlockableVersion;
    onClose: () => void;
    /** An entry was added or found; the dialog stays open while it has versions to name. */
    onBlocked: (added: BlockAdded) => void;
}

const INPUT = 'w-full px-2 py-1.5 text-sm border border-strong rounded bg-surface';

const SkillBlockDialog: React.FC<Props> = ({ version, onClose, onBlocked }) => {
    const { gatewayClient } = useGateway();
    const choices: { id: Choice; label: string; help: string }[] = [
        ...(!version || version.content_hash
            ? [{ id: 'content_hash' as const, label: version ? `This exact version: ${version.name} v${version.version}` : 'One exact content', help: BLOCK_HASH_HELP }] : []),
        ...(!version || version.source_repository
            ? [
                { id: 'repository' as const, label: version ? `The repository ${version.source_repository}` : 'A repository', help: BLOCK_REPOSITORY_HELP },
                { id: 'owner' as const, label: version ? `Every repository of ${version.source_repository?.split('/').slice(0, 2).join('/')}` : 'Every repository of an owner', help: BLOCK_OWNER_HELP },
            ] : []),
    ];
    const [choice, setChoice] = useState<Choice>(version ? choices[0]?.id ?? 'content_hash' : 'repository');
    const [typed, setTyped] = useState('');
    // What the preview is of: a version's own at once, a typed one when it is asked for.
    const [asked, setAsked] = useState('');
    const [reason, setReason] = useState('');
    const [revoke, setRevoke] = useState(false);
    const [understood, setUnderstood] = useState(false);
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [done, setDone] = useState<BlockAdded | null>(null);

    const value = version ? (choice === 'content_hash' ? version.content_hash : version.source_repository) ?? '' : asked;
    const target = useMemo<BlockTarget>(() => (choice === 'content_hash'
        ? { kind: 'content_hash', content_hash: value }
        : { kind: 'repository', repository: value, whole_owner: choice === 'owner' }), [choice, value]);
    const ask = useCallback(() => (value ? gatewayClient.previewSkillBlock(target) : Promise.resolve(null)), [gatewayClient, target, value]);
    const read = useRead(`${choice}:${value}`, 'What the entry would match', ask);
    const preview = value && !read.failed && !read.loading ? read.data : null;

    const revokes = choice === 'content_hash' || revoke;
    const revoking = revokes ? preview?.served_total ?? 0 : 0;
    const stale = !version && typed.trim() !== asked;
    const ready = preview !== null && !stale && reason.trim().length > 0 && (revoking === 0 || understood);

    const choose = (c: Choice) => {
        setChoice(c);
        setUnderstood(false);
        setError('');
    };

    const save = async () => {
        setBusy(true);
        setError('');
        try {
            const added = await gatewayClient.addSkillBlock({ ...target, reason: reason.trim(), ...(choice === 'content_hash' ? {} : { revoke_versions: revoke }) });
            toast.success(
                (added.created ? 'Added to the block list' : 'It was on the block list already')
                + (added.revoked.length ? `; ${plural(added.revoked.length, 'version')} revoked` : ''),
            );
            onBlocked(added);
            if (added.left_running.length || added.same_files_running.length) setDone(added);
            else onClose();
        } catch (e) {
            setError(refusalMessage(e, 'The entry could not be added'));
        } finally {
            setBusy(false);
        }
    };

    const running = done ? [...done.left_running, ...done.same_files_running] : [];
    const title = version ? 'Block this skill' : 'Add to the block list';
    return (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-[60] p-2 sm:p-4" role="dialog" aria-modal="true" aria-label={title}>
            <div className="bg-surface rounded-xl shadow-xl w-full max-w-xl max-h-[94vh] flex flex-col" data-testid="skill-block">
                <div className="flex items-center justify-between px-4 sm:px-6 py-4 border-b border-default">
                    <h2 className="text-lg font-semibold text-default flex items-center gap-2"><Ban className="w-5 h-5 text-red-700" aria-hidden="true" />{title}</h2>
                    <button onClick={onClose} aria-label="Close" className="p-1 text-muted hover:text-default"><X className="w-5 h-5" /></button>
                </div>
                {done ? (
                    <div className="px-4 sm:px-6 py-4 space-y-3 overflow-y-auto" data-testid="block-left-running">
                        <p className="text-sm text-default">
                            Blocked. {running.length === 1 ? 'This version goes' : 'These versions go'} on running until you revoke {running.length === 1 ? 'it' : 'them'}
                            {done.same_files_running.length ? ', with the same files as the blocked one' : ''}:
                        </p>
                        <ul className="list-disc ml-5 text-sm text-secondary">
                            {running.map((v) => <li key={v.skill_id} className="break-all">{v.name} v{v.version}</li>)}
                        </ul>
                        {done.distribution_ended.length > 0 && (
                            <p className="text-xs text-secondary">No longer distributed: {done.distribution_ended.map((v) => `${v.name} v${v.version}`).join(', ')}. Copies already handed out are not recalled.</p>
                        )}
                    </div>
                ) : (
                    <div className="px-4 sm:px-6 py-4 space-y-4 overflow-y-auto">
                        <fieldset className="space-y-1.5">
                            <legend className="text-xs font-medium text-default mb-1">What to block</legend>
                            {choices.map((c) => (
                                <div key={c.id} className="flex items-start gap-2 text-sm">
                                    <label className="flex items-start gap-2 min-w-0">
                                        <input type="radio" name="block-what" className="mt-1" checked={choice === c.id} onChange={() => choose(c.id)} data-testid={`block-choice-${c.id}`} />
                                        <span className="break-all">{c.label}</span>
                                    </label>
                                    <HelpTip title={c.label} text={c.help} iconClassName="w-3.5 h-3.5" className="mt-1" testId={`block-help-${c.id}`} />
                                </div>
                            ))}
                        </fieldset>
                        {!version && (
                            <form
                                className="space-y-1"
                                onSubmit={(e) => {
                                    e.preventDefault();
                                    setUnderstood(false);
                                    if (typed.trim() === asked) read.reload();
                                    else setAsked(typed.trim());
                                }}
                            >
                                <label htmlFor="block-value" className="text-xs font-medium text-default">
                                    {choice === 'content_hash' ? 'Content hash' : 'Address'}
                                </label>
                                <div className="flex flex-col sm:flex-row gap-2">
                                    <input
                                        id="block-value"
                                        value={typed}
                                        onChange={(e) => setTyped(e.target.value)}
                                        placeholder={choice === 'content_hash' ? '64 characters, from the Versions tab' : choice === 'owner' ? 'https://github.com/owner' : 'https://github.com/owner/repository'}
                                        autoComplete="off"
                                        className={INPUT}
                                        data-testid="block-value"
                                    />
                                    <button type="submit" disabled={!typed.trim()} className="px-3 py-1.5 text-sm font-medium text-primary-700 bg-primary-50 rounded-lg disabled:opacity-50 whitespace-nowrap" data-testid="block-check">
                                        Show what it matches
                                    </button>
                                </div>
                            </form>
                        )}
                        {value !== '' && !stale && (
                            <section className="space-y-2">
                                <h3 className="text-xs font-medium text-default flex items-center gap-1.5">
                                    What it matches now <HelpTip title="What it matches now" text={BLOCK_PREVIEW_HELP} iconClassName="w-3.5 h-3.5" testId="block-preview-help" />
                                </h3>
                                {read.loading && <Loader2 className="w-5 h-5 text-primary-600 animate-spin" aria-label="Loading" />}
                                {read.failed && <ReadFailureNotice failure={{ sentence: errorMessage(read.error, read.sentence), loadedAt: null }} onRetry={read.reload} compact data-testid="block-preview-failed" />}
                                {preview && <SkillBlockPreview preview={preview} revoke={revokes} />}
                            </section>
                        )}
                        {choice !== 'content_hash' && (
                            <div className="flex items-start gap-2 text-sm">
                                <label className="flex items-start gap-2">
                                    <input type="checkbox" className="mt-1" checked={revoke} onChange={(e) => { setRevoke(e.target.checked); setUnderstood(false); }} data-testid="block-revoke" />
                                    <span>Also revoke the versions that run now</span>
                                </label>
                                <HelpTip title="Also revoke the versions that run now" text={BLOCK_REVOKE_HELP} iconClassName="w-3.5 h-3.5" className="mt-1" testId="block-revoke-help" />
                            </div>
                        )}
                        <div className="space-y-1">
                            <div className="flex items-center gap-1.5">
                                <label htmlFor="block-reason" className="text-xs font-medium text-default">Reason (required)</label>
                                <HelpTip title="Reason" text={BLOCK_REASON_HELP} iconClassName="w-3.5 h-3.5" testId="block-reason-help" />
                            </div>
                            <textarea id="block-reason" value={reason} onChange={(e) => setReason(e.target.value)} maxLength={BLOCK_REASON_MAX_LENGTH} rows={2} placeholder="Why may nobody use it?" className={INPUT} data-testid="block-reason" />
                        </div>
                        {revoking > 0 && (
                            <div className="p-3 rounded-lg border border-red-300 bg-red-50 text-xs text-red-900 space-y-2" data-testid="block-final">
                                <p>
                                    <span className="font-semibold">{plural(revoking, 'version')} will be revoked.</span> The gateway refuses {revoking === 1 ? 'it' : 'them'} at the next call, runs that loaded {revoking === 1 ? 'it' : 'them'} stop,
                                    and waiting executions are cancelled. {REVOKE_IS_FINAL}
                                </p>
                                <label className="flex items-start gap-2 font-medium">
                                    <input type="checkbox" className="mt-0.5" checked={understood} onChange={(e) => setUnderstood(e.target.checked)} data-testid="block-understood" />
                                    <span>I understand that this cannot be undone</span>
                                </label>
                            </div>
                        )}
                        <p className="text-xs text-muted">Copies that were already distributed or exported are not recalled.</p>
                        {error && <p className="text-xs text-red-700" role="alert" data-testid="block-error">{error}</p>}
                    </div>
                )}
                <div className="flex justify-end gap-2 px-4 sm:px-6 py-4 border-t border-default bg-surface-alt rounded-b-xl">
                    <button onClick={onClose} className="px-4 py-2 text-sm text-secondary bg-surface border border-strong rounded-lg">{done ? 'Close' : 'Cancel'}</button>
                    {!done && (
                        <button onClick={() => void save()} disabled={!ready || busy} className="px-4 py-2 text-sm font-medium text-white bg-red-700 hover:bg-red-800 rounded-lg disabled:opacity-50 flex items-center gap-1.5" data-testid="block-save">
                            {busy && <Loader2 className="w-4 h-4 animate-spin" aria-hidden="true" />}{revoking > 0 ? 'Block and revoke' : 'Block'}
                        </button>
                    )}
                </div>
            </div>
        </div>
    );
};

export default SkillBlockDialog;
