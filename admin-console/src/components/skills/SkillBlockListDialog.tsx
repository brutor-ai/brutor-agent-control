/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The block list for skills, beside the admission policy: the live entries
 * and the lifted ones, with who, when and why, adding one and lifting one.
 */

import React, { useCallback, useState } from 'react';
import { Ban, Loader2, Plus, X } from 'lucide-react';
import toast from 'react-hot-toast';
import { useGateway } from '../../hooks/useGateway';
import { useRead } from '../../hooks/useRead';
import { refusalMessage } from '../../lib/serverRefusal';
import {
    BLOCK_ADD_PERMISSIONS,
    BLOCK_LIST_HELP,
    BLOCK_LIST_PAGE,
    BLOCK_REASON_MAX_LENGTH,
    FILES_UNKNOWN,
    LIFT_HELP,
    blockWhat,
    type BlockEntry,
    type BlockState,
} from '../../lib/skillBlockList';
import ReadFailureNotice from '../common/ReadFailureNotice';
import { RoleButton } from '../common/RoleButton';
import { HelpTip } from '../ui/HelpTip';
import SkillBlockDialog from './SkillBlockDialog';

interface Props {
    onClose: () => void;
    /** An entry was added or lifted: versions may have changed. */
    onChanged: () => void;
}

const when = (at: string | null | undefined): string => (at ? new Date(at).toLocaleString() : '');

const Entry: React.FC<{ entry: BlockEntry; onLifted: () => void }> = ({ entry, onLifted }) => {
    const { gatewayClient } = useGateway();
    const [lifting, setLifting] = useState(false);
    const [reason, setReason] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');

    const lift = async () => {
        setBusy(true);
        setError('');
        try {
            await gatewayClient.liftSkillBlock(entry.id, reason.trim());
            toast.success(`${blockWhat(entry)} is off the block list`);
            onLifted();
        } catch (e) {
            setError(refusalMessage(e, 'The entry could not be lifted'));
        } finally {
            setBusy(false);
        }
    };

    return (
        <li className="border border-default rounded-lg px-3 py-2 text-sm space-y-1" data-testid="block-entry">
            <div className="flex flex-wrap items-start gap-2">
                <span className="font-medium text-default break-all min-w-0" title={entry.value}>{blockWhat(entry)}</span>
                {entry.live && !lifting && (
                    <RoleButton needs="agent_skill:admission:manage" onClick={() => setLifting(true)} className="ml-auto px-2 py-1 text-xs font-medium text-secondary bg-surface-alt hover:bg-surface-raised rounded" data-testid="block-lift">
                        Lift
                    </RoleButton>
                )}
            </div>
            <p className="text-secondary break-words">{entry.reason}</p>
            {entry.kind === 'content_hash' && (
                <p className="text-xs text-muted" data-testid="block-entry-hash">
                    {entry.versions.length ? <>Content <code className="font-mono" title={entry.value}>{entry.value.slice(0, 16)}</code></> : 'No version here has this content hash.'}
                </p>
            )}
            {entry.kind === 'content_hash' && (
                <p className="text-xs text-muted" data-testid="block-entry-files">{entry.bundle_digest ? 'Also refuses versions with the same files under another version number.' : FILES_UNKNOWN}</p>
            )}
            <p className="text-xs text-muted">Added by {entry.created_by}, {when(entry.created_at)}</p>
            {!entry.live && (
                <p className="text-xs text-muted break-words" data-testid="block-lifted">Lifted by {entry.lifted_by}, {when(entry.lifted_at)}: {entry.lift_reason}</p>
            )}
            {lifting && (
                <div className="space-y-1.5 pt-1" data-testid="block-lift-form">
                    <p className="text-xs text-secondary">{LIFT_HELP}</p>
                    <input
                        value={reason}
                        onChange={(e) => setReason(e.target.value)}
                        maxLength={BLOCK_REASON_MAX_LENGTH}
                        placeholder="Why is it lifted? (required)"
                        aria-label="Reason for lifting"
                        className="w-full px-2 py-1.5 text-sm border border-strong rounded bg-surface"
                        data-testid="block-lift-reason"
                    />
                    {error && <p className="text-xs text-red-700" role="alert">{error}</p>}
                    <div className="flex gap-2">
                        <button onClick={() => void lift()} disabled={!reason.trim() || busy} className="px-3 py-1 text-xs font-medium text-white bg-primary-600 rounded disabled:opacity-50" data-testid="block-lift-confirm">Lift the entry</button>
                        <button onClick={() => setLifting(false)} className="px-3 py-1 text-xs text-secondary">Cancel</button>
                    </div>
                </div>
            )}
        </li>
    );
};

const SkillBlockListDialog: React.FC<Props> = ({ onClose, onChanged }) => {
    const { gatewayClient } = useGateway();
    const [state, setState] = useState<BlockState>('live');
    const [offset, setOffset] = useState(0);
    const [adding, setAdding] = useState(false);
    const load = useCallback(() => gatewayClient.listSkillBlocks(state, offset), [gatewayClient, state, offset]);
    const read = useRead(`${state}:${offset}`, 'The block list', load);
    const changed = () => {
        read.reload();
        onChanged();
    };
    const total = read.data?.total ?? 0;

    return (
        <div className="fixed inset-0 bg-black/50 flex items-center justify-center z-50 p-2 sm:p-4" role="dialog" aria-modal="true" aria-label="Block list for skills">
            <div className="bg-surface rounded-xl shadow-xl w-full max-w-3xl max-h-[92vh] flex flex-col" data-testid="skill-block-list">
                <div className="flex items-center justify-between px-4 sm:px-6 py-4 border-b border-default">
                    <h2 className="text-lg font-semibold text-default flex items-center gap-2">
                        <Ban className="w-5 h-5 text-red-700" aria-hidden="true" />Block list
                        <HelpTip title="Block list" text={BLOCK_LIST_HELP} testId="block-list-help" />
                    </h2>
                    <button onClick={onClose} aria-label="Close" className="p-1 text-muted hover:text-default"><X className="w-5 h-5" /></button>
                </div>
                <div className="px-4 sm:px-6 py-4 space-y-3 overflow-y-auto">
                    <div className="flex flex-wrap items-center gap-2">
                        {(['live', 'lifted'] as const).map((s) => (
                            <button
                                key={s}
                                aria-pressed={state === s}
                                onClick={() => { setState(s); setOffset(0); }}
                                className={`px-3 py-1.5 text-sm rounded-lg ${state === s ? 'bg-primary-100 text-primary-800 font-medium' : 'text-secondary bg-surface-alt'}`}
                                data-testid={`block-state-${s}`}
                            >
                                {s === 'live' ? 'In force' : 'Lifted'}
                            </button>
                        ))}
                        <RoleButton needs={BLOCK_ADD_PERMISSIONS} onClick={() => setAdding(true)} className="sm:ml-auto px-3 py-1.5 text-sm font-medium text-white bg-red-700 hover:bg-red-800 rounded-lg flex items-center gap-1.5" data-testid="block-add">
                            <Plus className="w-4 h-4" aria-hidden="true" />Add an entry
                        </RoleButton>
                    </div>
                    <ReadFailureNotice failure={read.failure} onRetry={read.reload} />
                    {read.loading && !read.data && <Loader2 className="w-5 h-5 text-primary-600 animate-spin" aria-label="Loading" />}
                    {read.data && read.data.entries.length === 0 && (
                        <p className="text-sm text-muted py-6 text-center" data-testid="block-empty">
                            {state === 'live'
                                ? 'Nothing is blocked. Add a repository or a content hash here, or use "Block" on a skill.'
                                : 'No entry was lifted yet.'}
                        </p>
                    )}
                    {read.data && (
                        <ul className="space-y-2">
                            {read.data.entries.map((e) => <Entry key={e.id} entry={e} onLifted={changed} />)}
                        </ul>
                    )}
                    {total > BLOCK_LIST_PAGE && (
                        <div className="flex items-center justify-between text-xs text-secondary">
                            <button onClick={() => setOffset(offset - BLOCK_LIST_PAGE)} disabled={offset === 0} className="px-2 py-1 disabled:opacity-50">Newer</button>
                            <span>{offset + 1} to {Math.min(offset + BLOCK_LIST_PAGE, total)} of {total}</span>
                            <button onClick={() => setOffset(offset + BLOCK_LIST_PAGE)} disabled={offset + BLOCK_LIST_PAGE >= total} className="px-2 py-1 disabled:opacity-50">Older</button>
                        </div>
                    )}
                </div>
            </div>
            {adding && <SkillBlockDialog onClose={() => setAdding(false)} onBlocked={changed} />}
        </div>
    );
};

export default SkillBlockListDialog;
