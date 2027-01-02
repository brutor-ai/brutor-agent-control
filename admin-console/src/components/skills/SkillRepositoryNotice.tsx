/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState } from 'react';
import { GitBranch, Loader2 } from 'lucide-react';
import type { SkillRepositoryState } from '../../lib/agentSkillTypes';
import { HelpTip } from '../ui/HelpTip';
import { RoleButton } from '../common/RoleButton';
import { asyncHandler } from '../../lib/asyncSafe';

const TITLE = 'The repository has changed since this version';

const HELP =
    'Brutor compares the skill\'s own files with this version each time it reads the repository. A commit that changes '
    + 'something else in the repository is not reported. The published version stays as it is until you publish another one.';

interface Props {
    repository: SkillRepositoryState;
    compact?: boolean;
    /** Makes a new draft from what the repository holds now; without it, the notice has no button. */
    onImport?: () => Promise<void>;
}

/** The mark of a published version whose repository holds other files now. Nothing while they are the same. */
const SkillRepositoryNotice: React.FC<Props> = ({ repository, compact = false, onImport }) => {
    const [busy, setBusy] = useState(false);
    if (repository.state !== 'changed') return null;

    if (compact) {
        return (
            <div className="flex items-start gap-1.5 text-xs text-amber-800" data-testid="skill-repository-changed">
                <GitBranch className="w-3.5 h-3.5 mt-0.5 shrink-0" aria-hidden="true" />
                <span>{TITLE}</span>
            </div>
        );
    }

    const run = async () => {
        if (!onImport) return;
        setBusy(true);
        try {
            await onImport();
        } finally {
            setBusy(false);
        }
    };

    return (
        <div
            className="flex flex-wrap items-start gap-2 text-sm p-3 rounded-lg border border-amber-300 bg-amber-50 text-amber-800"
            data-testid="skill-repository-changed"
        >
            <GitBranch className="w-4 h-4 mt-0.5 shrink-0" aria-hidden="true" />
            <div className="min-w-0 flex-1 space-y-1">
                <p className="font-medium flex items-center gap-1.5">
                    {TITLE}
                    <HelpTip title={TITLE} text={HELP} ariaLabel="How is that found out?" testId="skill-repository-help" />
                </p>
                <p className="text-xs">
                    The files of this skill were changed or removed there. Source: {repository.source_name}, commit{' '}
                    <code className="font-mono">{repository.commit_sha.slice(0, 12)}</code>
                    {repository.checked_at ? `, read ${new Date(repository.checked_at).toLocaleString()}` : ''}.
                </p>
            </div>
            {onImport && (
                <RoleButton
                    needs="agent_skill:create"
                    onClick={asyncHandler(run, 'import from the repository')}
                    disabled={busy}
                    className="px-2.5 py-1.5 text-xs font-medium text-primary-700 bg-surface border border-strong rounded-lg flex items-center space-x-1 disabled:opacity-50"
                    data-testid="skill-repository-import"
                >
                    {busy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <GitBranch className="w-3.5 h-3.5" />}
                    <span>Import as a new version</span>
                </RoleButton>
            )}
        </div>
    );
};

export default SkillRepositoryNotice;
