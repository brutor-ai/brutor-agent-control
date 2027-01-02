/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';
import { Ban } from 'lucide-react';
import { blockSentence, REVOKE_IS_FINAL, type SkillBlockMark } from '../../lib/skillBlockList';

/**
 * The mark of a version (or a source) the block list holds for, wherever it
 * is listed. In full it also says what a version that still runs means.
 */
const SkillBlockNotice: React.FC<{ block: SkillBlockMark; status?: string; compact?: boolean }> = ({ block, status, compact = false }) => (
    <div
        className={`flex items-start gap-1.5 text-red-800 min-w-0 ${compact ? 'text-xs' : 'text-sm p-3 rounded-lg border border-red-300 bg-red-50'}`}
        data-testid="skill-blocked"
    >
        <Ban className="w-3.5 h-3.5 mt-0.5 shrink-0" aria-hidden="true" />
        {compact ? (
            <span className="break-words min-w-0" title={blockSentence(block)}>Blocked: {block.reason}</span>
        ) : (
            <div className="space-y-1 min-w-0">
                <p className="break-words">{blockSentence(block)}</p>
                <p className="text-xs">
                    Added by {block.created_by}, {new Date(block.created_at).toLocaleString()}.{' '}
                    {status === 'published' || status === 'deprecated'
                        ? 'This version was running before and still runs. It is no longer distributed. Revoke it to stop it.'
                        : status === 'revoked'
                            ? REVOKE_IS_FINAL
                            : 'It cannot be published, switched on, distributed or exported until the entry is lifted (Block list, above the list of skills).'}
                </p>
            </div>
        )}
    </div>
);

export default SkillBlockNotice;
