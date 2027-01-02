/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What an entry of the block list would match: the versions with their
 * status, where they are used and when, and the sources that stop. Stacked
 * lines, not a table, so it reads on a phone too.
 */

import React from 'react';
import { FILES_UNKNOWN, plural, countWords, type BlockPreview, type MatchedVersion } from '../../lib/skillBlockList';
import type { SkillStatus } from '../../lib/agentSkillTypes';
import AgentSkillStatusBadge from './AgentSkillStatusBadge';

/** The order the server gives: the served ones first. */
const Version: React.FC<{ v: MatchedVersion; revoked: boolean; testId?: string }> = ({ v, revoked, testId = 'block-match' }) => (
    <li className="border border-default rounded-lg px-3 py-2 text-xs space-y-1" data-testid={testId}>
        <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium text-default break-all">{v.name} v{v.version}</span>
            <AgentSkillStatusBadge status={v.status as SkillStatus} />
            {v.served && (
                <span className={revoked ? 'text-red-800 font-medium' : 'text-amber-800'} data-testid="block-match-effect">
                    {revoked ? 'will be revoked' : v.enabled ? 'goes on running' : 'switched off, stays as it is'}
                </span>
            )}
        </div>
        <p className="text-secondary break-words">
            {v.systems.length ? `Assigned to ${v.systems.map((s) => s.name ?? s.id).join(', ')}.` : 'Assigned to no AI System or group.'}{' '}
            {v.recent_use
                ? `Last ${v.recent_use.days} days: ${countWords(v.recent_use)}, last ${v.recent_use.last_at ? new Date(v.recent_use.last_at).toLocaleString() : 'unknown'}.`
                : 'No use recorded in the last 30 days.'}
        </p>
    </li>
);

const SkillBlockPreview: React.FC<{ preview: BlockPreview; revoke: boolean }> = ({ preview, revoke }) => (
    <div className="space-y-2" data-testid="block-preview">
        <p className="text-xs text-secondary break-all">
            The entry: <code className="font-mono text-default">{preview.value}</code>
            {preview.whole_owner ? ' and everything under it' : ''}
        </p>
        {preview.existing && (
            <p className="text-xs text-amber-800" data-testid="block-existing">
                It is on the list already, added by {preview.existing.created_by}: {preview.existing.reason.replace(/\.$/, '')}. That reason stays.
            </p>
        )}
        {preview.versions_total === 0 ? (
            <p className="text-xs text-muted" data-testid="block-no-match">No skill version here matches it now. It holds for what comes later.</p>
        ) : (
            <>
                <p className="text-xs text-default" data-testid="block-counts">
                    {plural(preview.versions_total, 'version')} {preview.versions_total === 1 ? 'matches' : 'match'}; {preview.served_total} published or deprecated.
                </p>
                <ul className="space-y-1.5 max-h-60 overflow-y-auto">
                    {preview.versions.map((v) => <Version key={v.skill_id} v={v} revoked={revoke} />)}
                </ul>
                {preview.versions.length < preview.versions_total && (
                    <p className="text-xs text-muted">Only the first {preview.versions.length} are listed.</p>
                )}
            </>
        )}
        {preview.kind === 'content_hash' && !preview.files_known && <p className="text-xs text-amber-800" data-testid="block-files-unknown">{FILES_UNKNOWN}</p>}
        {preview.same_files_total > 0 && (
            <div className="space-y-1.5" data-testid="block-same-files">
                <p className="text-xs text-default">
                    {plural(preview.same_files_total, 'other version')} with the same files; {preview.same_files_served_total} published or deprecated.
                    {' '}The entry refuses them too, but never revokes them: revoke those on their own page.
                </p>
                <ul className="space-y-1.5 max-h-40 overflow-y-auto">
                    {preview.same_files.map((v) => <Version key={v.skill_id} v={v} revoked={false} testId="block-same-file" />)}
                </ul>
                {preview.same_files.length < preview.same_files_total && <p className="text-xs text-muted">Only the first {preview.same_files.length} are listed.</p>}
            </div>
        )}
        {preview.sources.length > 0 && (
            <p className="text-xs text-secondary break-words" data-testid="block-sources">
                {preview.sources.length === 1 ? 'This source stops' : 'These sources stop'} synchronising: {preview.sources.map((s) => s.name).join(', ')}.
            </p>
        )}
    </div>
);

export default SkillBlockPreview;
