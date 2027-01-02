/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The block list for skills and who used a version, as the Control Plane
 * serves them, and the words the console says them in.
 */

import type { ApiRequestBody, ApiResponse } from './api/controlPlaneTypes';

type LIST = '/v1/admin/skill-admission/block-list';

export type BlockList = ApiResponse<LIST, 'get'>;
export type BlockEntry = BlockList['entries'][number];
export type BlockAdded = ApiResponse<LIST, 'post'>;
export type BlockRequest = ApiRequestBody<LIST, 'post'>;
export type BlockTarget = ApiRequestBody<'/v1/admin/skill-admission/block-list/preview', 'post'>;
export type BlockPreview = ApiResponse<'/v1/admin/skill-admission/block-list/preview', 'post'>;
export type MatchedVersion = BlockPreview['versions'][number];
export type BlockLifted = ApiResponse<'/v1/admin/skill-admission/block-list/{entry_id}/lift', 'post'>;
export type BlockState = 'live' | 'lifted';

export type SkillUse = ApiResponse<'/v1/admin/agent-skills/{skill_id}/use', 'get'>;
export type SkillUseEntries = ApiResponse<'/v1/admin/agent-skills/{skill_id}/use/entries', 'get'>;
export type SkillUseEntry = SkillUseEntries['entries'][number];
export type UseBy = SkillUseEntries['by'];

/** The entry a blocked version or source names (`blocked`). */
export interface SkillBlockMark {
    id: string;
    kind: 'content_hash' | 'repository';
    value: string;
    /** How the entry matches: this very version, one with the same files, or the repository. */
    matched_by: 'content_hash' | 'files' | 'repository';
    reason: string;
    created_by: string;
    created_at: string;
}

/** The two permissions adding an entry needs: it changes what may be admitted, and it revokes versions. */
export const BLOCK_ADD_PERMISSIONS = ['agent_skill:admission:manage', 'agent_skill:update'] as const;
export const BLOCK_REASON_MAX_LENGTH = 1000;
export const BLOCK_LIST_PAGE = 50;
export const USE_PAGE = 20;

export const BLOCK_LIST_HELP =
    'Skills and repositories nobody here may use. While an entry is live, a matching version cannot be published, switched on, distributed, exported, imported or synchronised. No admission exception changes that: only lifting the entry does.';
export const BLOCK_HASH_HELP =
    'One exact version, by its content hash. It is revoked. Versions with the same files under another version number are refused too, when the version is known here; one that runs already is named and not revoked. One changed character in a file makes other files: block the repository to keep everything from it out.';
export const BLOCK_REPOSITORY_HELP =
    'Everything that comes from one Git repository. Any form of its address will do (https, ssh, git@host:owner/repository): case, port, user name and .git make no difference. Skills imported from a zip or written here have no repository.';
export const BLOCK_OWNER_HELP =
    'Every repository of this owner (or group) on this host, also those that are created later.';
export const BLOCK_REASON_HELP = 'Shown to everybody who is refused, and on every version this revokes. It cannot be changed later.';
export const BLOCK_REVOKE_HELP =
    'Off: the versions that run now go on running, and you can revoke each on its own page. On: they are revoked in the same step. Revoking stops them at the next call and cannot be undone, not even by lifting the entry.';
export const BLOCK_PREVIEW_HELP =
    'What the entry would match now. Nothing is saved yet. Recent use is of the last 30 days, as far as it was recorded.';
export const LIFT_HELP =
    'The entry stays in the list with your name and reason. Sources of the repository synchronise again and versions may be published again. A version that was revoked stays revoked.';
export const REVOKE_IS_FINAL = 'Revoking is final. Lifting the entry later does not bring a revoked version back.';

export const USE_LOADS_HELP = 'The skill\'s text or a file of it was handed to an agent through the gateway.';
export const USE_RUNS_HELP = 'Scripts of the skill that were started in the skill runner, whether they succeeded or not.';
export const USE_DISTRIBUTIONS_HELP =
    'Answers that handed the files to a host that runs them itself. Brutor does not see what the host did with them.';
export const USE_EXPORTS_HELP =
    'Downloads of this version by an administrator, from the audit trail, which names them. Exports made before this was recorded, and those of a draft, are not in it.';
export const FILES_UNKNOWN =
    'No version here has this content hash, so its files are not known: only the hash itself is blocked, not the same files under another version number.';

/** What an entry names, in words. */
export function blockWhat(e: Pick<BlockEntry, 'kind' | 'value' | 'whole_owner' | 'versions'>): string {
    if (e.versions.length) return e.versions.map((v) => `${v.name} v${v.version}`).join(', ');
    if (e.kind === 'content_hash') return `Content ${e.value.slice(0, 16)}`;
    return e.whole_owner ? `Every repository of ${e.value}` : e.value;
}

/** The mark in one sentence. */
export function blockSentence(b: SkillBlockMark): string {
    const what = b.matched_by === 'files' ? 'A version with the same files' : b.matched_by === 'content_hash' ? 'This exact content' : `The repository ${b.value}`;
    return `${what} is on the block list: ${b.reason}`;
}

/** How far back the use records go, honestly: an empty answer is "no record", never "never used". */
export function recordsSentence(use: Pick<SkillUse, 'records'>): string {
    const days = use.records.log_days;
    const kept = 'Loads and script runs are kept as long as this tenant.';
    return days == null
        ? `${kept} Distributions, and loads by a caller without an identity, come from the proxy log, which is kept until somebody deletes it.`
        : `${kept} Distributions, and loads by a caller without an identity, come from the proxy log, which keeps ${days} days: older ones are not shown.`;
}

export function plural(n: number, one: string, many = `${one}s`): string {
    return `${n} ${n === 1 ? one : many}`;
}

/** Loads, runs and distributions of one line, without the zeros. */
export function countWords(u: { loads: number; script_runs: number; distributions: number }): string {
    const parts = [
        u.loads ? plural(u.loads, 'load') : '',
        u.script_runs ? plural(u.script_runs, 'script run') : '',
        u.distributions ? plural(u.distributions, 'distribution') : '',
    ].filter(Boolean);
    return parts.join(', ') || 'no record';
}

const CALLER_KIND: Record<NonNullable<SkillUseEntry['caller']>['kind'], string> = {
    agent: 'Agent', user: 'Person', api_key: 'API key', other: 'Caller',
};

export function callerWords(c: SkillUseEntry['caller']): string {
    if (!c) return 'A caller that was not recorded';
    return `${CALLER_KIND[c.kind]} ${c.name ?? `${c.id}${c.kind === 'other' ? '' : ' (deleted)'}`}`;
}

export function systemWords(s: SkillUseEntry['system']): string {
    if (!s) return 'Outside any AI System';
    return s.name ?? `${s.id} (deleted)`;
}
