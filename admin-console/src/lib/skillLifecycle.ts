/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Agent Skill lifecycle as the Control Plane serves it: revoking a version,
 * the versions of a name, which one the name reaches and why, the tenant's
 * active version (the rollback) and per-group pins.
 *
 * The answers are read at the boundary (`lib/narrow.ts`) into the types
 * here; the bodies sent are checked against the generated contract.
 */

import type { SkillStatus } from './agentSkillTypes';

/** Revocation needs the permission to edit a skill, so an emergency withdrawal is never harder to reach than an edit. */
export const SKILL_REVOKE = 'agent_skill:update';
/** The longest revocation reason the Control Plane takes. */
export const REVOCATION_REASON_MAX_LENGTH = 2000;

// ---------------------------------------------------------------------------
// Versions of a name
// ---------------------------------------------------------------------------

export interface VersionAssignment {
    group_id: string;
    /** The group's assignment of this version pins it for the group. */
    version_pinned: boolean;
}

export interface SkillVersionRow {
    skill_id: string;
    version: string;
    status: SkillStatus;
    enabled: boolean;
    content_hash: string | null;
    published_at: string | null;
    deprecated_at: string | null;
    deprecation_reason: string | null;
    revoked_at: string | null;
    revoked_by: string | null;
    revocation_reason: string | null;
    assignments: VersionAssignment[];
}

/** The tenant's active version of a name. `servable` is false for a version that is revoked, deprecated or disabled. */
export interface ActiveSelection {
    skill_name: string;
    skill_id: string;
    selected_by: string | null;
    selected_at: string | null;
    reason: string | null;
    version: string;
    status: SkillStatus;
    servable: boolean;
}

/** A group's pin. A pin on a version that is not servable leaves the name unavailable to the group. */
export interface SkillPin {
    group_id: string;
    skill_id: string;
    version: string;
    status: SkillStatus;
    servable: boolean;
}

/** `GET /v1/admin/skill-versions/{name}`: every version (highest first), the selection and the pins. */
export interface SkillVersionsView {
    name: string;
    versions: SkillVersionRow[];
    active: ActiveSelection | null;
    pins: SkillPin[];
}

/** `PUT|DELETE /v1/admin/skill-versions/{name}/active`. */
export interface SelectionResult {
    name: string;
    active: ActiveSelection | null;
    previous_skill_id: string | null;
}

/** `PUT|DELETE /v1/admin/skill-versions/{name}/pins/{group_id}`. */
export interface PinResult {
    name: string;
    group_id: string;
    skill_id: string | null;
    previous_skill_id: string | null;
}

/** What a revocation did beyond the version: the work it cancelled and the approvals it voided. */
export interface RevocationEffects {
    cancelled_execution_ids: string[];
    voided_approval_ids: string[];
    /** Groups whose pin names the revoked version: the name is unavailable to them until the pin is moved. */
    pinned_group_ids: string[];
    was_active: boolean;
}

export interface RevokeResult<S> {
    skill: S;
    revocation: RevocationEffects;
}

// ---------------------------------------------------------------------------
// Which version a name reaches, and why
// ---------------------------------------------------------------------------

export type ResolutionReason = 'group_pin' | 'active_version' | 'highest_semver' | 'unavailable';

export interface Resolution {
    reason: ResolutionReason;
    /** The version reached; null when `unavailable` and none is. */
    version: SkillVersionRow | null;
    /** A sentence: why this version. */
    why: string;
}

/** Whether a name reaches a version at all: published and enabled. */
export function servableByName(v: Pick<SkillVersionRow, 'status' | 'enabled'>): boolean {
    return v.status === 'published' && v.enabled;
}

const SEMVER = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$/;

/** Semantic-version order (a pre-release sorts below its release); a non-semver string sorts below every semver, then by text. */
export function compareSemver(a: string, b: string): number {
    const ma = SEMVER.exec(a);
    const mb = SEMVER.exec(b);
    if (!ma || !mb) {
        if (ma) return 1;
        if (mb) return -1;
        return a < b ? -1 : a > b ? 1 : 0;
    }
    for (let i = 1; i <= 3; i += 1) {
        const d = Number(ma[i]) - Number(mb[i]);
        if (d !== 0) return d < 0 ? -1 : 1;
    }
    const pa = ma[4];
    const pb = mb[4];
    if (pa === undefined && pb === undefined) return 0;
    if (pa === undefined) return 1;
    if (pb === undefined) return -1;
    const ia = pa.split('.');
    const ib = pb.split('.');
    for (let i = 0; i < Math.max(ia.length, ib.length); i += 1) {
        const x = ia[i];
        const y = ib[i];
        if (x === undefined) return -1;
        if (y === undefined) return 1;
        const nx = /^\d+$/.test(x);
        const ny = /^\d+$/.test(y);
        if (nx && ny) {
            const d = Number(x) - Number(y);
            if (d !== 0) return d < 0 ? -1 : 1;
        } else if (nx !== ny) {
            return nx ? -1 : 1;
        } else if (x !== y) {
            return x < y ? -1 : 1;
        }
    }
    return 0;
}

/**
 * The version `name` reaches, and why: a pin of the group first, then the
 * tenant's active version, then the highest semantic version among the
 * published, enabled versions (assigned to the group when one is given).
 *
 * A pin or a selection that names a version that is not servable does not
 * fall through: the name is unavailable where it applies, until it is moved.
 */
export function resolveName(view: SkillVersionsView, groupId: string | null): Resolution {
    const byId = new Map(view.versions.map((v) => [v.skill_id, v]));
    if (groupId !== null) {
        const pin = view.pins.find((p) => p.group_id === groupId);
        if (pin) {
            const row = byId.get(pin.skill_id) ?? null;
            if (!pin.servable) {
                return {
                    reason: 'unavailable',
                    version: row,
                    why: `The group pins v${pin.version}, which is ${pin.status}: the name is unavailable to the group until the pin is moved or removed.`,
                };
            }
            return { reason: 'group_pin', version: row, why: `The group pins v${pin.version}.` };
        }
    }
    const active = view.active;
    if (active) {
        const row = byId.get(active.skill_id) ?? null;
        const assigned = groupId === null || (row?.assignments.some((a) => a.group_id === groupId) ?? false);
        if (!active.servable) {
            return {
                reason: 'unavailable',
                version: row,
                why: `The active version v${active.version} is ${active.status}: the name is unavailable until another version is selected or the selection is cleared.`,
            };
        }
        if (assigned) return { reason: 'active_version', version: row, why: `v${active.version} is the tenant's active version.` };
    }
    const candidates = view.versions
        .filter((v) => servableByName(v) && (groupId === null || v.assignments.some((a) => a.group_id === groupId)))
        .sort((x, y) => compareSemver(y.version, x.version));
    const top = candidates[0];
    if (top) {
        return { reason: 'highest_semver', version: top, why: `No pin or selection applies: v${top.version} is the highest published version${groupId ? ' assigned to the group' : ''}.` };
    }
    return { reason: 'unavailable', version: null, why: `No published, enabled version${groupId ? ' is assigned to the group' : ''}: the name reaches nothing.` };
}

/** The group's own pin on the name, if it has one (an ancestor group's pin applies to this group too, and is not looked for here). */
export function groupPin(view: SkillVersionsView, groupId: string): SkillPin | null {
    return view.pins.find((p) => p.group_id === groupId) ?? null;
}

/** A version's pins: the groups whose assignment of it pins it. */
export function pinnedGroups(v: SkillVersionRow): string[] {
    return v.assignments.filter((a) => a.version_pinned).map((a) => a.group_id);
}

/** A version the name reaches through a pin or the selection cannot be deprecated or archived until that is moved. */
export function versionInUse(view: SkillVersionsView, skillId: string): boolean {
    return view.active?.skill_id === skillId || view.pins.some((p) => p.skill_id === skillId);
}

// ---------------------------------------------------------------------------
// Revoked state
// ---------------------------------------------------------------------------

export interface RevocationInfo {
    revoked_at?: string | null;
    revoked_by?: string | null;
    revocation_reason?: string | null;
}

/** "Revoked 25 Nov 2026 by alice: reason". */
export function revocationSentence(r: RevocationInfo, locale?: string): string {
    const at = r.revoked_at ? new Date(r.revoked_at).toLocaleString(locale) : 'at an unknown time';
    return `Revoked ${at} by ${r.revoked_by ?? 'an unknown administrator'}: ${r.revocation_reason ?? 'no reason recorded'}`;
}

// ---------------------------------------------------------------------------
// Refusals, in words
// ---------------------------------------------------------------------------

export const SKILL_VERSION_IN_USE = 'skill_version_in_use';

const REFUSAL_WORDS: Record<string, string> = {
    skill_version_in_use:
        'This version is pinned by a group or is the active version of its name, so it cannot be deprecated or archived: '
        + 'callers reaching the name through that pin or selection would be left without it. Move the pin or the selection to another published version first (Versions tab).',
    skill_version_not_published: 'Only a published version can be pinned or selected.',
    skill_version_not_assigned: 'The version must be assigned to the group before the group can pin it (Access Control tab of the version).',
    skill_revoke_refused: 'This version cannot be revoked: a draft or validated version was never served, and a revoked one is already final.',
    skill_pin_refused: 'The pin was refused.',
};

/** The sentence for a coded refusal of a lifecycle write, or the server's own message. */
export function lifecycleRefusalWords(code: string | undefined, message: string | undefined, fallback: string): string {
    return (code ? REFUSAL_WORDS[code] : undefined) ?? message ?? fallback;
}
