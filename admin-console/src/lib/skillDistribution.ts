/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Standard distribution of an Agent Skill version, as the console shows it:
 * the per-version switch (`/v1/admin/agent-skills/{id}/distribution`,
 * agent_skill:publish), admission's distribution clearance and why the
 * gateway does or does not distribute the version, and the tenant's MCP
 * Skills extension (Beta). Both editions (Community).
 */

import { requirementLabel, SCAN_STATE_LABELS, type ScanState, type Tone } from './skillAdmission';

/** One unsatisfied requirement of a clearance, as the Control Plane stored it. */
export interface ClearanceRefusal {
    requirement: string;
    state: string;
    detail?: string | null;
}

/** Admission's distribution decision for one content hash. */
export interface DistributionClearance {
    skill_id: string;
    content_hash: string;
    admitted: boolean;
    policy_version: number;
    scanner_versions: Record<string, string>;
    refused: ClearanceRefusal[];
    decided_at: string | null;
    valid_until: string | null;
    decided_by: string | null;
}

/** The version against the MCP Skills extension's per-skill limits. */
export interface McpLimits {
    resources: number;
    bytes: number;
    max_resources: number;
    max_bytes: number;
    within: boolean;
}

export type DistributionBlock = 'distribution_off' | 'not_published' | 'disabled' | 'admission_blocks';

/** What `GET|PUT /v1/admin/agent-skills/{id}/distribution` and `POST .../evaluate` answer. */
export interface DistributionState {
    skill_id: string;
    name: string;
    version: string;
    content_hash: string | null;
    bundle_digest: string | null;
    distribution_enabled: boolean;
    clearance: DistributionClearance | null;
    distributable: boolean;
    blocked_by: string[];
    mcp_limits: McpLimits | null;
}

/** `decided_by` of a clearance the Control Plane's sweep decided. */
export const SWEEP_DECIDER = 'system:clearance-sweep';

/** How long a forgotten clearance waits at most for the sweep, in seconds. */
export const SWEEP_INTERVAL_SECONDS = 15;

export const DISTRIBUTION_HELP =
    'Off by default: the version then runs only in Brutor\'s skill runner, where every execution is governed and '
    + 'recorded. On, the callers who may use this version (its name resolves to it for their group) may retrieve '
    + 'its complete files, SKILL.md and every script, resource and asset, over the MCP Skills extension (when the '
    + 'tenant has it on) and the Portal\'s local install. A distributed copy runs outside Brutor, on the host that '
    + 'retrieved it: its execution is unobserved. The gateway records each distribution as evidence '
    + '("distributed, execution unobserved") and sees nothing after it. A new version copies the switch.';

export const CLEARANCE_HELP =
    'Admission clears a version for distribution as it does for publication, except separation of duties: every '
    + 'required scan clean and current, an exception where one stands in, a trusted origin, under the policy in '
    + 'force. A required scanner\'s failure or stale evidence blocks distribution. The clearance is for this exact '
    + 'content hash and ages out with its evidence.';

export const CLEARANCE_RECOVERY_HELP =
    'New scan evidence, an exception granted or revoked, or a new policy version makes the gateway forget the '
    + 'clearance at once: the version is not distributed until admission decides again. The Control Plane decides '
    + `again on its own within ${SWEEP_INTERVAL_SECONDS} seconds (also after a scan the Core Gateway settled); `
    + '"Evaluate now" decides at once.';

export const BLOCK_WORDS: Record<DistributionBlock, string> = {
    distribution_off: 'Standard distribution is off for this version.',
    not_published: 'Only a published version is distributed.',
    disabled: 'The version is disabled.',
    admission_blocks: 'Admission does not clear this version for distribution.',
};

/** A reason the gateway does not distribute the version, in words. */
export function blockWords(code: string): string {
    return code in BLOCK_WORDS ? BLOCK_WORDS[code as DistributionBlock] : code;
}

/** One refused requirement of a clearance, in words. */
export function refusalWords(r: ClearanceRefusal): string {
    const state = r.state in SCAN_STATE_LABELS ? SCAN_STATE_LABELS[r.state as ScanState] : r.state;
    return `${requirementLabel(r.requirement)}: ${state}${r.detail ? ` (${r.detail})` : ''}`;
}

export interface ClearanceSummary {
    tone: Tone;
    headline: string;
}

/**
 * The clearance in one line. Only an admitted clearance reads as cleared;
 * while distribution is on and none is stored, the version is not
 * distributed (the sweep decides it again).
 */
export function clearanceSummary(state: DistributionState, now: Date = new Date()): ClearanceSummary {
    const c = state.clearance;
    if (!state.distribution_enabled) return { tone: 'neutral', headline: 'Not decided: standard distribution is off.' };
    if (!c) {
        return {
            tone: 'warn',
            headline: state.blocked_by.includes('not_published')
                ? 'Not decided: only a published version is cleared.'
                : `Not decided yet: not distributed until admission decides (within ${SWEEP_INTERVAL_SECONDS} seconds, or Evaluate now).`,
        };
    }
    if (!c.admitted) return { tone: 'bad', headline: 'Refused: admission does not clear this version for distribution.' };
    if (c.valid_until && new Date(c.valid_until) <= now) {
        return { tone: 'warn', headline: 'Lapsed: the evidence or exception it rests on ran out.' };
    }
    return {
        tone: 'ok',
        headline: c.valid_until
            ? `Cleared until ${new Date(c.valid_until).toLocaleString()} (when its evidence ages out).`
            : 'Cleared, with no time bound.',
    };
}

/** Who decided the clearance, in words. */
export function deciderWords(decidedBy: string | null): string {
    if (decidedBy === SWEEP_DECIDER) return 'the Control Plane (decided again on its own)';
    return decidedBy ?? 'unknown';
}

export const MCP_EXTENSION_HELP =
    'Beta, off by default. On, the tenant\'s Agent Skills MCP server also offers the MCP Skills extension '
    + '(io.modelcontextprotocol/skills, ext-skills v0.1.0): it declares the extension in server/discover, and an '
    + 'MCP host lists skills (skills/list), fetches one (skills/get) and reads its files (resources/directory/read, '
    + 'resources/read of skill:// URIs) to run them itself. The extension is read-only: nothing is written through '
    + 'it. Only versions whose standard distribution is on and that admission clears are served, to callers who '
    + 'may use them, and each one served is recorded as a distribution (execution unobserved). Off, none of it is '
    + 'offered and the server keeps only its governed tools, which run skills in Brutor\'s skill runner.';

/** Bytes in words (KiB / MiB), for the MCP limits. */
export function sizeWords(bytes: number): string {
    if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
    if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    return `${bytes} B`;
}
