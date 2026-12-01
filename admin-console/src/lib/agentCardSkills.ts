/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The skills of an agent card as the card editor edits them: what the card
 * publishes about each skill (its A2A v1.0 `AgentSkill`: id, name,
 * description, tags, ...) and the gateway's own settings of it (handler,
 * timeout, rate, data classification, risk classes, enabled), which the
 * Control Plane keeps beside the card as `skill_settings`, keyed by the skill
 * id. The card body never carries a setting: the Control Plane refuses a body
 * that does, and the gateway never publishes one.
 */

import type {
    AgentCardCapabilityHandlerType,
    AgentCardDetailResponse,
    AgentCardSkillSettings,
    AgentCardSkillSettingsMap,
    RiskClass,
} from './a2aTypes';
import { RISK_CLASSES } from './a2aTypes';

export interface SkillDraft {
    /** The skill's id in the card: the key of its settings. */
    id: string;
    name: string;
    description: string;
    handler_type: AgentCardCapabilityHandlerType | '';
    handler_ref: string;
    timeout_secs: number | '';
    rate_limit_per_hour: number | '';
    data_classification: string[];
    /** null: not declared (the gateway treats the risk as unknown); []: no risk. */
    risk_classes: RiskClass[] | null;
    enabled: boolean;
}

/** The members of an A2A v1.0 AgentSkill. */
const SKILL_MEMBERS = new Set([
    'id', 'name', 'description', 'tags', 'examples', 'inputModes', 'outputModes', 'securityRequirements',
]);

export function emptySkillDraft(): SkillDraft {
    return {
        id: '',
        name: '',
        description: '',
        handler_type: '',
        handler_ref: '',
        timeout_secs: '',
        rate_limit_per_hour: '',
        data_classification: [],
        risk_classes: null,
        enabled: true,
    };
}

function cardSkillEntries(cardJson: unknown): Array<Record<string, unknown>> {
    const skills = (cardJson as { skills?: unknown } | null | undefined)?.skills;
    return Array.isArray(skills)
        ? skills.filter((s): s is Record<string, unknown> => !!s && typeof s === 'object' && !Array.isArray(s))
        : [];
}

function riskClassesOf(value: unknown): RiskClass[] | null {
    if (!Array.isArray(value)) return null;
    const known = value.filter((v): v is RiskClass =>
        typeof v === 'string' && (RISK_CLASSES as readonly string[]).includes(v),
    );
    return known.length === value.length ? known : null;
}

/** The drafts of a stored card: its skills, each with its settings. */
export function skillDrafts(card: AgentCardDetailResponse | null): SkillDraft[] {
    if (!card) return [];
    const settings = card.skill_settings ?? {};
    return cardSkillEntries(card.card_json).map(skill => {
        const id = typeof skill.id === 'string' ? skill.id : '';
        const s: AgentCardSkillSettings = settings[id] ?? {};
        return {
            id,
            name: typeof skill.name === 'string' ? skill.name : '',
            description: typeof skill.description === 'string' ? skill.description : '',
            handler_type: s.handler_type === 'skill' || s.handler_type === 'multi_turn_demo' ? s.handler_type : '',
            handler_ref: s.handler_ref ?? '',
            timeout_secs: typeof s.timeout_secs === 'number' ? s.timeout_secs : '',
            rate_limit_per_hour: typeof s.rate_limit_per_hour === 'number' ? s.rate_limit_per_hour : '',
            data_classification: Array.isArray(s.data_classification) ? s.data_classification : [],
            risk_classes: riskClassesOf(s.risk_classes),
            enabled: s.enabled !== false,
        };
    });
}

/**
 * The card's `skills` as published: each draft's A2A members, keeping what
 * the editor does not edit (tags, examples, modes) from the entry of the same
 * id, and nothing else.
 */
export function publishedSkills(current: unknown, drafts: SkillDraft[]): Array<Record<string, unknown>> {
    const byId = new Map(cardSkillEntries(current).map(e => [String(e.id ?? ''), e]));
    return drafts
        .filter(d => d.id.trim() && d.name.trim())
        .map(d => {
            const kept = Object.fromEntries(
                Object.entries(byId.get(d.id) ?? {}).filter(([k]) => SKILL_MEMBERS.has(k)),
            );
            return {
                tags: [],
                ...kept,
                id: d.id,
                name: d.name,
                description: d.description,
            };
        });
}

/** The gateway's settings of the drafted skills, keyed by skill id; null: none. */
export function skillSettingsOf(drafts: SkillDraft[]): AgentCardSkillSettingsMap | null {
    const out: AgentCardSkillSettingsMap = {};
    for (const d of drafts) {
        if (!d.id.trim() || !d.name.trim()) continue;
        const entry: AgentCardSkillSettings = {};
        if (d.handler_type) {
            entry.handler_type = d.handler_type;
            entry.handler_ref = d.handler_ref.trim() || null;
        }
        if (d.timeout_secs !== '') entry.timeout_secs = d.timeout_secs;
        if (d.rate_limit_per_hour !== '') entry.rate_limit_per_hour = d.rate_limit_per_hour;
        if (d.data_classification.length > 0) entry.data_classification = d.data_classification;
        if (d.risk_classes !== null) entry.risk_classes = d.risk_classes;
        if (!d.enabled) entry.enabled = false;
        if (Object.keys(entry).length > 0) out[d.id] = entry;
    }
    return Object.keys(out).length > 0 ? out : null;
}

/**
 * The members an A2A v1.0 AgentCard must carry, filled in where the body has
 * none, and the members of other A2A versions the v1.0 card has no place for
 * removed: the body is saved as the card the gateway publishes.
 */
export function withV1Members(card: Record<string, unknown>): Record<string, unknown> {
    const out: Record<string, unknown> = { ...card };
    if (!out.capabilities || typeof out.capabilities !== 'object' || Array.isArray(out.capabilities)) {
        out.capabilities = {};
    }
    if (!Array.isArray(out.defaultInputModes)) out.defaultInputModes = ['text/plain'];
    if (!Array.isArray(out.defaultOutputModes)) out.defaultOutputModes = ['text/plain'];
    if (!Array.isArray(out.skills)) out.skills = [];
    if (typeof out.description !== 'string') out.description = '';
    if (Array.isArray(out.supportedInterfaces)) {
        delete out.url;
        delete out.additionalInterfaces;
        delete out.preferredTransport;
        delete out.protocolVersion;
    }
    delete out.region;
    return out;
}
