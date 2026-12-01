/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The constraints an agent grant may carry.
 *
 * The Control Plane says which constraints a grant of each action type
 * takes and which risk classes `deny_tool_risk` names (with the grants), and
 * refuses a constraint it would not enforce with `grant_constraints_invalid`
 * and its problems per key. The gateway reads a stored constraint with the
 * same rules and denies the grant when it cannot (fail closed), so the
 * console sends what was entered and shows the Control Plane's answer beside
 * the field, rather than judging the value itself.
 */

import { getArray, getBoolean, getRecord, getString, isRecord } from './narrow';
import { serverRefusal } from './serverRefusal';

/** What the Control Plane answers about constraints with an agent's grants. */
export interface GrantConstraintVocabulary {
    /** The constraint keys a grant of each action type takes. */
    keys: Readonly<Record<string, readonly string[]>>;
    /** The risk classes `deny_tool_risk` may name. */
    riskClasses: readonly string[];
}

const stringList = (value: unknown): string[] | null =>
    Array.isArray(value) && value.every((item): item is string => typeof item === 'string') ? value : null;

/** The vocabulary of the grants' answer, or null when it does not carry it. */
export function grantConstraintVocabularyOf(answer: unknown): GrantConstraintVocabulary | null {
    const byType = getRecord(answer, 'grant_constraint_keys');
    const riskClasses = stringList(getArray(answer, 'risk_classes'));
    if (byType === undefined || riskClasses === null) return null;
    const keys: Record<string, string[]> = {};
    for (const [actionType, list] of Object.entries(byType)) {
        const read = stringList(list);
        if (read === null) return null;
        keys[actionType] = read;
    }
    return { keys, riskClasses };
}

/** What an administrator entered, as the form holds it. */
export interface ConstraintDraft {
    denyToolRisk: string[];
    rateMax: string;
    rateWindow: 'hour' | 'day' | 'month';
    /** 0 Sunday … 6 Saturday. */
    days: number[];
    /** HH:MM, or '' for none. */
    start: string;
    end: string;
    maxDelegationDepth: string;
}

export const EMPTY_CONSTRAINT_DRAFT: ConstraintDraft = {
    denyToolRisk: [],
    rateMax: '',
    rateWindow: 'hour',
    days: [],
    start: '',
    end: '',
    maxDelegationDepth: '',
};

export const RATE_WINDOWS: readonly ConstraintDraft['rateWindow'][] = ['hour', 'day', 'month'];

export const DAY_NAMES = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'] as const;

/** A whole number as typed, or the text itself, which the Control Plane then refuses in words. */
const numberOrText = (text: string): number | string => (/^\d+$/.test(text.trim()) ? Number(text.trim()) : text.trim());

/**
 * The `constraints` of a new grant: each constraint entered that the action
 * type takes (`allowed`), or null when there is none.
 */
export function constraintsFromDraft(draft: ConstraintDraft, allowed: readonly string[]): Record<string, unknown> | null {
    const out: Record<string, unknown> = {};
    if (allowed.includes('deny_tool_risk') && draft.denyToolRisk.length > 0) out.deny_tool_risk = [...draft.denyToolRisk];
    if (allowed.includes('rate') && draft.rateMax.trim() !== '') out.rate = { max: numberOrText(draft.rateMax), window: draft.rateWindow };
    if (allowed.includes('time_window')) {
        const window: Record<string, unknown> = {};
        if (draft.days.length > 0) window.days = [...draft.days].sort((a, b) => a - b);
        if (draft.start) window.start = draft.start;
        if (draft.end) window.end = draft.end;
        if (Object.keys(window).length > 0) out.time_window = window;
    }
    if (allowed.includes('max_delegation_depth') && draft.maxDelegationDepth.trim() !== '') {
        out.max_delegation_depth = numberOrText(draft.maxDelegationDepth);
    }
    return Object.keys(out).length > 0 ? out : null;
}

/**
 * The problems of a save refused for its constraints, per constraint
 * (`rate.max` is a problem of `rate`, said as "max …"); null when the error
 * is another refusal.
 */
export function constraintFieldProblems(error: unknown): Record<string, string[]> | null {
    const refusal = serverRefusal(error);
    if (refusal?.code !== 'grant_constraints_invalid') return null;
    const out: Record<string, string[]> = {};
    for (const item of Array.isArray(refusal.context.problems) ? (refusal.context.problems as unknown[]) : []) {
        if (!isRecord(item) || typeof item.key !== 'string' || typeof item.problem !== 'string') continue;
        const [field, ...rest] = item.key.split('.');
        const text = rest.length > 0 ? `${rest.join('.')} ${item.problem}` : item.problem;
        (out[field] ??= []).push(text);
    }
    return out;
}

/** A risk class in words: `open_world` → "open world". */
export const riskClassWords = (riskClass: string): string => riskClass.replace(/_/g, ' ');

/** A risk class as a checkbox label: `read_only` → "Read only". */
export const riskClassLabel = (riskClass: string): string => {
    const words = riskClassWords(riskClass);
    return words.charAt(0).toUpperCase() + words.slice(1);
};

const listWords = (items: string[]): string =>
    items.length <= 1 ? (items[0] ?? '') : `${items.slice(0, -1).join(', ')} or ${items[items.length - 1]}`;

const WINDOW_WORDS: Record<string, string> = { hour: 'an hour', day: 'a day', month: 'a month' };

/** A grant's stored constraints, one sentence each; a constraint the console has no words for is shown as stored. */
export function describeConstraints(constraints: unknown): string[] {
    if (!isRecord(constraints)) return [];
    return Object.entries(constraints).map(([key, value]) => {
        if (key === 'deny_tool_risk') {
            const classes = stringList(value);
            if (classes) return `Refuses targets that are ${listWords(classes.map(riskClassWords))}, and targets whose risk is not known`;
        }
        if (key === 'rate' && isRecord(value) && typeof value.max === 'number') {
            const window = typeof value.window === 'string' ? value.window : 'hour';
            return `At most ${value.max} ${value.max === 1 ? 'call' : 'calls'} ${WINDOW_WORDS[window] ?? `per ${window}`}`;
        }
        if (key === 'time_window' && isRecord(value)) {
            const days = Array.isArray(value.days)
                ? value.days.filter((d): d is number => typeof d === 'number' && d >= 0 && d <= 6).map((d) => DAY_NAMES[d])
                : [];
            const start = typeof value.start === 'string' ? value.start : null;
            const end = typeof value.end === 'string' ? value.end : null;
            const hours = start || end ? `${start ?? '00:00'}–${end ?? '24:00'}` : '';
            return `Only ${[days.join(', '), hours].filter(Boolean).join(', ')}`;
        }
        if (key === 'max_delegation_depth' && typeof value === 'number') return `Delegation depth at most ${value}`;
        return `${key}: ${JSON.stringify(value)}`;
    });
}

/** A tool an `mcp_tool` grant can name, as its server reports it. */
export interface McpToolChoice {
    name: string;
    description: string;
}

/**
 * An MCP server of the tenant, with the tools an `mcp_tool` grant on it can
 * name. A grant's target is `<serverId>/<tool>`: a tool of the same name on
 * another server is another target.
 */
export interface McpToolServer {
    serverId: string;
    serverName: string;
    system: boolean;
    tools: McpToolChoice[];
}

/** The servers and tools the grants' answer lists, or null when it lists none (or not in this shape). */
export function mcpToolServersOf(answer: unknown): McpToolServer[] | null {
    const list = getArray(answer, 'mcp_tool_servers');
    if (list === undefined) return null;
    const out: McpToolServer[] = [];
    for (const item of list) {
        const serverId = getString(item, 'server_id');
        // A server id never holds the separator; one that does cannot be named.
        if (!serverId || serverId.includes('/')) return null;
        const tools: McpToolChoice[] = [];
        for (const t of getArray(item, 'tools') ?? []) {
            const name = getString(t, 'name');
            if (name) tools.push({ name, description: getString(t, 'description') ?? '' });
        }
        out.push({
            serverId,
            serverName: getString(item, 'server_name') ?? serverId,
            system: getBoolean(item, 'system') === true,
            tools,
        });
    }
    return out;
}

/** The `mcp_tool` grant target naming `tool` (a name or glob) of the server `serverId` (an id or `*`). */
export function mcpToolTarget(serverId: string, tool: string): string {
    return `${serverId}/${tool}`;
}

/**
 * The `(server, tool)` parts of an `mcp_tool` grant target, or null for one
 * that names no server (the Control Plane refuses it, and the gateway denies
 * with a stored one).
 */
export function mcpToolTargetParts(target: string): { server: string; tool: string } | null {
    const at = target.indexOf('/');
    if (at <= 0 || at === target.length - 1) return null;
    return { server: target.slice(0, at), tool: target.slice(at + 1) };
}
