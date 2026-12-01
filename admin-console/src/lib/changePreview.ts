/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The words of a change preview (`components/ai-systems/ChangePreviewPanel.tsx`):
 * how each drafted operation reads, and what each case comparison means.
 * The comparison is the Control Plane's (`app/services/ai_system_change_preview.py`,
 * draft against base, step by step).
 */

import type { CaseChangeKind, ChangeOp, ChangeOpKind, ChangeOptions } from './aiSystemTypes';

/** How each operation reads in the form and in a drafted change. */
export const OP_LABELS: Record<ChangeOpKind, string> = {
    set_autonomy_level: 'Set the autonomy level',
    bind_llm_model: 'Bind a model',
    unbind_llm_model: 'Unbind a model',
    bind_server_config: 'Bind an MCP server',
    unbind_server_config: 'Unbind an MCP server',
    add_agent: 'Add an agent',
    remove_agent: 'Remove an agent',
    set_agent_default_deny: 'Change an agent’s default',
    add_agent_grant: 'Add an agent grant',
    remove_agent_grant: 'Remove an agent grant',
};

/** What each comparison means, worst first. */
export const CHANGE_LABELS: Record<CaseChangeKind, { label: string; hint: string; tone: string }> = {
    blocked: {
        label: 'Would be blocked',
        hint: 'A recorded step the configuration allows now, the change denies: the recorded path would be stopped there.',
        tone: 'border-red-200 bg-red-50 text-red-900',
    },
    held: {
        label: 'Would wait for approval',
        hint: 'A recorded step the change holds for a person’s approval.',
        tone: 'border-amber-200 bg-amber-50 text-amber-900',
    },
    unblocked: {
        label: 'Would be allowed',
        hint: 'A recorded step the configuration denies now, the change allows.',
        tone: 'border-sky-200 bg-sky-50 text-sky-900',
    },
    released: {
        label: 'No longer waits for approval',
        hint: 'A step the configuration holds for approval now, the change does not.',
        tone: 'border-sky-200 bg-sky-50 text-sky-900',
    },
    not_evaluated: {
        label: 'Not evaluated',
        hint: 'A side of the replay could not evaluate the case (its recorded steps are gone, or it was removed).',
        tone: 'border-default bg-surface-subtle text-secondary',
    },
    unchanged: {
        label: 'Unchanged',
        hint: 'Every recorded step is decided the same way with and without the change.',
        tone: 'border-default bg-surface-subtle text-secondary',
    },
};

export const CHANGE_ORDER: CaseChangeKind[] = ['blocked', 'held', 'unblocked', 'released', 'not_evaluated', 'unchanged'];

/** One line for a drafted operation. */
export function describeOp(op: ChangeOp, options: ChangeOptions | null): string {
    const name = (id: string, lists: ({ id: string; name?: string | null }[] | undefined)[]) =>
        lists.flatMap((l) => l ?? []).find((x) => x.id === id)?.name ?? id;
    const models = [options?.bound_models, options?.other_models];
    const servers = [options?.bound_server_configs, options?.other_server_configs];
    const agents = [options?.agents, options?.other_agents];
    switch (op.op) {
        case 'set_autonomy_level':
            return `Autonomy level: ${op.level ?? 'inherit'}`;
        case 'bind_llm_model':
            return `Bind model ${name(op.llm_model_id, models)}`;
        case 'unbind_llm_model':
            return `Unbind model ${name(op.llm_model_id, models)}`;
        case 'bind_server_config':
            return `Bind MCP server ${name(op.server_config_id, servers)}`;
        case 'unbind_server_config':
            return `Unbind MCP server ${name(op.server_config_id, servers)}`;
        case 'add_agent':
            return `Add agent ${name(op.agent_id, agents)}`;
        case 'remove_agent':
            return `Remove agent ${name(op.agent_id, agents)}`;
        case 'set_agent_default_deny':
            return `${name(op.agent_id, agents)}: ${op.default_deny ? 'deny' : 'allow'} what no grant matches`;
        case 'add_agent_grant':
            return `${name(op.agent_id, agents)}: ${op.effect} ${op.action_type} ${op.target}`;
        case 'remove_agent_grant':
            return `Remove grant ${op.grant_id}`;
    }
}

