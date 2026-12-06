/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What a routing group's fallback list can name, and how the Control Plane's
 * refusal of a list reads.
 *
 * A list holds routing groups and models, each by id and in the order tried.
 * The console offers the models that can be tried at all; whether the gateway
 * can forward to one (a cloud model it serves only when a request names it)
 * is the Control Plane's to say, and its refusal is shown in words.
 */

import { getNumber, getRecord, getString } from '../../../lib/narrow';

export type FallbackKind = 'RoutingGroup' | 'Model';

export interface FallbackOption {
    kind: FallbackKind;
    id: string;
    name: string;
}

export const FALLBACK_FIELD_LABELS: Record<string, string> = {
    fallback_models: 'General Fallbacks',
    context_window_fallbacks: 'Context Window Fallbacks',
    content_policy_fallbacks: 'Content Policy Fallbacks',
    default_fallbacks: 'Default Fallbacks',
};

interface ModelLike {
    id: string;
    name?: string;
    mode?: string;
    enabled?: boolean;
    retire_date?: string | null;
}

/**
 * The targets a group's fallback lists may name: every other routing group,
 * and every model the gateway serves that is a real deployment. Not offered:
 * the group itself, a routing group's virtual model (name the group), a
 * disabled model and a retired one (the Control Plane refuses both).
 */
export function fallbackOptions(
    groups: { id: string; name: string }[],
    models: ModelLike[],
    ownGroupId: string | undefined,
    today: Date = new Date(),
): FallbackOption[] {
    const day = today.toISOString().slice(0, 10);
    return [
        ...groups
            .filter(g => g.id !== ownGroupId)
            .map((g): FallbackOption => ({ kind: 'RoutingGroup', id: g.id, name: g.name || g.id })),
        ...models
            .filter(m => m.mode !== 'routing' && m.enabled !== false && !(m.retire_date && m.retire_date <= day))
            .map((m): FallbackOption => ({ kind: 'Model', id: m.id, name: m.name || m.id })),
    ];
}

/**
 * The Control Plane's 422 on a fallback list ("<field>: <why>"), put with the
 * name of the list as the form shows it. `undefined` when the refusal is not
 * about a fallback list.
 */
export function fallbackRefusalText(error: unknown): string | undefined {
    if (getNumber(error, 'status') !== 422) return undefined;
    const said = getString(getRecord(error, 'details'), 'detail') ?? getString(error, 'message');
    const match = said === undefined ? null : /^(\w+): (.+)$/s.exec(said);
    const label = match ? FALLBACK_FIELD_LABELS[match[1]] : undefined;
    if (!match || !label) return undefined;
    const why = match[2];
    if (why.startsWith('unsupported_provider_api')) return undefined; // worded by modelSaveRefusalText
    return `${label}: ${why}. Nothing was saved.`;
}
