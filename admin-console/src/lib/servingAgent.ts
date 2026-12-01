/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The agent identity that serves an agent card's agent. A delegation to the
 * card is bound to that identity's principal, so the gateway can hold the
 * delegate to the delegation depth it was called at; a card that names none
 * is refused as a delegation target wherever a depth limit applies. The
 * Control Plane takes an identity of the tenant that is neither deleted nor
 * revoked (a suspended one may serve), and refuses anything else with
 * `serving_agent_invalid` and the reason.
 */

import { serverRefusal } from './serverRefusal';

/** What a picker needs of an agent identity. */
export interface ServingAgentCandidate {
    id: string;
    name: string;
    status: string;
    revoked_at?: string | null;
    deleted_at?: string | null;
}

export interface ServingAgentOption {
    id: string;
    label: string;
}

/** The identities that may serve a card, in the order given. */
export function servingAgentOptions(agents: readonly ServingAgentCandidate[]): ServingAgentOption[] {
    return agents
        .filter((agent) => agent.status !== 'deleted' && !agent.deleted_at && !agent.revoked_at)
        .map((agent) => ({ id: agent.id, label: agent.status === 'suspended' ? `${agent.name} (suspended)` : agent.name }));
}

/** Why the Control Plane refused the serving agent, in words, or null for another failure. */
export function servingAgentRefusal(error: unknown): string | null {
    const refusal = serverRefusal(error);
    if (refusal?.code !== 'serving_agent_invalid') return null;
    const id = typeof refusal.context.serving_agent_id === 'string' ? refusal.context.serving_agent_id : 'chosen';
    switch (refusal.context.reason) {
        case 'not_found':
            return `There is no agent identity ${id} in this tenant. Pick one of its identities.`;
        case 'deleted':
            return `The agent identity ${id} is deleted. Pick a live identity.`;
        case 'revoked':
            return `The agent identity ${id} is revoked. Pick a live identity.`;
        default:
            return refusal.message ?? 'The Control Plane refused this serving agent identity.';
    }
}
