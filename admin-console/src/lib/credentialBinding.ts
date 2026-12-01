/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * An agent identity's credential binding: which credential forms
 * authenticate it, whatever the identity policy says.
 *
 *   any    every form the agent's issuer allows (the default)
 *   token  bearer tokens only: its certificates never authenticate alone
 *   mtls   only on a verified client certificate: its bearer tokens are
 *          refused even when they verify (unless sent on that connection)
 *   pop    only forms with proof of possession: a DPoP-bound Brutor token,
 *          an X.509-SVID, a bearer token on mutual TLS. The value for a
 *          high-risk system's agents
 *
 * A request in a form the binding does not admit is refused with 403
 * `CREDENTIAL_BINDING_REQUIRED`.
 */

import { getString, isRecord } from './narrow';
import type { ServerRefusal } from './serverRefusal';
import type { components } from './generated/control-plane-api';
import { EXCHANGE_ONLY_KINDS, workloadKindOf } from './workloadPresets';

/** Which credential forms authenticate an agent. */
export type CredentialBinding = components['schemas']['AgentIdentityCreateRequest']['credential_binding'] & string;

export const CREDENTIAL_BINDINGS = ['any', 'token', 'mtls', 'pop'] as const satisfies readonly CredentialBinding[];

export const DEFAULT_BINDING: CredentialBinding = 'any';

export const BINDING_LABELS: Record<CredentialBinding, string> = {
    any: 'Any form the issuer allows',
    token: 'Tokens only',
    mtls: 'Mutual TLS only',
    pop: 'Proof of possession only',
};

/** The forms each binding admits, in a few words. */
export const BINDING_ADMITS: Record<CredentialBinding, string> = {
    any: 'workload tokens, Brutor tokens (with or without DPoP), its X.509-SVID over mutual TLS',
    token: 'bearer tokens only (workload or Brutor, DPoP-bound or not); a certificate never authenticates alone',
    mtls: 'only a verified client certificate (alone, or with a token sent on that connection)',
    pop: 'a DPoP-bound Brutor token, its X.509-SVID, or a token on a verified mutual-TLS connection',
};

export function isCredentialBinding(value: unknown): value is CredentialBinding {
    return typeof value === 'string' && (CREDENTIAL_BINDINGS as readonly string[]).includes(value);
}

/** The binding of an agent identity record; `any` when it carries none. */
export function bindingOf(agent: unknown): CredentialBinding {
    const value = isRecord(agent) ? agent.credential_binding : undefined;
    return isCredentialBinding(value) ? value : DEFAULT_BINDING;
}

/**
 * Why `mtls` cannot be chosen for an agent of issuer `idp` with the pinned
 * claims given, or null when it can (the Control Plane's rule: a certificate
 * comes from a `spiffe` issuer with a trust bundle, never from an
 * exchange-only issuer, and carries no claims to pin). The Control Plane
 * judges again at the save (`credential_binding_unavailable`).
 */
export function mtlsUnavailable(idp: unknown, hasRequiredClaims: boolean): string | null {
    if (hasRequiredClaims) return 'A certificate carries no claims: remove the pinned claims to bind this agent to mutual TLS.';
    const kind = workloadKindOf(idp);
    if (kind !== null && (EXCHANGE_ONLY_KINDS as readonly string[]).includes(kind)) {
        return 'Its issuer’s credentials authenticate only at the token exchange: no certificate of it reaches the gateway.';
    }
    if (kind !== 'spiffe') return 'Only an agent of a SPIFFE issuer presents an X.509-SVID.';
    // A record that does not carry its sources is judged by the Control Plane at the save.
    const sources: unknown = isRecord(idp) ? idp.trust_bundle_sources : undefined;
    if (Array.isArray(sources) && sources.length === 0) return 'Its SPIFFE issuer has no trust bundle source: no certificate of it can be verified.';
    return null;
}

/** A sentence for the binding refusals of the agent identity routes, or null for another refusal. */
export function bindingRefusalSentence(refusal: ServerRefusal): string | null {
    switch (refusal.code) {
        case 'credential_binding_unavailable': {
            const reason = getString(refusal.context, 'reason');
            const binding = getString(refusal.context, 'binding') ?? 'mtls';
            const why =
                reason === 'no_trust_bundle'
                    ? 'its issuer is not a SPIFFE issuer with a trust bundle'
                    : reason === 'exchange_only_issuer'
                      ? 'its issuer’s credentials authenticate only at the token exchange'
                      : (reason ?? 'it cannot present that form');
            return `This agent cannot be bound to ${binding}: ${why}.`;
        }
        case 'credential_binding_conflicts_with_required_claims':
            return 'An agent bound to mutual TLS cannot pin claims: a certificate carries none.';
        default:
            return null;
    }
}
