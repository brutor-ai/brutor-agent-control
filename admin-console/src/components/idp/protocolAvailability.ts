/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Whether this console has the protocol of a stored identity provider.
 *
 * The console has two protocols: OIDC, and AWS IAM (a workload issuer that
 * agents authenticate with at the token exchange). A stored provider of another protocol
 * (SAML, which is not in this release) is shown, and that is all: the
 * Control Plane refuses (409 `identity_protocol_unavailable`) to change,
 * delete, test or discover it. The form and the list ask here, so they
 * agree on which providers those are.
 *
 * Every stored provider has a protocol (`idp_servers.protocol` is NOT NULL).
 * One that arrives without it is not taken for OIDC: it is shown
 * locked, like a provider of a protocol the console does not have.
 */

const AVAILABLE_PROTOCOLS: readonly string[] = ['oidc', 'aws_iam'];

/** What the console calls the protocol of a provider that arrived without one. */
export const NO_PROTOCOL = 'none';

/** The protocol of a stored `idp` when this console does not have it, else `null` (also for no provider at all). */
export function unavailableProtocol(idp: { protocol?: string | null } | null | undefined): string | null {
    if (!idp) return null;
    const stored = idp.protocol;
    if (!stored) return NO_PROTOCOL;
    return AVAILABLE_PROTOCOLS.includes(stored) ? null : stored;
}

/** Why nothing can be done with a provider of `protocol` here. */
export function unavailableProtocolReason(protocol: string): string {
    if (protocol === NO_PROTOCOL) return 'This identity provider states no protocol, so nothing can be done with it here.';
    return `This identity provider uses the protocol ${protocol}, which is not available in this edition.`;
}
