/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Which stored identity providers the console can act on. Every stored
 * provider has a protocol (`idp_servers.protocol` is NOT NULL): one
 * that arrives without it is not taken for OIDC.
 */

import { describe, expect, it } from 'vitest';

import { NO_PROTOCOL, unavailableProtocol, unavailableProtocolReason } from '../protocolAvailability';

describe('unavailableProtocol', () => {
    it('has OIDC and AWS IAM', () => {
        expect(unavailableProtocol({ protocol: 'oidc' })).toBeNull();
        expect(unavailableProtocol({ protocol: 'aws_iam' })).toBeNull();
    });

    it('names any other protocol', () => {
        expect(unavailableProtocol({ protocol: 'saml' })).toBe('saml');
        expect(unavailableProtocol({ protocol: 'OIDC' })).toBe('OIDC');
    });

    it('does not take a provider with no protocol for OIDC', () => {
        expect(unavailableProtocol({ protocol: null })).toBe(NO_PROTOCOL);
        expect(unavailableProtocol({ protocol: '' })).toBe(NO_PROTOCOL);
        expect(unavailableProtocol({})).toBe(NO_PROTOCOL);
        expect(unavailableProtocolReason(NO_PROTOCOL)).toBe(
            'This identity provider states no protocol, so nothing can be done with it here.',
        );
    });

    it('has nothing to say when there is no stored provider (a new one)', () => {
        expect(unavailableProtocol(null)).toBeNull();
        expect(unavailableProtocol(undefined)).toBeNull();
    });
});
