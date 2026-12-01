/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Every reason code the Control Plane's credential form registry answers has
 * words in the console: why an agent cannot present a form
 * (`AGENT_REASONS`) and why the installation does not offer one
 * (`NOT_OFFERED_REASONS`). The registry's lists are read from the Control
 * Plane beside the console where it defines them; the console's own copy of
 * them must then be the same, so a code added there fails here until it has
 * words.
 */

import { readFileSync, existsSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { AGENT_FORM_REASONS, NOT_OFFERED_REASONS, agentFormReasonText, notOfferedText, type FormOffer } from '../credentialForms';
import { siblingRepository } from '../../../scripts/sibling-repositories.mjs';

/** The registry's lists as the console knows them. */
const AGENT_CODES = [
    'no_api_key',
    'no_network_bound_key',
    'no_workload_issuer',
    'exchange_only_issuer',
    'no_audiences',
    'issuer_not_spiffe',
    'no_trust_bundle_source',
    'trust_bundle_distrusted',
    'subject_not_spiffe_id',
    'required_claims_present',
    'binding_excludes_form',
    'issuer_not_allowed',
    'form_not_offered',
    'check_failed',
];
const NOT_OFFERED_CODES = ['token_exchange_not_signing', 'dpop_unavailable', 'no_certificate_listener', 'forwarded_self_test', 'core_unreachable', 'offer_check_failed'];

/** The codes of a tuple of string constants (`NAME: Tuple[str, ...] = (A, B)`) in the registry module, or null when it defines none. */
function tupleCodes(source: string, tuple: string): string[] | null {
    const body = new RegExp(`^${tuple}: Tuple\\[str, \\.\\.\\.\\] = \\(([^)]*)\\)`, 'm').exec(source)?.[1];
    if (body === undefined) return null;
    const constants = Object.fromEntries([...source.matchAll(/^([A-Z_]+) = "([a-z_]+)"$/gm)].map((m) => [m[1], m[2]]));
    return body
        .split(',')
        .map((name) => name.trim())
        .filter(Boolean)
        .map((name) => constants[name] ?? name);
}

const { root } = siblingRepository('control-plane');
const module = root ? path.join(root, 'app/services/credential_forms.py') : null;
const source = module && existsSync(module) ? readFileSync(module, 'utf8') : '';
const controlAgent = tupleCodes(source, 'AGENT_REASONS');
const controlNotOffered = tupleCodes(source, 'NOT_OFFERED_REASONS');

const offer = (reason: string): FormOffer => ({ form: 'x', level: 'workload_pop', credential_kind: 'x', label: 'x', offered: false, not_offered_reason: reason });

describe('the reason codes of the credential form registry', () => {
    it('each has words of its own: why an agent cannot present a form', () => {
        expect(AGENT_CODES.filter((code) => !AGENT_FORM_REASONS[code] || agentFormReasonText([code]) === code)).toEqual([]);
    });

    it('each has words of its own: why the installation does not offer a form', () => {
        expect(NOT_OFFERED_CODES.filter((code) => !NOT_OFFERED_REASONS[code] || notOfferedText(offer(code), null) === code)).toEqual([]);
    });

    it('says precisely what the codes of a failed check and of DPoP mean', () => {
        expect(agentFormReasonText(['check_failed'])).toMatch(/could not be checked/);
        expect(agentFormReasonText(['no_network_bound_key'])).toMatch(/network-bound API key/);
        expect(notOfferedText(offer('dpop_unavailable'), null)).toMatch(/cannot accept DPoP proofs .*nonce key/);
        expect(notOfferedText(offer('offer_check_failed'), null)).toMatch(/could not be checked/);
    });

    // Before the registry defines its lists (the Control Plane beside the
    // console is older than this console), there is nothing to compare.
    it.skipIf(controlAgent === null || controlNotOffered === null)('are the lists the Control Plane beside the console defines', () => {
        expect(controlAgent).toEqual(AGENT_CODES);
        expect(controlNotOffered).toEqual(NOT_OFFERED_CODES);
    });

    it('reads a tuple of the registry module', () => {
        const sample = ['A = "a_code"', 'B = "b_code"', 'LIST: Tuple[str, ...] = (', '    A,', '    B,', ')'].join('\n');
        expect(tupleCodes(sample, 'LIST')).toEqual(['a_code', 'b_code']);
        expect(tupleCodes(sample, 'MISSING')).toBeNull();
    });
});
