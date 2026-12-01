/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Trust bundles of a SPIFFE identity provider as the console reads them: the
 * provider's sources, quorum, grace and revocation mode; the status one
 * gateway replica reports (the provider's state, each source's, the merged
 * authorities); the bootstrap PEM rule of an https_spiffe source; what a
 * re-trust must restate; and every refusal in words.
 */

import { describe, expect, it } from 'vitest';

import {
    BUNDLE_STATE_LABELS,
    IDP_BUNDLE_STATES,
    REVOCATION_MODE_CONSEQUENCES,
    bootstrapRule,
    graceParts,
    graceSeconds,
    graceText,
    idpTrustOf,
    parseTrustBundleStatus,
    retrustMaterial,
    staleAtOf,
    isTrustBundleRefusal,
    trustBundleRefusalSentence,
    verifyCertificateResultOf,
} from '../trustBundles';
import { AUTH, SPIRE_IDP, STATUS } from '../../test/idp/trustBundleFixtures';

describe('the trust configuration of a provider', () => {
    it('reads the sources, the quorum, the grace and the revocation mode', () => {
        const trust = idpTrustOf(SPIRE_IDP);
        expect(trust).toMatchObject({ idp_id: 'spire', trust_domain: 'example.org', grace_s: 5400, quorum: 2, revocation_mode: 'require', distrust: null });
        expect(trust.sources.map((s) => s.kind)).toEqual(['https_spiffe', 'pem', 'https_web', 'https_spiffe']);
        expect(trust.sources[0].bootstrap_summary).toEqual([{ ...AUTH, sources: null }]);
        expect(trust.sources[1].pem_summary?.[0].sha256).toBe(AUTH.sha256);
    });

    it('defaults a provider without trust fields to 4 hours of grace, quorum 1 and revocation where published', () => {
        expect(idpTrustOf({ id: 'x' })).toMatchObject({ grace_s: 14400, quorum: 1, revocation_mode: 'if_published', sources: [] });
    });

    it('reads a distrust with who, when and why', () => {
        const trust = idpTrustOf({ ...SPIRE_IDP, trust_bundle_distrusted_at: '2026-11-22T10:00:00Z', trust_bundle_distrusted_by: 'admin', trust_bundle_distrust_reason: 'CA key leaked' });
        expect(trust.distrust).toEqual({ at: '2026-11-22T10:00:00Z', by: 'admin', reason: 'CA key leaked' });
    });

    it('refuses a source it cannot read rather than leave it out (a re-trust restates every source)', () => {
        expect(() => idpTrustOf({ ...SPIRE_IDP, trust_bundle_sources: [{ id: 'tbsrc-9', kind: 'ldap' }] })).toThrow(/could not be read/);
    });
});

describe('the grace', () => {
    it('is hours and minutes, from 0 to 24 hours', () => {
        expect(graceParts(14400)).toEqual({ hours: 4, minutes: 0 });
        expect(graceParts(5400)).toEqual({ hours: 1, minutes: 30 });
        expect(graceSeconds(1, 30)).toBe(5400);
        expect(graceSeconds(24, 0)).toBe(86400);
        expect(graceSeconds(24, 1)).toBeNull();
        expect(graceSeconds(1, 60)).toBeNull();
        expect(graceSeconds(-1, 0)).toBeNull();
    });

    it('explains 0 as failing closed at the first failed refresh', () => {
        expect(graceText(0)).toMatch(/fail closed at the first failed refresh/);
        expect(graceText(5400)).toBe('1 h 30 min');
    });
});

describe('the revocation modes', () => {
    it('state their consequence', () => {
        expect(REVOCATION_MODE_CONSEQUENCES.if_published).toMatch(/name an OCSP responder or a CRL must have a fresh good status; others are judged by their lifetime/);
        expect(REVOCATION_MODE_CONSEQUENCES.require).toMatch(/certificates that name none are refused/);
    });
});

describe('the bootstrap PEM of an https_spiffe source', () => {
    it('is required for an endpoint in the provider\'s own trust domain', () => {
        expect(bootstrapRule('spiffe://example.org/spire/server', 'example.org')).toEqual({ kind: 'required' });
    });
    it('is refused for an endpoint in another trust domain, which that domain\'s provider verifies', () => {
        expect(bootstrapRule('spiffe://partner.test/bundle', 'example.org')).toEqual({ kind: 'forbidden', trustDomain: 'partner.test' });
    });
    it('is unknown until the endpoint ID is a SPIFFE ID with a path', () => {
        expect(bootstrapRule('spiffe://example.org', 'example.org')).toEqual({ kind: 'unknown' });
        expect(bootstrapRule('https://x', 'example.org')).toEqual({ kind: 'unknown' });
    });
});

describe('a re-trust', () => {
    it('restates the PEM of every PEM source and the bootstrap of every own-domain https_spiffe source, and nothing else', () => {
        const need = retrustMaterial(idpTrustOf(SPIRE_IDP)).map((m) => [m.source.id, m.field]);
        expect(need).toEqual([
            ['tbsrc-1', 'bootstrap_pem'],
            ['tbsrc-2', 'pem'],
        ]);
    });
});

describe('the status one gateway instance reports', () => {
    it('reads the provider\'s state, each source, the merged authorities, the revocation caches and the denials', () => {
        const s = parseTrustBundleStatus(STATUS);
        expect(s.state).toBe('grace');
        expect(s.instance_id).toBe('core-1');
        expect(s.authorities[0].sources).toBe(2);
        expect(s.jwt_authorities[0]).toMatchObject({ kid: 'k1', sources: 1 });
        expect(s.jwt_kid_conflicts).toEqual(['k2']);
        expect(s.sources[0]).toMatchObject({ state: 'grace', verified_with: 'latest', last_error: 'fetch_failed' });
        expect(s.revocation?.crls[0].entries).toBe(3);
        expect(s.revocation?.ocsp?.cached_responses).toBe(12);
        expect(s.denials).toBe(4);
    });

    it('does not show a state it does not know as a known one', () => {
        const s = parseTrustBundleStatus({ ...STATUS, state: 'mystery' });
        expect(s.state).toBeNull();
        expect(s.raw_state).toBe('mystery');
        expect(parseTrustBundleStatus(STATUS).sources[3]).toMatchObject({ state: null, raw_state: 'sideways' });
    });

    it('goes stale at the earliest stale time of its sources in grace', () => {
        expect(staleAtOf(parseTrustBundleStatus(STATUS))).toBe('2026-11-22T11:00:00Z');
    });

    it('knows every state of a provider', () => {
        expect([...IDP_BUNDLE_STATES]).toEqual(['ok', 'degraded', 'grace', 'stale', 'error', 'not_loaded', 'distrusted', 'awaiting_fetch']);
        for (const state of IDP_BUNDLE_STATES) expect(BUNDLE_STATE_LABELS[state]).toBeTruthy();
    });

    it('reads why a provider is not loaded', () => {
        const s = parseTrustBundleStatus({ state: 'not_loaded', sources: [], detail: 'no_trust_bundle_source' });
        expect(s.state).toBe('not_loaded');
        expect(s.detail).toBe('no_trust_bundle_source');
        expect(parseTrustBundleStatus(STATUS).detail).toBeNull();
    });

    it('refuses an answer without a state', () => {
        expect(() => parseTrustBundleStatus({})).toThrow(/could not be read/);
    });
});

describe('verify a certificate', () => {
    it('reads the checks, the certificate, the full x5t#S256, the agent and the verdict', () => {
        const r = verifyCertificateResultOf({
            verified: false,
            checks: [
                { check: 'format', status: 'pass' },
                { check: 'denied', status: 'fail', detail: 'certificate_denied' },
            ],
            certificate: { spiffe_id: 'spiffe://example.org/billing', sha256_prefix: '0123456789abcdef', not_before: 'a', not_after: 'b', lifetime_s: 3600 },
            x5t_s256: 'A'.repeat(43),
            agent: { id: 'agent-1', name: 'billing-bot', stands: true },
            credential_binding: 'pop',
            level: 'workload_pop',
            verdict: { outcome: 'refused', reason: 'certificate_denied' },
            note: 'A certificate is public: this checks the chain and the mapping, not possession of the key.',
        });
        expect(r.verified).toBe(false);
        expect(r.checks[1]).toEqual({ check: 'denied', status: 'fail', detail: 'certificate_denied' });
        expect(r.x5t_s256).toHaveLength(43);
        expect(r.certificate?.lifetime_s).toBe(3600);
        expect(r.agent).toEqual({ id: 'agent-1', name: 'billing-bot', stands: true });
        expect(r.note).toMatch(/not possession of the key/);
    });

    it('refuses an answer it cannot read', () => {
        expect(() => verifyCertificateResultOf({ verified: 'yes' })).toThrow(/could not be read/);
        expect(() => verifyCertificateResultOf({ verified: true, checks: [{ check: 'x', status: 'maybe' }] })).toThrow(/could not be read/);
    });
});

describe('the refusals of the trust bundle routes', () => {
    const refusal = (code: string, context: Record<string, unknown> = {}, message?: string) => ({ code, context, ...(message ? { message } : {}) });

    it('name the field and the problem', () => {
        expect(trustBundleRefusalSentence(refusal('trust_bundle_invalid', { field: 'bootstrap_pem', problem: 'bootstrap_forbidden' }))).toMatch(/^Bootstrap PEM: .*another trust domain/);
        expect(trustBundleRefusalSentence(refusal('trust_bundle_invalid', { field: 'trust_bundle_quorum', problem: 'quorum_above_sources' }))).toMatch(/^Quorum: .*more than the number of sources/);
        expect(trustBundleRefusalSentence(refusal('trust_bundle_invalid', { field: 'pem', problem: 'pem_private_key' }))).toMatch(/private key/);
        expect(trustBundleRefusalSentence(refusal('trust_bundle_invalid', { field: 'confirm_trust_domain', problem: 'confirm_mismatch' }))).toMatch(/does not match/);
        expect(trustBundleRefusalSentence(refusal('idp_preset_invalid', { field: 'jwks_uri', problem: 'jwks_uri_with_trust_bundle' }))).toMatch(/remove its JWKS URI/);
    });

    it('say what a conflict and an outage mean', () => {
        expect(trustBundleRefusalSentence(refusal('trust_bundle_distrusted'))).toMatch(/cannot change until it is re-trusted/);
        expect(trustBundleRefusalSentence(refusal('trust_bundle_already_distrusted'))).toMatch(/already distrusted/);
        expect(trustBundleRefusalSentence(refusal('trust_bundle_not_distrusted'))).toMatch(/not distrusted/);
        expect(trustBundleRefusalSentence(refusal('trust_bundle_not_configured'))).toMatch(/no trust bundle source/);
        expect(trustBundleRefusalSentence(refusal('idp_change_orphans_agents', { agent_ids: ['agent-1'] }))).toMatch(/agent-1/);
        expect(trustBundleRefusalSentence(refusal('idp_change_orphans_agents', { agent_ids: ['agent-1'], agents_total: 51 }))).toMatch(/agent-1, and 50 more\./);
        expect(trustBundleRefusalSentence(refusal('trust_bundle_status_core_unavailable'))).toMatch(/gateway could not be reached/);
        expect(trustBundleRefusalSentence(refusal('verify_certificate_core_unavailable'))).toMatch(/gateway could not be reached/);
    });

    it('name a field a source kind does not take, a trust domain that has sources, and a certificate the route cannot take', () => {
        expect(trustBundleRefusalSentence(refusal('trust_bundle_invalid', { field: 'bootstrap_pem', problem: 'field_not_for_kind' }))).toMatch(/^Bootstrap PEM: .*does not take this field/);
        expect(trustBundleRefusalSentence(refusal('trust_bundle_invalid', { field: 'spiffe_trust_domain', problem: 'trust_domain_has_sources' }))).toMatch(/^Trust domain: .*remove them before changing it/);
        expect(trustBundleRefusalSentence(refusal('verify_certificate_invalid'))).toMatch(/1 byte to 64 KiB of PEM/);
    });

    it('is used for the trust bundle refusals of the identity provider form too', () => {
        expect(isTrustBundleRefusal(refusal('trust_bundle_invalid'))).toBe(true);
        expect(isTrustBundleRefusal(refusal('idp_preset_invalid', { problem: 'jwks_uri_with_trust_bundle' }))).toBe(true);
        expect(isTrustBundleRefusal(refusal('idp_preset_invalid', { problem: 'issuer_invalid' }))).toBe(false);
        expect(isTrustBundleRefusal(refusal('idp_change_orphans_agents'))).toBe(false);
    });

    it('fall back to the server\'s sentence for a problem it does not know', () => {
        expect(trustBundleRefusalSentence(refusal('trust_bundle_invalid', { problem: 'novel' }, 'Something new.'))).toBe('Something new.');
    });
});
