/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The rest of proof of possession as the console reads it: an agent's
 * credential binding, its certificate denials, the credential forms of an
 * AI System and the floor change a high-risk classification makes.
 */

import { describe, expect, it, vi } from 'vitest';

import { BINDING_ADMITS, CREDENTIAL_BINDINGS, bindingOf, bindingRefusalSentence, mtlsUnavailable } from '../credentialBinding';
import { DENIAL_PROBLEMS, denialDraftProblem, denialRefusalSentence, parseCertificateDenials } from '../certificateDenials';
import { agentFormReasonText, formsMeeting, notOfferedText, parseCredentialForms } from '../credentialForms';
import { becomesHighRisk, identityFloorChangesOf } from '../identityFloorChange';

const refusal = (code: string, context: Record<string, unknown> = {}) => ({ code, context });

describe('the credential binding', () => {
    it('has the four values, any by default', () => {
        expect([...CREDENTIAL_BINDINGS]).toEqual(['any', 'token', 'mtls', 'pop']);
        expect(bindingOf({})).toBe('any');
        expect(bindingOf({ credential_binding: 'pop' })).toBe('pop');
        expect(bindingOf({ credential_binding: 'weird' })).toBe('any');
        expect(BINDING_ADMITS.pop).toMatch(/DPoP-bound Brutor token/);
    });

    it('offers mutual TLS only to an agent of a SPIFFE issuer with a trust bundle and no pinned claims', () => {
        const spire = { workload_kind: 'spiffe', trust_bundle_sources: [{ id: 's' }] };
        expect(mtlsUnavailable(spire, false)).toBeNull();
        expect(mtlsUnavailable(spire, true)).toMatch(/carries no claims/);
        expect(mtlsUnavailable({ workload_kind: 'spiffe', trust_bundle_sources: [] }, false)).toMatch(/no trust bundle source/);
        expect(mtlsUnavailable({ workload_kind: 'entra' }, false)).toMatch(/token exchange/);
        expect(mtlsUnavailable({ workload_kind: 'kubernetes' }, false)).toMatch(/SPIFFE issuer/);
        // A record without its sources is left to the Control Plane.
        expect(mtlsUnavailable({ workload_kind: 'spiffe' }, false)).toBeNull();
    });

    it('puts the binding refusals into words', () => {
        expect(bindingRefusalSentence(refusal('credential_binding_unavailable', { binding: 'mtls', reason: 'no_trust_bundle' }))).toMatch(/cannot be bound to mtls: .*trust bundle/);
        expect(bindingRefusalSentence(refusal('credential_binding_unavailable', { binding: 'mtls', reason: 'exchange_only_issuer' }))).toMatch(/token exchange/);
        expect(bindingRefusalSentence(refusal('credential_binding_conflicts_with_required_claims'))).toMatch(/cannot pin claims/);
        expect(bindingRefusalSentence(refusal('something_else'))).toBeNull();
    });
});

describe('certificate denials', () => {
    it('reads the list', () => {
        const list = parseCertificateDenials({ denials: [{ id: 'certdeny-1', x5t_s256: 'A'.repeat(43), spiffe_id: 'spiffe://example.org/b', not_after: 'x', reason: 'leaked', created_by: 'admin', created_at: 'y' }], total: 1 });
        expect(list.total).toBe(1);
        expect(list.denials[0]).toMatchObject({ id: 'certdeny-1', reason: 'leaked' });
        expect(() => parseCertificateDenials({})).toThrow(/could not be read/);
    });

    it('checks a denial before it is sent: one leaf or a 43-character thumbprint, and a reason', () => {
        const base = { by: 'x5t' as const, pem: '', x5t: 'A'.repeat(43), reason: 'leaked' };
        expect(denialDraftProblem(base)).toBeNull();
        expect(denialDraftProblem({ ...base, x5t: 'A'.repeat(42) })).toMatch(/43 base64url/);
        expect(denialDraftProblem({ ...base, x5t: `${'A'.repeat(42)}=` })).toMatch(/43 base64url/);
        expect(denialDraftProblem({ ...base, reason: '  ' })).toMatch(/reason is recorded/);
        expect(denialDraftProblem({ ...base, reason: 'x'.repeat(501) })).toMatch(/at most 500/);
        expect(denialDraftProblem({ ...base, by: 'pem', pem: 'nothing' })).toMatch(/Paste the certificate/);
        expect(denialDraftProblem({ ...base, by: 'pem', pem: '-----BEGIN CERTIFICATE-----\n-----BEGIN PRIVATE KEY-----' })).toMatch(/private key/);
    });

    it('puts every problem code into words', () => {
        for (const problem of ['both_set', 'none_set', 'x5t_invalid', 'pem_unreadable', 'pem_not_leaf', 'wrong_agent', 'reason_length']) {
            expect(denialRefusalSentence(refusal('certificate_denial_invalid', { problem }))).toBe(DENIAL_PROBLEMS[problem]);
        }
        expect(denialRefusalSentence(refusal('certificate_denial_exists'))).toMatch(/already denied/);
        expect(denialRefusalSentence(refusal('certificate_denial_limit'))).toMatch(/10,000/);
    });
});

const FORMS = {
    required: 'workload_pop',
    stage: 'active',
    forms: [
        { form: 'workload_token', level: 'workload', credential_kind: 'workload_token', label: 'workload token (bearer)', offered: true },
        { form: 'dpop_brutor_token', level: 'workload_pop', credential_kind: 'brutor_token', label: 'DPoP-bound Brutor token', offered: false, not_offered_reason: 'token_exchange_not_signing' },
        { form: 'x509_svid', level: 'workload_pop', credential_kind: 'x509_svid', label: 'X.509-SVID over mutual TLS', offered: false, not_offered_reason: 'forwarded_self_test' },
        { form: 'brutor_token_on_mtls', level: 'workload_pop', credential_kind: 'brutor_token', label: 'Brutor token on mTLS', offered: true },
    ],
    capabilities: { replica_id: 'core-1', dpop: true, mtls_listener: false, proxy_listener: true, forwarded_client_cert: 'envoy', forwarded_self_test: 'bypassed', certificate_forms_available: false },
    agents: [{ agent_id: 'agent-1', name: 'billing-bot', credential_binding: 'token', forms: [{ form: 'x509_svid', presentable: false, reasons: ['binding_excludes_form', 'no_trust_bundle_source'] }] }],
    total: 1,
    limit: 500,
    offset: 0,
};

describe('the credential forms of an AI System', () => {
    it('are read with every agent, past the first page of 500', async () => {
        const { IdentityApi } = await import('../gatewayApi/identity');
        const agents = Array.from({ length: 501 }, (_, i) => ({ ...FORMS.agents[0], agent_id: `agent-${i}` }));
        const c = Object.create(IdentityApi.prototype) as InstanceType<typeof IdentityApi>;
        const request = vi.fn((url: string) => {
            const q = new URL(url, 'http://x').searchParams;
            const [limit, offset] = [Number(q.get('limit')), Number(q.get('offset'))];
            return Promise.resolve({ ...FORMS, agents: agents.slice(offset, offset + limit), total: 501, limit, offset });
        });
        Object.assign(c as unknown as Record<string, unknown>, { request });
        const f = await c.fetchCredentialForms('sys/1');
        expect(f.agents).toHaveLength(501);
        expect(f.total).toBe(501);
        expect(request.mock.calls.map(([u]) => u)).toEqual([
            '/v1/admin/ai-systems/sys%2F1/identity/credential-forms?limit=500&offset=0',
            '/v1/admin/ai-systems/sys%2F1/identity/credential-forms?limit=500&offset=500',
        ]);
    });

    it('reads the offer, the gateway\'s capabilities and each agent\'s verdicts', () => {
        const f = parseCredentialForms(FORMS);
        expect(f.required).toBe('workload_pop');
        expect(f.forms).toHaveLength(4);
        expect(f.capabilities?.forwarded_self_test).toBe('bypassed');
        expect(f.agents[0]).toMatchObject({ name: 'billing-bot', credential_binding: 'token' });
        expect(agentFormReasonText(f.agents[0].forms[0].reasons)).toBe('its credential binding does not admit this form; its SPIFFE issuer has no trust bundle source');
        expect(notOfferedText(f.forms[2], f.capabilities)).toMatch(/self-test is bypassed/);
        expect(notOfferedText(f.forms[1], f.capabilities)).toMatch(/no active signing key/);
        expect(formsMeeting(f.forms, 'workload_pop').map((x) => x.form)).toEqual(['brutor_token_on_mtls']);
    });

    it('has words for every reason code of the registry, and shows an unknown code as it is', () => {
        expect(agentFormReasonText(['binding_excludes_form', 'no_workload_issuer', 'issuer_not_spiffe', 'no_trust_bundle_source', 'trust_bundle_distrusted', 'required_claims_present', 'form_not_offered', 'token_exchange_not_signing'])).not.toMatch(
            /binding_excludes_form|no_workload_issuer|issuer_not_spiffe|no_trust_bundle_source|trust_bundle_distrusted|required_claims_present|form_not_offered|token_exchange_not_signing/,
        );
        expect(agentFormReasonText(['novel_code'])).toBe('novel_code');
    });

    it('reads a gateway that could not be asked as no capabilities', () => {
        expect(parseCredentialForms({ ...FORMS, capabilities: null }).capabilities).toBeNull();
        expect(() => parseCredentialForms({})).toThrow(/could not be read/);
    });
});

describe('the floor change of a high-risk classification', () => {
    it('reads every AI System whose floor rose, the system of the write\'s own group first, with the credentials refused from now on', () => {
        const changes = identityFloorChangesOf({
            id: 'rg-1',
            identity_floor_change: [
                {
                    ai_system_id: 'rg-1',
                    min_assurance_before: 'workload',
                    min_assurance_after: 'workload_pop',
                    credentials_refused_from_now: [{ credential_ref: 'workload:spiffe://example.org/b', kind: 'workload_token', assurance: 'workload', calls: 12, last_seen: 'x' }],
                    total: 3,
                },
                { ai_system_id: 'rg-7', min_assurance_before: 'key', min_assurance_after: 'workload_pop', credentials_refused_from_now: [], total: 0 },
            ],
        });
        expect(changes.map((c) => c.ai_system_id)).toEqual(['rg-1', 'rg-7']);
        expect(changes[0]).toMatchObject({ min_assurance_before: 'workload', min_assurance_after: 'workload_pop', total: 3 });
        expect(changes[0].credentials_refused_from_now[0].calls).toBe(12);
    });

    it('reads no floor change as none, and refuses an answer it cannot read', () => {
        expect(identityFloorChangesOf({ identity_floor_change: [] })).toEqual([]);
        expect(() => identityFloorChangesOf({ id: 'rg-1' })).toThrow(/could not be read/);
        expect(() => identityFloorChangesOf({ identity_floor_change: [{ total: 1 }] })).toThrow(/could not be read/);
    });

    it('is expected when the tier becomes high or unacceptable', () => {
        expect(becomesHighRisk('limited', 'high', null)).toBe(true);
        expect(becomesHighRisk(null, 'unacceptable', null)).toBe(true);
        expect(becomesHighRisk('high', 'unacceptable', null)).toBe(false);
        expect(becomesHighRisk('high', 'limited', null)).toBe(false);
    });
});
