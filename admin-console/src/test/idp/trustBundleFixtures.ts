/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A SPIFFE identity provider with four trust bundle sources (an own-domain
 * https_spiffe endpoint, a PEM, an https_web mirror, a federated https_spiffe
 * endpoint), quorum 2, 90 minutes of grace and revocation required; and the
 * status one gateway instance reports for it. Shared by the trust bundle
 * tests of the library and of the console.
 */

export const AUTH = { subject: 'CN=SPIRE CA', sha256: 'ab'.repeat(32), not_after: '2026-12-01T00:00:00Z' };

export const SPIRE_IDP = {
    id: 'spire',
    name: 'SPIRE',
    protocol: 'oidc',
    workload_kind: 'spiffe',
    spiffe_trust_domain: 'example.org',
    trust_bundle_grace_s: 5400,
    trust_bundle_quorum: 2,
    certificate_revocation_mode: 'require',
    trust_bundle_distrusted_at: null,
    trust_bundle_distrusted_by: null,
    trust_bundle_distrust_reason: null,
    trust_bundle_retrusted_at: null,
    trust_bundle_sources: [
        { id: 'tbsrc-1', kind: 'https_spiffe', label: 'SPIRE server', url: 'https://spire-server:8443', endpoint_spiffe_id: 'spiffe://example.org/spire/server', bootstrap_summary: { authorities: [AUTH] }, pem_summary: null },
        { id: 'tbsrc-2', kind: 'pem', label: 'Offline copy', url: null, endpoint_spiffe_id: null, bootstrap_summary: null, pem_summary: { authorities: [AUTH] } },
        { id: 'tbsrc-3', kind: 'https_web', label: 'Mirror', url: 'https://bundles.example.org/example.org', endpoint_spiffe_id: null, bootstrap_summary: null, pem_summary: null },
        { id: 'tbsrc-4', kind: 'https_spiffe', label: 'Federated', url: 'https://partner.test/bundle', endpoint_spiffe_id: 'spiffe://partner.test/bundle', bootstrap_summary: null, pem_summary: null },
    ],
};

export const STATUS = {
    state: 'grace',
    instance_id: 'core-1',
    quorum: 2,
    grace_s: 5400,
    authorities: [{ ...AUTH, sources: 2 }],
    jwt_authorities: [{ kid: 'k1', kty: 'EC', alg: 'ES256', thumbprint: 'tp', sources: 1 }],
    jwt_kid_conflicts: ['k2'],
    sources: [
        { id: 'tbsrc-1', kind: 'https_spiffe', label: 'SPIRE server', state: 'grace', verified_with: 'latest', authorities: [AUTH], jwt_authorities: [], stale_after: '2026-11-22T12:00:00Z', last_error: 'fetch_failed', first_failure_at: '2026-11-22T10:30:00Z' },
        { id: 'tbsrc-2', kind: 'pem', label: 'Offline copy', state: 'ok', verified_with: 'pem', authorities: [AUTH] },
        { id: 'tbsrc-3', kind: 'https_web', label: 'Mirror', state: 'grace', stale_after: '2026-11-22T11:00:00Z' },
        { id: 'tbsrc-4', kind: 'https_spiffe', label: 'Federated', state: 'sideways' },
    ],
    distrusted_at: null,
    revocation: { mode: 'require', crls: [{ url: 'http://ca.test/crl', this_update: '2026-11-22T00:00:00Z', next_update: '2026-11-23T00:00:00Z', entries: 3 }], ocsp: { responders: 1, cached_responses: 12, last_error: null } },
    denials: 4,
};

