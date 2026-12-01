/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Trust bundles of a `spiffe` identity provider: where its trust domain's
 * X.509 authorities come from, how the gateway judges them, and what an
 * administrator does when one of them must not be trusted any more.
 *
 * - **Sources.** A trust domain has up to 8 sources: SPIFFE bundle
 *   endpoints authenticated by WebPKI (`https_web`) or by the endpoint's
 *   own X.509-SVID (`https_spiffe`, as the SPIFFE Trust Domain and Bundle specification describes),
 *   and static PEM documents (`pem`). An `https_spiffe` endpoint in the
 *   provider's own trust domain needs a bootstrap PEM to verify it until its
 *   first bundle; one in another trust domain is verified by that domain's
 *   provider and takes none.
 * - **Quorum.** An authority is trusted when at least that many serving
 *   sources publish it.
 * - **Grace.** An endpoint source keeps serving its last good bundle for the
 *   grace after its first failed refresh; 0 fails closed at once.
 * - **Revocation mode.** `if_published` or `require` (CRL and OCSP).
 * - **Distrust now** refuses every credential of the trust domain on every
 *   gateway replica within 30 seconds, until a re-trust that restates the
 *   material of every PEM source and every own-domain `https_spiffe`
 *   source, and a bundle loaded after it.
 *
 * This module reads what the Control Plane answers about them (the identity
 * provider's record, the status route, the certificate verification) and
 * puts its refusals into words. Nothing here is trusted from the answer
 * without being read: an unknown state or kind is not shown as a known one.
 */

import { getArray, getBoolean, getNumber, getRecord, getString, isRecord } from './narrow';
import { orphansMore, parseSpiffeId } from './workloadPresets';
import type { ServerRefusal } from './serverRefusal';
import type { components } from './generated/control-plane-api';

/** Where a trust domain's X.509 authorities come from. */
export type TrustBundleSourceKind = components['schemas']['TrustBundleSourceCreateRequest']['kind'];

/** How a certificate's revocation status is judged (the contract takes a string; the console names the two modes). */
export type CertificateRevocationMode = 'if_published' | 'require';

// ---------------------------------------------------------------------------
// Permissions
// ---------------------------------------------------------------------------

export const IDP_SERVER_READ = 'idp:server:read';
export const IDP_SERVER_UPDATE = 'idp:server:update';
export const IDP_SERVER_TEST = 'idp:server:test';

// ---------------------------------------------------------------------------
// Vocabulary
// ---------------------------------------------------------------------------

export const SOURCE_KINDS = ['https_web', 'https_spiffe', 'pem'] as const satisfies readonly TrustBundleSourceKind[];

export const SOURCE_KIND_LABELS: Record<TrustBundleSourceKind, string> = {
    https_web: 'Bundle endpoint (WebPKI)',
    https_spiffe: 'Bundle endpoint (SPIFFE authentication)',
    pem: 'PEM document',
};

export const SOURCE_KIND_HINTS: Record<TrustBundleSourceKind, string> = {
    https_web: 'A SPIFFE bundle endpoint whose server certificate is checked against the installation’s trusted roots.',
    https_spiffe:
        'A SPIFFE bundle endpoint authenticated by its own X.509-SVID: its certificate must chain to the trust domain’s authorities and name the endpoint SPIFFE ID exactly.',
    pem: 'The trust domain’s X.509 authorities as PEM. Never refreshed: replace it when the authorities rotate.',
};

export const MAX_SOURCES = 8;
export const MAX_QUORUM = 8;

export const REVOCATION_MODES = ['if_published', 'require'] as const satisfies readonly CertificateRevocationMode[];

export const REVOCATION_MODE_LABELS: Record<CertificateRevocationMode, string> = {
    if_published: 'Where published (default)',
    require: 'Required',
};

/** What each mode means for a certificate, as the operator must read it before choosing. */
export const REVOCATION_MODE_CONSEQUENCES: Record<CertificateRevocationMode, string> = {
    if_published:
        'Certificates that name an OCSP responder or a CRL must have a fresh good status; others are judged by their lifetime. SPIRE-issued SVIDs name neither, so this adds nothing for them. There is no soft-fail: while a published responder or CRL cannot be reached, the certificates that name it are refused (503).',
    require:
        'Every certificate must have one; certificates that name none are refused. There is no soft-fail: a responder or CRL outage refuses the trust domain’s certificates (503) until a fresh status is available.',
};

/** The states of a trust domain (an identity provider) as the gateway judges it. */
export const IDP_BUNDLE_STATES = ['ok', 'degraded', 'grace', 'stale', 'error', 'not_loaded', 'distrusted', 'awaiting_fetch'] as const;
export type IdpBundleState = (typeof IDP_BUNDLE_STATES)[number];

/** The states of one source. */
export const SOURCE_BUNDLE_STATES = ['ok', 'grace', 'stale', 'error', 'not_loaded', 'awaiting_fetch'] as const;
export type SourceBundleState = (typeof SOURCE_BUNDLE_STATES)[number];

export type BundleState = IdpBundleState;

/** States in which a certificate of the trust domain can authenticate. */
export const AUTHENTICATING_STATES: readonly BundleState[] = ['ok', 'degraded', 'grace'];

export const BUNDLE_STATE_LABELS: Record<BundleState, string> = {
    ok: 'OK',
    degraded: 'Degraded',
    grace: 'In grace',
    stale: 'Stale',
    error: 'Error',
    not_loaded: 'Not loaded',
    distrusted: 'Distrusted',
    awaiting_fetch: 'Awaiting fetch',
};

/** What a state means for the agents of the trust domain. */
export const BUNDLE_STATE_MEANINGS: Record<BundleState, string> = {
    ok: 'Every source the quorum needs is serving a fresh bundle.',
    degraded: 'The quorum is met, but some source is not serving: certificates still authenticate.',
    grace: 'A refresh failed: the last good bundle is served until it goes stale.',
    stale: 'Fewer sources than the quorum are serving: every certificate of this trust domain is refused (503) until a fetch succeeds.',
    error: 'No source has loaded a bundle yet: no certificate of this trust domain authenticates.',
    not_loaded: 'The gateway has not loaded this trust domain yet.',
    distrusted: 'An administrator distrusted this trust domain: every credential of it is refused (401).',
    awaiting_fetch: 'Re-trusted: the gateway refuses the trust domain until enough sources load a bundle after the re-trust.',
};

export const VERIFIED_WITH_LABELS: Record<string, string> = {
    bootstrap: 'the bootstrap PEM',
    latest: 'its latest bundle',
    snapshot: 'the stored snapshot of its latest bundle',
    webpki: 'the installation’s trusted roots (WebPKI)',
    pem: 'its PEM (not fetched)',
    other_trust_domain: 'the authorities of the endpoint’s trust domain',
};

/** The codes of a source's or a revocation fetch's last error, as an operator reads them. Never a response body. */
export const LAST_ERROR_TEXT: Record<string, string> = {
    fetch_failed: 'the endpoint could not be reached',
    http_status: 'the endpoint answered with an error status',
    too_large: 'the document is larger than 1 MiB',
    document_invalid: 'the document is not a valid SPIFFE bundle',
    bundle_no_authorities: 'the document holds no authority (or only expired ones)',
    pem_invalid: 'the PEM could not be read',
    endpoint_svid_untrusted: 'the endpoint’s certificate does not chain to the trust domain’s authorities',
    endpoint_spiffe_id_mismatch: 'the endpoint presented another SPIFFE ID',
    endpoint_trust_domain_unavailable: 'the trust domain that verifies the endpoint is not serving',
    bootstrap_invalid: 'the bootstrap PEM could not be used',
    jwt_authority_invalid: 'a JWT authority of the document is invalid',
};

/** Why the gateway reports a trust domain's state, per detail code. */
export const STATUS_DETAIL_TEXT: Record<string, string> = {
    no_trust_bundle_source: 'This provider has no trust bundle source: no certificate of this trust domain authenticates. Add its bundle endpoint or its authorities as PEM.',
};

export function statusDetailText(code: string | null): string | null {
    if (!code) return null;
    return STATUS_DETAIL_TEXT[code] ?? code;
}

export function lastErrorText(code: string | null): string | null {
    if (!code) return null;
    return LAST_ERROR_TEXT[code] ?? code;
}

// ---------------------------------------------------------------------------
// Grace
// ---------------------------------------------------------------------------

export const DEFAULT_GRACE_S = 14400;
export const MAX_GRACE_S = 86400;

/** Seconds as hours and whole minutes (the field's two parts). */
export function graceParts(seconds: number): { hours: number; minutes: number } {
    const total = Math.max(0, Math.floor(seconds / 60));
    return { hours: Math.floor(total / 60), minutes: total % 60 };
}

/** The grace in seconds for hours and minutes, or null when they are not a grace the Control Plane accepts (0 … 24 h). */
export function graceSeconds(hours: number, minutes: number): number | null {
    if (!Number.isInteger(hours) || !Number.isInteger(minutes) || hours < 0 || minutes < 0 || minutes > 59) return null;
    const seconds = hours * 3600 + minutes * 60;
    return seconds <= MAX_GRACE_S ? seconds : null;
}

/** A grace as an operator reads it. */
export function graceText(seconds: number): string {
    if (seconds === 0) return 'none: fail closed at the first failed refresh';
    const { hours, minutes } = graceParts(seconds);
    const parts = [hours > 0 ? `${hours} h` : '', minutes > 0 ? `${minutes} min` : ''].filter(Boolean);
    return parts.join(' ') || `${seconds} s`;
}

export const GRACE_ZERO_MEANING = 'Fail closed at the first failed refresh: the trust domain authenticates nothing from the first failure until a fetch succeeds.';

// ---------------------------------------------------------------------------
// Authorities
// ---------------------------------------------------------------------------

export interface Authority {
    subject: string;
    sha256: string;
    not_after: string | null;
    /** In the merged view: how many serving sources publish it. */
    sources: number | null;
}

export interface JwtAuthority {
    kid: string;
    kty: string | null;
    alg: string | null;
    thumbprint: string | null;
    sources: number | null;
}

function authoritiesOf(value: unknown, key: string): Authority[] {
    return (getArray(value, key) ?? []).flatMap((item): Authority[] => {
        const sha256 = getString(item, 'sha256');
        if (!sha256) return [];
        return [{ subject: getString(item, 'subject') ?? '', sha256, not_after: getString(item, 'not_after') ?? null, sources: getNumber(item, 'sources') ?? null }];
    });
}

function jwtAuthoritiesOf(value: unknown, key: string): JwtAuthority[] {
    return (getArray(value, key) ?? []).flatMap((item): JwtAuthority[] => {
        const kid = getString(item, 'kid');
        if (!kid) return [];
        return [
            {
                kid,
                kty: getString(item, 'kty') ?? null,
                alg: getString(item, 'alg') ?? null,
                thumbprint: getString(item, 'thumbprint') ?? null,
                sources: getNumber(item, 'sources') ?? null,
            },
        ];
    });
}

function summaryOf(value: unknown): Authority[] | null {
    return isRecord(value) ? authoritiesOf(value, 'authorities') : null;
}

// ---------------------------------------------------------------------------
// The identity provider's trust configuration
// ---------------------------------------------------------------------------

export interface TrustBundleSource {
    id: string;
    kind: TrustBundleSourceKind;
    label: string;
    url: string | null;
    endpoint_spiffe_id: string | null;
    /** The authorities of the bootstrap PEM (the PEM itself is never answered). */
    bootstrap_summary: Authority[] | null;
    /** The authorities of a PEM source. */
    pem_summary: Authority[] | null;
    created_at: string | null;
    updated_at: string | null;
}

export interface Distrust {
    at: string;
    by: string;
    reason: string;
}

export interface IdpTrust {
    idp_id: string;
    trust_domain: string | null;
    grace_s: number;
    quorum: number;
    revocation_mode: CertificateRevocationMode;
    distrust: Distrust | null;
    retrusted_at: string | null;
    sources: TrustBundleSource[];
}

const isSourceKind = (value: unknown): value is TrustBundleSourceKind => typeof value === 'string' && (SOURCE_KINDS as readonly string[]).includes(value);
const isRevocationMode = (value: unknown): value is CertificateRevocationMode =>
    typeof value === 'string' && (REVOCATION_MODES as readonly string[]).includes(value);

/** One source as the Control Plane answers it, or null when it cannot be read. */
export function parseTrustBundleSource(value: unknown): TrustBundleSource | null {
    const id = getString(value, 'id');
    const kind = isRecord(value) ? value.kind : undefined;
    if (!id || !isSourceKind(kind)) return null;
    return {
        id,
        kind,
        label: getString(value, 'label') ?? id,
        url: getString(value, 'url') ?? null,
        endpoint_spiffe_id: getString(value, 'endpoint_spiffe_id') ?? null,
        bootstrap_summary: summaryOf(getRecord(value, 'bootstrap_summary')),
        pem_summary: summaryOf(getRecord(value, 'pem_summary')),
        created_at: getString(value, 'created_at') ?? null,
        updated_at: getString(value, 'updated_at') ?? null,
    };
}

/**
 * The trust configuration on an identity provider's record (the `idp` of
 * `GET /v1/admin/idps/{idp_id}`). A source that cannot be read is an error,
 * not a silent omission: re-trust must restate every source.
 */
export function idpTrustOf(idp: unknown): IdpTrust {
    const id = getString(idp, 'id');
    if (!id) throw new Error('The identity provider could not be read.');
    const rawSources = getArray(idp, 'trust_bundle_sources') ?? [];
    const sources = rawSources.map(parseTrustBundleSource);
    if (sources.some((source) => source === null)) throw new Error('A trust bundle source of this identity provider could not be read.');
    const mode = isRecord(idp) ? idp.certificate_revocation_mode : undefined;
    const at = getString(idp, 'trust_bundle_distrusted_at');
    return {
        idp_id: id,
        trust_domain: getString(idp, 'spiffe_trust_domain') ?? null,
        grace_s: getNumber(idp, 'trust_bundle_grace_s') ?? DEFAULT_GRACE_S,
        quorum: getNumber(idp, 'trust_bundle_quorum') ?? 1,
        revocation_mode: isRevocationMode(mode) ? mode : 'if_published',
        distrust: at
            ? { at, by: getString(idp, 'trust_bundle_distrusted_by') ?? 'unknown', reason: getString(idp, 'trust_bundle_distrust_reason') ?? '' }
            : null,
        retrusted_at: getString(idp, 'trust_bundle_retrusted_at') ?? null,
        sources: sources as TrustBundleSource[],
    };
}

// ---------------------------------------------------------------------------
// `https_spiffe`: the bootstrap PEM rule
// ---------------------------------------------------------------------------

export type BootstrapRule =
    /** The endpoint ID is in the provider's own trust domain: a bootstrap PEM is required. */
    | { kind: 'required' }
    /** The endpoint ID is in another trust domain, whose provider verifies the endpoint: a bootstrap PEM is refused. */
    | { kind: 'forbidden'; trustDomain: string }
    /** The endpoint ID cannot be read yet. */
    | { kind: 'unknown' };

/** Whether a bootstrap PEM is required or refused for an `https_spiffe` source with `endpointSpiffeId` on a provider of `idpTrustDomain`. */
export function bootstrapRule(endpointSpiffeId: string, idpTrustDomain: string | null): BootstrapRule {
    const parsed = parseSpiffeId(endpointSpiffeId.trim());
    if (!parsed.ok || !parsed.hasPath || !idpTrustDomain) return { kind: 'unknown' };
    return parsed.trustDomain === idpTrustDomain ? { kind: 'required' } : { kind: 'forbidden', trustDomain: parsed.trustDomain };
}

export const BOOTSTRAP_FORBIDDEN_REASON = (trustDomain: string): string =>
    `The endpoint is in trust domain ${trustDomain}: the authorities of that trust domain’s identity provider verify it, so no bootstrap PEM is taken.`;

export const BOOTSTRAP_REQUIRED_REASON =
    'The endpoint is in this provider’s own trust domain: until its first bundle, only a bootstrap PEM can verify it.';

/**
 * The material a re-trust must restate, source by source: the PEM of every
 * PEM source and the bootstrap PEM of every `https_spiffe` source in the
 * provider's own trust domain. Other sources are fetched afresh and take
 * none.
 */
export function retrustMaterial(trust: IdpTrust): Array<{ source: TrustBundleSource; field: 'pem' | 'bootstrap_pem' }> {
    return trust.sources.flatMap((source): Array<{ source: TrustBundleSource; field: 'pem' | 'bootstrap_pem' }> => {
        if (source.kind === 'pem') return [{ source, field: 'pem' }];
        if (source.kind === 'https_spiffe' && source.endpoint_spiffe_id && bootstrapRule(source.endpoint_spiffe_id, trust.trust_domain).kind === 'required') {
            return [{ source, field: 'bootstrap_pem' }];
        }
        return [];
    });
}

// ---------------------------------------------------------------------------
// The status the gateway reports
// ---------------------------------------------------------------------------

export interface SourceStatus {
    id: string;
    kind: string;
    label: string;
    state: SourceBundleState | null;
    /** The state as answered, when it is not one this console knows. */
    raw_state: string | null;
    verified_with: string | null;
    authorities: Authority[];
    jwt_authorities: JwtAuthority[];
    sequence: number | null;
    refresh_hint_s: number | null;
    last_success_at: string | null;
    last_attempt_at: string | null;
    first_failure_at: string | null;
    stale_after: string | null;
    last_error: string | null;
    dropped_expired: Authority[];
    snapshot_at: string | null;
}

export interface CrlStatus {
    url: string;
    this_update: string | null;
    next_update: string | null;
    entries: number | null;
    last_fetch_at: string | null;
    last_error: string | null;
}

export interface RevocationStatus {
    mode: string | null;
    crls: CrlStatus[];
    ocsp: { responders: number | null; cached_responses: number | null; last_error: string | null } | null;
}

export interface TrustBundleStatus {
    state: IdpBundleState | null;
    raw_state: string;
    instance_id: string | null;
    quorum: number | null;
    grace_s: number | null;
    authorities: Authority[];
    jwt_authorities: JwtAuthority[];
    jwt_kid_conflicts: string[];
    sources: SourceStatus[];
    distrust: Distrust | null;
    retrusted_at: string | null;
    revocation: RevocationStatus | null;
    denials: number | null;
    /** Why the gateway reports the state, when it says (`no_trust_bundle_source`). */
    detail: string | null;
}

const idpState = (value: string): IdpBundleState | null => IDP_BUNDLE_STATES.find((s) => s === value) ?? null;
const sourceState = (value: string): SourceBundleState | null => SOURCE_BUNDLE_STATES.find((s) => s === value) ?? null;

function sourceStatusOf(item: unknown): SourceStatus | null {
    const id = getString(item, 'id');
    if (!id) return null;
    const state = getString(item, 'state') ?? '';
    return {
        id,
        kind: getString(item, 'kind') ?? '',
        label: getString(item, 'label') ?? id,
        state: sourceState(state),
        raw_state: state || null,
        verified_with: getString(item, 'verified_with') ?? null,
        authorities: authoritiesOf(item, 'authorities'),
        jwt_authorities: jwtAuthoritiesOf(item, 'jwt_authorities'),
        sequence: getNumber(item, 'sequence') ?? null,
        refresh_hint_s: getNumber(item, 'refresh_hint_s') ?? null,
        last_success_at: getString(item, 'last_success_at') ?? null,
        last_attempt_at: getString(item, 'last_attempt_at') ?? null,
        first_failure_at: getString(item, 'first_failure_at') ?? null,
        stale_after: getString(item, 'stale_after') ?? null,
        last_error: getString(item, 'last_error') ?? null,
        dropped_expired: authoritiesOf(item, 'dropped_expired'),
        snapshot_at: getString(item, 'snapshot_at') ?? null,
    };
}

function revocationOf(value: unknown): RevocationStatus | null {
    if (!isRecord(value)) return null;
    const ocsp = getRecord(value, 'ocsp');
    return {
        mode: getString(value, 'mode') ?? null,
        crls: (getArray(value, 'crls') ?? []).flatMap((item): CrlStatus[] => {
            const url = getString(item, 'url');
            if (!url) return [];
            return [
                {
                    url,
                    this_update: getString(item, 'this_update') ?? null,
                    next_update: getString(item, 'next_update') ?? null,
                    entries: getNumber(item, 'entries') ?? null,
                    last_fetch_at: getString(item, 'last_fetch_at') ?? null,
                    last_error: getString(item, 'last_error') ?? null,
                },
            ];
        }),
        ocsp: ocsp
            ? {
                  responders: getNumber(ocsp, 'responders') ?? null,
                  cached_responses: getNumber(ocsp, 'cached_responses') ?? null,
                  last_error: getString(ocsp, 'last_error') ?? null,
              }
            : null,
    };
}

/** The answer of the trust bundle status route; throws when it has no state. */
export function parseTrustBundleStatus(value: unknown): TrustBundleStatus {
    const rawState = getString(value, 'state');
    if (!rawState) throw new Error('The trust bundle status could not be read.');
    const at = getString(value, 'distrusted_at');
    return {
        state: idpState(rawState),
        raw_state: rawState,
        instance_id: getString(value, 'instance_id') ?? null,
        quorum: getNumber(value, 'quorum') ?? null,
        grace_s: getNumber(value, 'grace_s') ?? null,
        authorities: authoritiesOf(value, 'authorities'),
        jwt_authorities: jwtAuthoritiesOf(value, 'jwt_authorities'),
        jwt_kid_conflicts: (getArray(value, 'jwt_kid_conflicts') ?? []).filter((kid): kid is string => typeof kid === 'string'),
        sources: (getArray(value, 'sources') ?? []).map(sourceStatusOf).filter((s): s is SourceStatus => s !== null),
        distrust: at ? { at, by: getString(value, 'distrusted_by') ?? 'unknown', reason: getString(value, 'distrust_reason') ?? '' } : null,
        retrusted_at: getString(value, 'retrusted_at') ?? null,
        revocation: revocationOf(getRecord(value, 'revocation')),
        denials: getNumber(value, 'denials') ?? null,
        detail: getString(value, 'detail') ?? null,
    };
}

/** When the IdP as a whole goes stale while in grace: the earliest `stale_after` of its sources in grace. */
export function staleAtOf(status: TrustBundleStatus): string | null {
    const times = status.sources
        .filter((s) => s.state === 'grace' && s.stale_after)
        .map((s) => s.stale_after as string)
        .sort();
    return times[0] ?? null;
}

// ---------------------------------------------------------------------------
// Verify a certificate
// ---------------------------------------------------------------------------

/** The checks of a certificate verification, in the order the gateway runs them. */
export const CERTIFICATE_CHECKS = [
    'format',
    'chain_size',
    'leaf_profile',
    'spiffe_id',
    'lifetime',
    'trust_domain',
    'distrust',
    'bundle',
    'chain',
    'validity',
    'denied',
    'revocation_published',
    'revocation',
    'agent',
    'credential_binding',
    'acting_group',
    'policy',
] as const;

export const CERTIFICATE_CHECK_LABELS: Record<string, string> = {
    format: 'Format',
    chain_size: 'Chain size',
    leaf_profile: 'Leaf profile (X509-SVID)',
    spiffe_id: 'SPIFFE ID',
    lifetime: 'Lifetime',
    trust_domain: 'Trust domain',
    distrust: 'Not distrusted',
    bundle: 'Trust bundle',
    chain: 'Chain',
    validity: 'Validity',
    denied: 'Not denied',
    revocation_published: 'Revocation source',
    revocation: 'Revocation status',
    agent: 'Agent',
    credential_binding: 'Credential binding',
    acting_group: 'Acting group',
    policy: 'Identity policy',
};

export interface CertificateCheck {
    check: string;
    status: 'pass' | 'fail' | 'skipped';
    detail: string | null;
}

export interface VerifyCertificateResult {
    verified: boolean;
    checks: CertificateCheck[];
    certificate: {
        spiffe_id: string | null;
        sha256_prefix: string | null;
        not_before: string | null;
        not_after: string | null;
        lifetime_s: number | null;
    } | null;
    /** The leaf's full `x5t#S256` (base64url, 43 characters). */
    x5t_s256: string | null;
    agent: { id: string; name: string; stands: boolean } | null;
    credential_binding: string | null;
    acting_group: { id: string; name: string } | null;
    level: string | null;
    verdict: { outcome: string; reason: string | null; required: string | null } | null;
    note: string | null;
}

const CHECK_STATUSES = ['pass', 'fail', 'skipped'] as const;

/** The answer of "verify a certificate"; throws when it carries no verdict or no checks. */
export function verifyCertificateResultOf(value: unknown): VerifyCertificateResult {
    const verified = getBoolean(value, 'verified');
    const rawChecks = getArray(value, 'checks');
    if (verified === undefined || rawChecks === undefined) throw new Error('The verification answer could not be read: no verdict or no checks.');
    const checks = rawChecks.map((item): CertificateCheck => {
        const check = getString(item, 'check');
        const status = CHECK_STATUSES.find((s) => s === getString(item, 'status'));
        if (!check || !status) throw new Error('The verification answer could not be read: a check without a name or a known status.');
        return { check, status, detail: getString(item, 'detail') ?? null };
    });
    const certificate = getRecord(value, 'certificate');
    const agent = getRecord(value, 'agent');
    const agentId = getString(agent, 'id');
    const group = getRecord(value, 'acting_group');
    const groupId = getString(group, 'id');
    const verdict = getRecord(value, 'verdict');
    const outcome = getString(verdict, 'outcome');
    return {
        verified,
        checks,
        certificate: certificate
            ? {
                  spiffe_id: getString(certificate, 'spiffe_id') ?? null,
                  sha256_prefix: getString(certificate, 'sha256_prefix') ?? null,
                  not_before: getString(certificate, 'not_before') ?? null,
                  not_after: getString(certificate, 'not_after') ?? null,
                  lifetime_s: getNumber(certificate, 'lifetime_s') ?? null,
              }
            : null,
        x5t_s256: getString(value, 'x5t_s256') ?? null,
        agent: agentId ? { id: agentId, name: getString(agent, 'name') ?? agentId, stands: getBoolean(agent, 'stands') ?? false } : null,
        credential_binding: getString(value, 'credential_binding') ?? null,
        acting_group: groupId ? { id: groupId, name: getString(group, 'name') ?? groupId } : null,
        level: getString(value, 'level') ?? null,
        verdict: outcome ? { outcome, reason: getString(verdict, 'reason') ?? null, required: getString(verdict, 'required') ?? null } : null,
        note: getString(value, 'note') ?? null,
    };
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

/** The problems of `trust_bundle_invalid` (and `idp_preset_invalid`'s bundle problem), as sentences. */
export const TRUST_BUNDLE_PROBLEMS: Record<string, string> = {
    not_spiffe: 'Only a SPIFFE identity provider has trust bundle sources.',
    url_not_https: 'The URL must use https.',
    url_invalid: 'The URL is not valid (no query, fragment or user part, at most 2048 characters).',
    duplicate_url: 'Another source of this identity provider has this URL.',
    endpoint_spiffe_id_invalid: 'The endpoint SPIFFE ID is not a SPIFFE ID with a path.',
    bootstrap_required: BOOTSTRAP_REQUIRED_REASON,
    bootstrap_forbidden: 'The endpoint is in another trust domain, whose identity provider verifies it: no bootstrap PEM is taken.',
    endpoint_trust_domain_unknown: 'No SPIFFE identity provider of this tenant has the endpoint SPIFFE ID’s trust domain. Add that provider first.',
    kind_immutable: 'The kind of a source cannot change: remove it and add a new one.',
    too_many_sources: `A trust domain has at most ${MAX_SOURCES} sources.`,
    pem_unreadable: 'The PEM could not be read: it must hold only CERTIFICATE blocks.',
    pem_not_ca: 'Every certificate of the PEM must be a CA certificate (an authority).',
    pem_too_many: 'The PEM holds more than 50 certificates.',
    pem_private_key: 'The PEM holds a private key. Never paste a private key: only the authorities’ certificates.',
    pem_expired: 'An authority of the PEM has expired.',
    quorum_above_sources: 'The quorum cannot be more than the number of sources.',
    revocation_mode_invalid: 'The revocation mode must be “where published” or “required”.',
    grace_out_of_range: 'The grace must be between 0 and 24 hours.',
    distrust_read_only: 'The distrust fields change only through Distrust now and Re-trust.',
    source_material_required: 'Every PEM source and every own-domain https_spiffe source needs its material again.',
    source_material_forbidden: 'Material was given for a source that takes none at a re-trust.',
    source_unknown: 'A source named in the re-trust is not a source of this identity provider.',
    confirm_mismatch: 'The trust domain typed does not match this identity provider’s.',
    jwks_uri_with_trust_bundle: 'An identity provider with trust bundle sources verifies JWT-SVIDs against their JWT authorities: remove its JWKS URI first.',
    pem_required: 'The PEM is required.',
    field_not_for_kind: 'This kind of source does not take this field: an https_web endpoint takes a URL, an https_spiffe endpoint a URL, its SPIFFE ID and (in the own trust domain) a bootstrap PEM, a PEM source only its PEM.',
    trust_domain_has_sources: 'The trust bundle sources publish this trust domain’s authorities: remove them before changing it.',
    pem_on_url_source: 'A PEM is not taken for an endpoint source.',
};

const FIELD_LABELS: Record<string, string> = {
    url: 'URL',
    endpoint_spiffe_id: 'Endpoint SPIFFE ID',
    bootstrap_pem: 'Bootstrap PEM',
    pem: 'PEM',
    label: 'Label',
    kind: 'Kind',
    trust_bundle_quorum: 'Quorum',
    trust_bundle_grace_s: 'Grace',
    certificate_revocation_mode: 'Revocation mode',
    confirm_trust_domain: 'Trust domain',
    sources: 'Sources',
    spiffe_trust_domain: 'Trust domain',
    workload_kind: 'Workload issuer kind',
    jwks_uri: 'JWKS URI',
};

/** The field a refusal names, when it names one. */
export function refusalField(refusal: ServerRefusal | null): string | null {
    return refusal ? (getString(refusal.context, 'field') ?? null) : null;
}

/** Whether a refusal is about trust bundles: worded by `trustBundleRefusalSentence` wherever it is shown. */
export function isTrustBundleRefusal(refusal: ServerRefusal): boolean {
    if (refusal.code === 'idp_preset_invalid') return getString(refusal.context, 'problem') === 'jwks_uri_with_trust_bundle';
    return refusal.code.startsWith('trust_bundle_') || refusal.code.startsWith('verify_certificate_');
}

/** A sentence for every refusal of the trust bundle routes, from its code and context, never from the server's raw words alone. */
export function trustBundleRefusalSentence(refusal: ServerRefusal): string {
    const { context } = refusal;
    const problem = getString(context, 'problem');
    const field = getString(context, 'field');
    const at = field ? `${FIELD_LABELS[field] ?? field}: ` : '';
    switch (refusal.code) {
        case 'trust_bundle_invalid':
        case 'idp_preset_invalid':
            return problem && TRUST_BUNDLE_PROBLEMS[problem] ? `${at}${TRUST_BUNDLE_PROBLEMS[problem]}` : `${at}${refusal.message ?? problem ?? 'invalid'}`;
        case 'trust_bundle_distrusted':
            return 'This trust domain is distrusted: its sources cannot change until it is re-trusted (the re-trust carries their material).';
        case 'trust_bundle_already_distrusted':
            return 'This trust domain is already distrusted.';
        case 'trust_bundle_not_distrusted':
            return 'This trust domain is not distrusted: there is nothing to re-trust.';
        case 'trust_bundle_not_configured':
            return 'This identity provider has no trust bundle source: there is nothing to distrust.';
        case 'idp_change_orphans_agents': {
            const agentIds = (getArray(context, 'agent_ids') ?? []).filter((id): id is string => typeof id === 'string');
            return `This change would leave agent identities bound to mutual TLS unable to authenticate${agentIds.length ? `: ${agentIds.join(', ')}${orphansMore(agentIds.length, getNumber(context, 'agents_total'))}` : ''}. Change their credential binding first.`;
        }
        case 'trust_bundle_status_core_unavailable':
            return 'The gateway could not be reached for the trust bundle status. The configuration below is the Control Plane’s; what the gateway serves is unknown until it answers.';
        case 'verify_certificate_invalid':
            return 'The certificate chain must be 1 byte to 64 KiB of PEM: paste the leaf, then any intermediates.';
        case 'verify_certificate_core_unavailable':
            return 'The gateway could not be reached to verify the certificate. Try again when it is running.';
        default:
            return refusal.message ?? refusal.code;
    }
}
