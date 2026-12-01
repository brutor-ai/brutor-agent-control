/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Partner integrations: the credentials a partner (a security vendor, a
 * detection platform) authenticates with to post findings into the
 * Assurance Inbox, and the trust policy of each partner's findings.
 *
 * Methods, in the order the console offers them: workload identity (OIDC:
 * the partner's own short-lived token from an issuer the tenant registered)
 * and mTLS (the partner's X.509-SVID on the gateway's mTLS listener), both
 * recommended; a shared secret is the fallback, a bearer secret of at most
 * 90 days shown once. Every answer is read here through `narrow.ts`; the
 * shapes are typed by hand until the generated Control Plane types hold them.
 */

import { getArray, getBoolean, getNumber, getRecord, getString, isRecord } from './narrow';
import { refusalCode, serverRefusal } from './serverRefusal';

export const INTEGRATION_CREDENTIALS_READ = 'integration_credentials:read';
export const INTEGRATION_CREDENTIALS_MANAGE = 'integration_credentials:manage';

export const AUTH_METHODS = ['oidc', 'mtls', 'secret'] as const;
export type AuthMethod = (typeof AUTH_METHODS)[number];

export const AUTH_METHOD_LABELS: Record<AuthMethod, string> = {
    oidc: 'Workload identity (OIDC)',
    mtls: 'mTLS (X.509-SVID)',
    secret: 'Shared secret',
};

export const AUTH_METHOD_MEANING: Record<AuthMethod, string> = {
    oidc: "Recommended. The partner presents its own short-lived token from an issuer you registered; nothing long-lived is shared.",
    mtls: "Recommended. The partner presents its X.509-SVID to the gateway's mTLS listener; the certificate is short-lived and rotated by the partner's SPIFFE runtime.",
    secret: 'Fallback: a bearer secret, at most 90 days, shown once. Anyone holding a copy can post as the partner until it is rotated or revoked.',
};

/** The expiry ceilings, in days: a shared secret, and an OIDC or mTLS binding (an access review). */
export const EXPIRY_CEILING_DAYS: Record<AuthMethod, number> = { secret: 90, oidc: 365, mtls: 365 };
export const ROTATION_OVERLAP_HOURS = { min: 1, max: 168, default: 24 } as const;

export const CREDENTIAL_STATES = ['active', 'expiring', 'expired', 'suspended', 'revoked'] as const;
export type CredentialState = (typeof CREDENTIAL_STATES)[number];

export const CREDENTIAL_STATE_LABELS: Record<CredentialState, string> = {
    active: 'Active',
    expiring: 'Expiring (14 days or less)',
    expired: 'Expired',
    suspended: 'Suspended',
    revoked: 'Revoked',
};

export const SUSPENSION_REASON_LABELS: Record<string, string> = {
    rate_abuse: 'too many requests over its limits (automatic)',
    rejected_abuse: 'too many rejected requests (automatic)',
    administrator: 'by an administrator',
};

/** A source name: 2 to 32 of a-z, 0-9 and '-', starting with a letter or digit. */
export const SOURCE_NAME_PATTERN = /^[a-z0-9][a-z0-9-]{1,31}$/;

export const FINDING_KINDS = ['anomalous_usage', 'bot_activity', 'credential_compromise', 'credential_leak', 'other', 'policy_violation'] as const;
export type FindingKind = (typeof FINDING_KINDS)[number];

export const FINDING_KIND_LABELS: Record<FindingKind, string> = {
    anomalous_usage: 'Anomalous usage',
    bot_activity: 'Bot activity',
    credential_compromise: 'Credential compromise',
    credential_leak: 'Credential leak',
    other: 'Other',
    policy_violation: 'Policy violation',
};

export const SEVERITIES = ['info', 'warning', 'critical'] as const;
export type Severity = (typeof SEVERITIES)[number];

/** The ranges of a source's four limits, as the Control Plane checks them. */
export const SOURCE_LIMITS = {
    max_findings_per_hour_per_credential: { min: 1, max: 10000, label: 'New findings per hour, per credential' },
    max_findings_per_hour_per_system: { min: 1, max: 10000, label: 'New findings per hour naming one AI System' },
    burst_per_minute: { min: 1, max: 600, label: 'Requests per minute, per credential' },
    max_open_items: { min: 1, max: 5000, label: 'Open Inbox items of the source' },
} as const;
export type SourceLimit = keyof typeof SOURCE_LIMITS;
export const SOURCE_LIMIT_NAMES = Object.keys(SOURCE_LIMITS) as SourceLimit[];

export interface IntegrationCredential {
    id: string;
    name: string;
    source_name: string;
    auth_method: AuthMethod;
    key_prefix: string | null;
    oidc_idp_server_id: string | null;
    oidc_subject: string | null;
    oidc_audience: string | null;
    mtls_idp_server_id: string | null;
    mtls_spiffe_id: string | null;
    scope: string;
    created_by: string;
    created_at: string | null;
    rotated_at: string | null;
    expires_at: string | null;
    previous_key_expires_at: string | null;
    revoked_at: string | null;
    revoked_by: string | null;
    suspended_at: string | null;
    suspended_reason: string | null;
    last_used_at: string | null;
    state: CredentialState;
}

/** A credential and, for a shared secret just created or rotated, the secret: shown once. */
export interface IssuedCredential {
    credential: IntegrationCredential;
    secret: string | null;
}

export interface IntegrationSource {
    source_name: string;
    display_name: string | null;
    max_severity: Severity;
    affects_health: boolean;
    allowed_kinds: FindingKind[];
    max_findings_per_hour_per_credential: number;
    max_findings_per_hour_per_system: number;
    burst_per_minute: number;
    max_open_items: number;
    suspend_on_abuse: boolean;
    updated_by: string;
    updated_at: string | null;
    credentials: number;
    open_items: number;
    findings_last_24h: number;
    rate_limited_last_24h: number;
}

/** A change of a source's policy: any of its members. */
export type SourceChange = Partial<
    Pick<IntegrationSource, 'display_name' | 'max_severity' | 'affects_health' | 'allowed_kinds' | 'suspend_on_abuse' | SourceLimit>
>;

/** The body of a create, per method. */
export type CreateCredential = {
    name: string;
    source_name: string;
    expires_at?: string;
} & (
    | { auth_method: 'oidc'; oidc_idp_server_id: string; oidc_subject: string; oidc_audience?: string }
    | { auth_method: 'mtls'; mtls_idp_server_id: string; mtls_spiffe_id: string }
    | { auth_method: 'secret' }
);

const isOneOf = <T extends string>(list: readonly T[], value: unknown): value is T => (list as readonly unknown[]).includes(value);

function unreadable(what: string): Error {
    return new Error(`The Control Plane's answer about ${what} could not be read.`);
}

const text = (value: unknown, key: string): string | null => getString(value, key) ?? null;

export function parseIntegrationCredential(value: unknown): IntegrationCredential | null {
    const id = getString(value, 'id');
    const name = getString(value, 'name');
    const source = getString(value, 'source_name');
    const method = isRecord(value) ? value.auth_method : undefined;
    const state = isRecord(value) ? value.state : undefined;
    if (id === undefined || name === undefined || source === undefined || !isOneOf(AUTH_METHODS, method) || !isOneOf(CREDENTIAL_STATES, state)) return null;
    return {
        id,
        name,
        source_name: source,
        auth_method: method,
        key_prefix: text(value, 'key_prefix'),
        oidc_idp_server_id: text(value, 'oidc_idp_server_id'),
        oidc_subject: text(value, 'oidc_subject'),
        oidc_audience: text(value, 'oidc_audience'),
        mtls_idp_server_id: text(value, 'mtls_idp_server_id'),
        mtls_spiffe_id: text(value, 'mtls_spiffe_id'),
        scope: getString(value, 'scope') ?? 'findings:write',
        created_by: getString(value, 'created_by') ?? '',
        created_at: text(value, 'created_at'),
        rotated_at: text(value, 'rotated_at'),
        expires_at: text(value, 'expires_at'),
        previous_key_expires_at: text(value, 'previous_key_expires_at'),
        revoked_at: text(value, 'revoked_at'),
        revoked_by: text(value, 'revoked_by'),
        suspended_at: text(value, 'suspended_at'),
        suspended_reason: text(value, 'suspended_reason'),
        last_used_at: text(value, 'last_used_at'),
        state,
    };
}

export function parseIntegrationCredentials(value: unknown): IntegrationCredential[] {
    const listed = getArray(value, 'credentials');
    if (!listed) throw unreadable('the integration credentials');
    const parsed = listed.map(parseIntegrationCredential);
    if (parsed.includes(null)) throw unreadable('the integration credentials');
    return parsed as IntegrationCredential[];
}

export function parseIssuedCredential(value: unknown): IssuedCredential {
    const credential = parseIntegrationCredential(value);
    if (!credential) throw unreadable('the integration credential');
    const secret = getString(value, 'secret') ?? null;
    // A shared secret is answered with its secret on create and rotate; no other method has one.
    if ((credential.auth_method === 'secret') !== (secret !== null)) throw unreadable('the integration credential');
    return { credential, secret };
}

export function parseIntegrationSource(value: unknown): IntegrationSource | null {
    const name = getString(value, 'source_name');
    const severity = isRecord(value) ? value.max_severity : undefined;
    const health = getBoolean(value, 'affects_health');
    const suspend = getBoolean(value, 'suspend_on_abuse');
    const kinds = getArray(value, 'allowed_kinds');
    const limits = SOURCE_LIMIT_NAMES.map((limit) => getNumber(value, limit));
    if (name === undefined || !isOneOf(SEVERITIES, severity) || health === undefined || suspend === undefined || !kinds || limits.includes(undefined)) return null;
    const [perCredential, perSystem, burst, open] = limits as number[];
    return {
        source_name: name,
        display_name: text(value, 'display_name'),
        max_severity: severity,
        affects_health: health,
        allowed_kinds: kinds.filter((kind): kind is FindingKind => isOneOf(FINDING_KINDS, kind)),
        max_findings_per_hour_per_credential: perCredential,
        max_findings_per_hour_per_system: perSystem,
        burst_per_minute: burst,
        max_open_items: open,
        suspend_on_abuse: suspend,
        updated_by: getString(value, 'updated_by') ?? '',
        updated_at: text(value, 'updated_at'),
        credentials: getNumber(value, 'credentials') ?? 0,
        open_items: getNumber(value, 'open_items') ?? 0,
        findings_last_24h: getNumber(value, 'findings_last_24h') ?? 0,
        rate_limited_last_24h: getNumber(value, 'rate_limited_last_24h') ?? 0,
    };
}

export function parseIntegrationSources(value: unknown): IntegrationSource[] {
    const listed = getArray(value, 'sources');
    if (!listed) throw unreadable('the integration sources');
    const parsed = listed.map(parseIntegrationSource);
    if (parsed.includes(null)) throw unreadable('the integration sources');
    return parsed as IntegrationSource[];
}

// ---------------------------------------------------------------------------
// What a form may send, and what each change means
// ---------------------------------------------------------------------------

/** The latest expiry a method allows from `now`, as a date input's value (YYYY-MM-DD). */
export function expiryCeiling(method: AuthMethod, now: Date = new Date()): Date {
    return new Date(now.getTime() + EXPIRY_CEILING_DAYS[method] * 24 * 60 * 60 * 1000);
}

/** Why a typed expiry is refused, or null when it is within the method's ceiling (empty: the ceiling). */
export function expiryProblem(method: AuthMethod, value: string, now: Date = new Date()): string | null {
    if (value.trim() === '') return null;
    const at = Date.parse(value);
    if (Number.isNaN(at)) return 'Not a date.';
    if (at <= now.getTime()) return 'The expiry must be in the future.';
    if (at > expiryCeiling(method, now).getTime()) return `At most ${EXPIRY_CEILING_DAYS[method]} days from now.`;
    return null;
}

/** Why a source policy change is refused before it is sent, per member. */
export function sourceChangeProblems(change: SourceChange): Partial<Record<keyof SourceChange, string>> {
    const problems: Partial<Record<keyof SourceChange, string>> = {};
    for (const limit of SOURCE_LIMIT_NAMES) {
        const value = change[limit];
        if (value === undefined) continue;
        const { min, max } = SOURCE_LIMITS[limit];
        if (!Number.isInteger(value) || value < min || value > max) problems[limit] = `Between ${min} and ${max}.`;
    }
    if (change.allowed_kinds !== undefined && change.allowed_kinds.length === 0) problems.allowed_kinds = 'Allow at least one kind of finding.';
    if (change.display_name !== undefined && change.display_name !== null && change.display_name.length > 255) problems.display_name = 'At most 255 characters.';
    return problems;
}

/**
 * The widenings a change makes, each with its consequence stated: raising
 * the maximum severity to critical, and letting findings affect health.
 * Each is confirmed before it is sent.
 */
export function sourceWidenings(before: IntegrationSource, change: SourceChange): string[] {
    const out: string[] = [];
    if (change.max_severity === 'critical' && before.max_severity !== 'critical') {
        out.push(`Findings of ${before.source_name} may then be critical: they are notified as critical and, if they also affect health, count toward review debt until resolved.`);
    }
    if (change.affects_health === true && !before.affects_health) {
        out.push(`Findings of ${before.source_name} will then lower the health of the AI Systems they name, and its open items are counted at once. Its findings are not verified by Brutor.`);
    }
    return out;
}

/** The refusal of an integration route in words, or null when the error is not one the console reads. */
export function integrationRefusal(error: unknown): { code: string; text: string; field: string | null } | null {
    const code = refusalCode(error);
    if (!code) return null;
    const coded = serverRefusal(error);
    const field = getString(coded?.context, 'field') ?? null;
    const known: Record<string, string> = {
        integration_source_name_invalid: 'The source name is 2 to 32 lower-case letters, digits or hyphens, starting with a letter or digit.',
        integration_expiry_invalid: 'The expiry is outside what the method allows.',
        integration_auth_method_invalid: 'A field that belongs to another method was sent, or a field the method needs is missing.',
        integration_oidc_issuer_invalid: 'The identity provider is not a JWT workload issuer of this tenant with a JWKS URI.',
        integration_spiffe_id_invalid: "The SPIFFE ID is not a workload ID in the trust domain of the SPIFFE identity provider chosen.",
        integration_credential_name_exists: 'A credential of that name exists.',
        integration_credential_identity_exists: 'Another credential is already bound to that identity.',
        integration_credential_not_rotatable: 'Only a shared secret is rotated: renew a workload-identity or mTLS credential.',
        integration_credential_not_renewable: 'A shared secret is rotated, not renewed.',
        integration_credential_not_active: 'The credential is revoked or expired.',
        integration_credential_not_suspended: 'The credential is not suspended.',
        integration_credential_already_suspended: 'The credential is already suspended.',
        integration_source_policy_invalid: 'A value of the source policy is outside what it allows.',
    };
    // The Control Plane's sentence is the precise one; the console's names the code when it sent none.
    return { code, text: coded?.message ?? known[code] ?? code, field };
}

// ---------------------------------------------------------------------------
// The create form
// ---------------------------------------------------------------------------

/** An identity provider a credential may name: a JWT workload issuer (OIDC) or a SPIFFE trust domain (mTLS). */
export interface PartnerIdp {
    id: string;
    name: string;
    method: 'oidc' | 'mtls';
    trust_domain: string | null;
}

/**
 * The tenant's identity providers a partner credential may name: for OIDC a
 * workload issuer of the OIDC protocol with a JWKS URI (not SPIFFE, not AWS
 * IAM), for mTLS a SPIFFE provider with its trust domain. The Control Plane
 * checks the same and refuses any other.
 */
export function partnerIdps(answer: unknown): PartnerIdp[] {
    const idps = getRecord(answer, 'idps') ?? {};
    return Object.entries(idps).flatMap(([key, value]): PartnerIdp[] => {
        if (!isRecord(value)) return [];
        const id = getString(value, 'id') ?? key;
        const name = getString(value, 'name') ?? id;
        const kind = getString(value, 'workload_kind');
        if (!kind) return [];
        if (kind === 'spiffe') {
            const domain = getString(value, 'spiffe_trust_domain');
            return domain ? [{ id, name, method: 'mtls', trust_domain: domain }] : [];
        }
        if (kind === 'aws_iam' || (getString(value, 'protocol') ?? 'oidc') !== 'oidc' || !getString(value, 'jwks_uri')) return [];
        return [{ id, name, method: 'oidc', trust_domain: null }];
    });
}

/** A date input's value as the end of that day, UTC, in RFC 3339; empty for the method's default. */
const expiryOf = (value: string): string | undefined => (value ? `${value}T23:59:59Z` : undefined);

/** The latest allowed instant may be earlier than the end of the ceiling's day: clamp it. */
export function clampedExpiry(method: AuthMethod, value: string): string | undefined {
    const at = expiryOf(value);
    if (!at) return undefined;
    const ceiling = Date.now() + EXPIRY_CEILING_DAYS[method] * 86_400_000 - 60_000;
    return Date.parse(at) > ceiling ? new Date(ceiling).toISOString() : at;
}

export interface CreateDraft {
    method: AuthMethod;
    name: string;
    source_name: string;
    expires: string;
    oidc_idp: string;
    oidc_subject: string;
    oidc_audience: string;
    mtls_idp: string;
    mtls_spiffe_id: string;
}

export const EMPTY_DRAFT: CreateDraft = {
    method: 'oidc',
    name: '',
    source_name: '',
    expires: '',
    oidc_idp: '',
    oidc_subject: '',
    oidc_audience: '',
    mtls_idp: '',
    mtls_spiffe_id: '',
};

/** The body of a create, and what is missing from the draft for one. */
export function createBody(draft: CreateDraft): { body: CreateCredential | null; problems: Partial<Record<keyof CreateDraft, string>> } {
    const problems: Partial<Record<keyof CreateDraft, string>> = {};
    if (!draft.name.trim()) problems.name = 'A name is required.';
    if (!SOURCE_NAME_PATTERN.test(draft.source_name)) problems.source_name = '2 to 32 lower-case letters, digits or hyphens, starting with a letter or digit.';
    const expiry = expiryProblem(draft.method, draft.expires ? `${draft.expires}T00:00:00Z` : '');
    if (expiry) problems.expires = expiry;
    if (draft.method === 'oidc') {
        if (!draft.oidc_idp) problems.oidc_idp = 'Choose the partner’s token issuer.';
        if (!draft.oidc_subject.trim()) problems.oidc_subject = 'The subject (sub) the partner’s token carries is required.';
    }
    if (draft.method === 'mtls') {
        if (!draft.mtls_idp) problems.mtls_idp = 'Choose the partner’s SPIFFE identity provider.';
        if (!/^spiffe:\/\/[^/]+\/.+/.test(draft.mtls_spiffe_id.trim())) problems.mtls_spiffe_id = 'A SPIFFE ID with a path: spiffe://<trust domain>/<workload>.';
    }
    if (Object.keys(problems).length > 0) return { body: null, problems };
    const common = { name: draft.name.trim(), source_name: draft.source_name, ...(draft.expires ? { expires_at: clampedExpiry(draft.method, draft.expires) } : {}) };
    const body: CreateCredential =
        draft.method === 'oidc'
            ? {
                  ...common,
                  auth_method: 'oidc',
                  oidc_idp_server_id: draft.oidc_idp,
                  oidc_subject: draft.oidc_subject.trim(),
                  ...(draft.oidc_audience.trim() ? { oidc_audience: draft.oidc_audience.trim() } : {}),
              }
            : draft.method === 'mtls'
              ? { ...common, auth_method: 'mtls', mtls_idp_server_id: draft.mtls_idp, mtls_spiffe_id: draft.mtls_spiffe_id.trim() }
              : { ...common, auth_method: 'secret' };
    return { body, problems };
}


// ---------------------------------------------------------------------------
// A source's policy form
// ---------------------------------------------------------------------------

/** A card's form: the policy as typed (limits as text). */
export interface SourceDraft {
    display_name: string;
    max_severity: Severity;
    affects_health: boolean;
    allowed_kinds: FindingKind[];
    suspend_on_abuse: boolean;
    limits: Record<SourceLimit, string>;
}

export const sourceDraftOf = (source: IntegrationSource): SourceDraft => ({
    display_name: source.display_name ?? '',
    max_severity: source.max_severity,
    affects_health: source.affects_health,
    allowed_kinds: [...source.allowed_kinds],
    suspend_on_abuse: source.suspend_on_abuse,
    limits: Object.fromEntries(SOURCE_LIMIT_NAMES.map((limit) => [limit, String(source[limit])])) as Record<SourceLimit, string>,
});

const sameKinds = (a: readonly string[], b: readonly string[]): boolean => a.length === b.length && [...a].sort().join() === [...b].sort().join();

/** The members the draft changes, and only those. */
export function sourceChangeOf(source: IntegrationSource, draft: SourceDraft): SourceChange {
    const change: SourceChange = {};
    const name = draft.display_name.trim() === '' ? null : draft.display_name.trim();
    if (name !== source.display_name) change.display_name = name;
    if (draft.max_severity !== source.max_severity) change.max_severity = draft.max_severity;
    if (draft.affects_health !== source.affects_health) change.affects_health = draft.affects_health;
    if (!sameKinds(draft.allowed_kinds, source.allowed_kinds)) change.allowed_kinds = [...draft.allowed_kinds].sort();
    if (draft.suspend_on_abuse !== source.suspend_on_abuse) change.suspend_on_abuse = draft.suspend_on_abuse;
    for (const limit of SOURCE_LIMIT_NAMES) {
        const typed = draft.limits[limit].trim() === '' ? NaN : Number(draft.limits[limit]);
        if (typed !== source[limit]) change[limit] = typed;
    }
    return change;
}

