/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Workload issuer presets: the kinds of identity provider an agent's
 * workload can authenticate with, what each pre-fills and requires, and the
 * checks the console makes before the Control Plane makes them again.
 *
 * The Control Plane is the judge: a check here only says early, beside the
 * field, what a save would be refused for. Each mirrors the Control Plane's
 * rule exactly, so the console never refuses what the server accepts.
 *
 * Also here: the sentence for a coded refusal of the issuer and agent
 * routes (`identityRefusalSentence`, over the one reader `serverRefusal`),
 * and how the answer of "verify a token" is read (`verifyTokenResultOf`).
 */

import type { ApiResponse } from './api/controlPlaneTypes';
import type { components } from './generated/control-plane-api';
import { getArray, getBoolean, getNumber, getRecord, getString, isRecord } from './narrow';
import type { ServerRefusal } from './serverRefusal';

type Schemas = components['schemas'];

// ---------------------------------------------------------------------------
// The kinds
// ---------------------------------------------------------------------------

/** Every workload issuer kind. A provider without one is not a workload issuer: it authenticates no agent. */
export const WORKLOAD_KINDS = [
    'spiffe',
    'kubernetes',
    'github_actions',
    'gcp',
    'entra',
    'aws_iam',
    'generic_oidc',
] as const satisfies readonly NonNullable<Schemas['IdPConfigRequest']['workload_kind']>[];

export type WorkloadKind = (typeof WORKLOAD_KINDS)[number];

/** Kinds whose credentials authenticate only at the token exchange, which mints a short-lived gateway token. */
export const EXCHANGE_ONLY_KINDS = ['entra', 'aws_iam'] as const satisfies readonly WorkloadKind[];

export const NOT_A_WORKLOAD_ISSUER = 'Not a workload issuer';

export function isWorkloadKind(value: unknown): value is WorkloadKind {
    return typeof value === 'string' && (WORKLOAD_KINDS as readonly string[]).includes(value);
}

/** The kind of a stored provider, or null: not a workload issuer. */
export function workloadKindOf(idp: unknown): WorkloadKind | null {
    const kind = getString(idp, 'workload_kind');
    return isWorkloadKind(kind) ? kind : null;
}

export function isExchangeOnly(kind: WorkloadKind | null): boolean {
    return kind !== null && (EXCHANGE_ONLY_KINDS as readonly string[]).includes(kind);
}

/** The global ceiling on a workload token's lifetime, and Entra's at the exchange. */
export const DEFAULT_LIFETIME_CEILING_S = 3600;
export const ENTRA_LIFETIME_CEILING_S = 86400;
export const MIN_LIFETIME_CEILING_S = 60;

export interface WorkloadPreset {
    label: string;
    /** The docs page that sets this kind up, under /build-demo-system-agent/identity/. */
    guidePage: string;
    /** What the kind needs beyond a name. */
    needsIssuer: boolean;
    needsJwks: boolean;
    needsTrustDomain: boolean;
    needsServerId: boolean;
    /** The highest lifetime ceiling the kind takes; null: none is set (AWS). */
    lifetimeMax: number | null;
    /** What the subject of an agent is, for the field's placeholder. */
    subjectExample: string;
}

const OIDC_PRESET = { needsIssuer: true, needsJwks: true, needsTrustDomain: false, needsServerId: false, lifetimeMax: DEFAULT_LIFETIME_CEILING_S };

export const WORKLOAD_PRESETS: Readonly<Record<WorkloadKind, WorkloadPreset>> = {
    spiffe: { ...OIDC_PRESET, label: 'SPIFFE / SPIRE', guidePage: 'spire', needsTrustDomain: true, subjectExample: 'spiffe://example.org/agents/billing' },
    kubernetes: { ...OIDC_PRESET, label: 'Kubernetes service account', guidePage: 'kubernetes', subjectExample: 'system:serviceaccount:agents:billing' },
    github_actions: { ...OIDC_PRESET, label: 'GitHub Actions', guidePage: 'github-actions', subjectExample: 'repo:acme/billing:environment:production' },
    gcp: { ...OIDC_PRESET, label: 'Google Cloud service account', guidePage: 'google-cloud', subjectExample: '112233445566778899001' },
    entra: { ...OIDC_PRESET, label: 'Microsoft Entra managed identity', guidePage: 'entra', lifetimeMax: ENTRA_LIFETIME_CEILING_S, subjectExample: 'the managed identity\'s object ID' },
    aws_iam: {
        label: 'AWS IAM role',
        guidePage: 'aws-iam',
        needsIssuer: false,
        needsJwks: false,
        needsTrustDomain: false,
        needsServerId: true,
        lifetimeMax: null,
        subjectExample: 'arn:aws:iam::123456789012:role/billing',
    },
    generic_oidc: { ...OIDC_PRESET, label: 'Other OIDC issuer', guidePage: 'generic-oidc', subjectExample: 'the token\'s sub' },
};

export function presetGuideUrl(kind: WorkloadKind): string {
    return `https://docs.brutor.ai/build-demo-system-agent/identity/${WORKLOAD_PRESETS[kind].guidePage}/`;
}

// ---------------------------------------------------------------------------
// A tenant with an address of its own
// ---------------------------------------------------------------------------

/**
 * What the outside identities of a tenant have to be made for, where the
 * tenant has an address of its own. The Control Plane fills it in and takes
 * nothing else; the gateway checks it again on every use.
 */
export interface OwnAudience {
    /** The audience to configure: the address of the tenant's gateway. */
    audience: string;
    /** Every address that is accepted, those of earlier names among them. */
    accepted: string[];
    /** The server id an AWS caller signs. */
    awsServerId: string;
    /** Where an agent connects that shows its certificate. */
    certificateAddress: string;
}

/** Whether tokens of `kind` name an address: Microsoft Entra names an application, and AWS has no token. */
export function namesAnAddress(kind: WorkloadKind): boolean {
    return kind !== 'entra' && kind !== 'aws_iam';
}

// ---------------------------------------------------------------------------
// Pre-fills
// ---------------------------------------------------------------------------

export interface PresetPrefill {
    issuer?: string;
    jwks_uri?: string;
    max_token_lifetime_s?: number;
    workload_audiences?: string[];
}

const GITHUB_ISSUER = 'https://token.actions.githubusercontent.com';
const GOOGLE_ISSUER = 'https://accounts.google.com';

/**
 * What choosing `kind` fills in. For GitHub Actions the key set follows the
 * issuer: given one already entered (GitHub Enterprise), only its key set.
 */
export function prefillFor(kind: WorkloadKind, issuer = ''): PresetPrefill {
    switch (kind) {
        case 'spiffe':
            return { max_token_lifetime_s: 900 };
        case 'kubernetes':
            return { max_token_lifetime_s: 3600, workload_audiences: ['brutor'] };
        case 'github_actions': {
            const base = issuer.trim().replace(/\/+$/, '');
            return base ? { jwks_uri: `${base}/.well-known/jwks` } : { issuer: GITHUB_ISSUER, jwks_uri: `${GITHUB_ISSUER}/.well-known/jwks` };
        }
        case 'gcp':
            return { issuer: GOOGLE_ISSUER, jwks_uri: 'https://www.googleapis.com/oauth2/v3/certs' };
        case 'entra':
            return { max_token_lifetime_s: ENTRA_LIFETIME_CEILING_S };
        case 'aws_iam':
        case 'generic_oidc':
            return {};
    }
}

/** A random server id for an AWS IAM provider: `brutor:<tenant id>:<8 hex>`. */
export function generateAwsServerId(tenantId: string, randomByte: () => number = cryptoByte): string {
    const hex = Array.from({ length: 4 }, () => (randomByte() & 0xff).toString(16).padStart(2, '0')).join('');
    return `brutor:${tenantId}:${hex}`;
}

function cryptoByte(): number {
    return globalThis.crypto.getRandomValues(new Uint8Array(1))[0];
}

/** The issuer the Control Plane stores for an AWS IAM provider. */
export function awsIssuer(serverId: string): string {
    return `urn:brutor:aws-iam:${serverId}`;
}

// ---------------------------------------------------------------------------
// The fields a kind requires
// ---------------------------------------------------------------------------

export const TRUST_DOMAIN_PATTERN = /^[a-z0-9._-]{1,255}$/;
export const AWS_SERVER_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._:/-]{2,254}$/;
const GUID = '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}';
const ENTRA_ISSUERS = [new RegExp(`^https://login\\.microsoftonline\\.com/(${GUID})/v2\\.0$`), new RegExp(`^https://sts\\.windows\\.net/(${GUID})/$`)];
const GITHUB_ISSUERS = [/^https:\/\/token\.actions\.githubusercontent\.com(\/[A-Za-z0-9][A-Za-z0-9-]*)?$/, /^https:\/\/[A-Za-z0-9.-]+(:\d+)?\/_services\/token$/];

export interface PresetFields {
    issuer?: string;
    jwks_uri?: string;
    spiffe_trust_domain?: string;
    aws_server_id?: string;
    max_token_lifetime_s?: number | null;
    workload_audiences?: readonly string[];
}

export type PresetField = keyof PresetFields;

function isHttpsUrl(value: string): boolean {
    return URL.canParse(value) && new URL(value).protocol === 'https:';
}

/**
 * What a provider of `kind` lacks, per field. Empty: nothing the console can
 * see. `atOwnAddress`: the tenant has an address of its own, and the Control
 * Plane fills in what is made of it.
 */
export function presetFieldProblems(kind: WorkloadKind | null, fields: PresetFields, atOwnAddress = false): Partial<Record<PresetField, string>> {
    if (kind === null) return {};
    const problems: Partial<Record<PresetField, string>> = {};
    const preset = WORKLOAD_PRESETS[kind];
    const issuer = (fields.issuer ?? '').trim();

    if (preset.needsServerId) {
        const serverId = (fields.aws_server_id ?? '').trim();
        if (!(atOwnAddress && serverId === '') && !AWS_SERVER_ID_PATTERN.test(serverId)) {
            problems.aws_server_id = 'A server id of 3 to 255 letters, digits and . _ : / -, starting with a letter or digit. Generate one.';
        }
        return problems;
    }

    if (!isHttpsUrl(issuer)) problems.issuer = 'The issuer must be an https URL.';
    else if (kind === 'github_actions' && !GITHUB_ISSUERS.some((re) => re.test(issuer))) {
        problems.issuer = `GitHub Actions issues tokens as ${GITHUB_ISSUER} (or that URL and your enterprise's slug, or https://<your GitHub Enterprise Server>/_services/token).`;
    } else if (kind === 'gcp' && issuer !== GOOGLE_ISSUER) {
        problems.issuer = `Google Cloud issues tokens as ${GOOGLE_ISSUER}.`;
    } else if (kind === 'entra' && entraTenantOf(issuer) === null) {
        problems.issuer = 'Entra issues tokens as https://login.microsoftonline.com/<tenant ID>/v2.0 or https://sts.windows.net/<tenant ID>/.';
    }
    if (preset.needsJwks && !(fields.jwks_uri ?? '').trim()) problems.jwks_uri = 'A workload issuer needs its JWKS URI: the gateway checks each token\'s signature with it.';
    if (preset.needsTrustDomain && !TRUST_DOMAIN_PATTERN.test(fields.spiffe_trust_domain ?? '')) {
        problems.spiffe_trust_domain = 'The trust domain: lower-case letters, digits, dots, dashes and underscores, as in example.org.';
    }
    if ((fields.workload_audiences ?? []).length === 0 && !(atOwnAddress && namesAnAddress(kind))) {
        problems.workload_audiences = atOwnAddress
            ? 'Write the Application (client) ID of the application you registered for Brutor.'
            : 'A workload issuer needs at least one accepted audience.';
    }
    const lifetime = fields.max_token_lifetime_s;
    if (lifetime !== null && lifetime !== undefined && preset.lifetimeMax !== null && (!Number.isInteger(lifetime) || lifetime < MIN_LIFETIME_CEILING_S || lifetime > preset.lifetimeMax)) {
        problems.max_token_lifetime_s = `Between ${MIN_LIFETIME_CEILING_S} and ${preset.lifetimeMax} seconds, or empty for the default.`;
    }
    return problems;
}

// ---------------------------------------------------------------------------
// SPIFFE IDs (the SPIFFE ID specification)
// ---------------------------------------------------------------------------

export type SpiffeIdReason =
    | 'too_long'
    | 'scheme'
    | 'query_or_fragment'
    | 'trust_domain_empty'
    | 'trust_domain_too_long'
    | 'trust_domain_char'
    | 'path_trailing_slash'
    | 'path_empty_segment'
    | 'path_dot_segment'
    | 'path_char';

export type SpiffeId = { ok: true; trustDomain: string; path: string; hasPath: boolean } | { ok: false; reason: SpiffeIdReason };

const bytes = (value: string) => new TextEncoder().encode(value).length;
const SCHEME = 'spiffe://';

/** Reads a SPIFFE ID; the first rule it breaks is the reason. */
export function parseSpiffeId(id: string): SpiffeId {
    if (bytes(id) > 2048) return { ok: false, reason: 'too_long' };
    if (!id.startsWith(SCHEME)) return { ok: false, reason: 'scheme' };
    if (id.includes('?') || id.includes('#')) return { ok: false, reason: 'query_or_fragment' };
    const rest = id.slice(SCHEME.length);
    const slash = rest.indexOf('/');
    const trustDomain = slash === -1 ? rest : rest.slice(0, slash);
    const path = slash === -1 ? '' : rest.slice(slash);
    if (trustDomain === '') return { ok: false, reason: 'trust_domain_empty' };
    if (bytes(trustDomain) > 255) return { ok: false, reason: 'trust_domain_too_long' };
    if (!/^[a-z0-9._-]+$/.test(trustDomain)) return { ok: false, reason: 'trust_domain_char' };
    if (path !== '') {
        if (path.endsWith('/')) return { ok: false, reason: 'path_trailing_slash' };
        const segments = path.slice(1).split('/');
        if (segments.some((s) => s === '')) return { ok: false, reason: 'path_empty_segment' };
        if (segments.some((s) => s === '.' || s === '..')) return { ok: false, reason: 'path_dot_segment' };
        if (segments.some((s) => !/^[a-zA-Z0-9._-]+$/.test(s))) return { ok: false, reason: 'path_char' };
    }
    return { ok: true, trustDomain, path, hasPath: path !== '' };
}

/** A SPIFFE ID as the subject of a workload of `trustDomain`: `ok`, or why not. */
export function spiffeSubjectCheck(id: string, trustDomain: string): 'ok' | 'no_path' | 'trust_domain_mismatch' | SpiffeIdReason {
    const parsed = parseSpiffeId(id);
    if (!parsed.ok) return parsed.reason;
    if (!parsed.hasPath) return 'no_path';
    return parsed.trustDomain === trustDomain ? 'ok' : 'trust_domain_mismatch';
}

const SPIFFE_REASON_TEXT: Record<SpiffeIdReason, string> = {
    too_long: 'is longer than 2048 bytes',
    scheme: 'must start with spiffe://',
    query_or_fragment: 'may not hold ? or #',
    trust_domain_empty: 'has no trust domain',
    trust_domain_too_long: 'has a trust domain longer than 255 bytes',
    trust_domain_char: 'has a trust domain with a character other than lower-case letters, digits, . _ and -',
    path_trailing_slash: 'may not end with /',
    path_empty_segment: 'has an empty path segment (//)',
    path_dot_segment: 'has a . or .. path segment',
    path_char: 'has a path character other than letters, digits, . _ and -',
};

// ---------------------------------------------------------------------------
// The subject of an agent identity, per kind
// ---------------------------------------------------------------------------

const DNS_LABEL = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?$/;
const DNS_SUBDOMAIN = /^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$/;
/** A role ARN without a path, in every partition the gateway's STS check accepts: aws, aws-us-gov, aws-cn. */
const ROLE_ARN = /^arn:(?:aws|aws-us-gov|aws-cn):iam::[0-9]{12}:role\/[A-Za-z0-9+=,.@_-]{1,64}$/;

/**
 * Why `subject` cannot name a workload of the provider `idp`, or null. An
 * empty subject is not judged here (the field is optional), nor a kind whose
 * subjects have no fixed form. The subject is judged as it is sent, as the
 * Control Plane judges it: not trimmed.
 */
export function subjectProblem(idp: unknown, subject: string): string | null {
    const kind = workloadKindOf(idp);
    const value = subject;
    if (!kind || !value) return null;
    switch (kind) {
        case 'spiffe': {
            const trustDomain = getString(idp, 'spiffe_trust_domain') ?? '';
            const check = spiffeSubjectCheck(value, trustDomain);
            if (check === 'ok') return null;
            if (check === 'no_path') return 'A SPIFFE ID without a path names the trust domain, not a workload: add the workload\'s path.';
            if (check === 'trust_domain_mismatch') return `The SPIFFE ID is not in this provider's trust domain, ${trustDomain}.`;
            return `The SPIFFE ID ${SPIFFE_REASON_TEXT[check]}.`;
        }
        case 'kubernetes': {
            const m = /^system:serviceaccount:([^:]*):([^:]*)$/.exec(value);
            if (!m) return 'A Kubernetes subject is system:serviceaccount:<namespace>:<service account>.';
            if (m[1].length > 63 || !DNS_LABEL.test(m[1])) return 'The namespace must be a DNS label: up to 63 lower-case letters, digits and dashes.';
            if (m[2].length > 253 || !DNS_SUBDOMAIN.test(m[2])) return 'The service account name must be a DNS subdomain: lower-case letters, digits, dashes and dots.';
            return null;
        }
        case 'gcp':
            return /^[0-9]{1,32}$/.test(value) ? null : 'A Google Cloud subject is the service account\'s unique ID: digits only, not its e-mail address.';
        case 'aws_iam':
            return ROLE_ARN.test(value) ? null : 'An AWS subject is a role ARN without a path: arn:<aws, aws-us-gov or aws-cn>:iam::<12-digit account>:role/<name>.';
        case 'github_actions':
        case 'entra':
        case 'generic_oidc':
            return null;
    }
}

// ---------------------------------------------------------------------------
// Pinned claims
// ---------------------------------------------------------------------------

export type ClaimType = 'string' | 'integer' | 'boolean';
export const CLAIM_TYPES: readonly ClaimType[] = ['string', 'integer', 'boolean'];

export interface ClaimRow {
    name: string;
    type: ClaimType;
    value: string;
}

export type RequiredClaims = Record<string, string | number | boolean>;

/** The rows of stored claims, each value with its own type. A value of another type is not a pinned claim. */
export function claimRowsOf(value: unknown): ClaimRow[] {
    if (!isRecord(value)) return [];
    return Object.entries(value).flatMap(([name, v]): ClaimRow[] => {
        if (typeof v === 'string') return [{ name, type: 'string', value: v }];
        if (typeof v === 'number') return [{ name, type: 'integer', value: String(v) }];
        if (typeof v === 'boolean') return [{ name, type: 'boolean', value: String(v) }];
        return [];
    });
}

/**
 * The claims to send for `rows` (null: no claim pinned), and what keeps a
 * row from being sent at all. This only turns the rows into JSON: a number
 * that is not a finite number, a boolean that is not true or false, and a
 * name entered twice have no JSON to send. Every rule of a claim set (the
 * reserved names, the lengths, the count; an empty string is a value) is
 * the Control Plane's, which the dialog asks (`checkRequiredClaims`) and
 * which judges the save again: the console never refuses what it accepts.
 * A row left wholly empty is a row not yet filled in, and is not sent.
 */
export function claimsFromRows(rows: readonly ClaimRow[]): { claims: RequiredClaims | null; problems: string[] } {
    const problems: string[] = [];
    const claims: RequiredClaims = {};
    const seen = new Set<string>();
    for (const row of rows) {
        if (row.name === '' && row.value === '') continue;
        const { name } = row;
        if (seen.has(name)) {
            problems.push(`${name || 'A claim without a name'} is pinned twice.`);
            continue;
        }
        seen.add(name);
        if (row.type === 'string') {
            claims[name] = row.value;
        } else if (row.type === 'integer') {
            const n = row.value.trim() === '' ? NaN : Number(row.value);
            if (Number.isFinite(n)) claims[name] = n;
            else problems.push(`The value of ${name || 'a claim without a name'} is not a number.`);
        } else if (row.value === 'true' || row.value === 'false') {
            claims[name] = row.value === 'true';
        } else {
            problems.push(`The value of ${name || 'a claim without a name'} must be true or false.`);
        }
    }
    return { claims: seen.size > 0 ? claims : null, problems };
}

/** What the Control Plane said of a set of pinned claims. */
export type RequiredClaimsCheck = ApiResponse<'/v1/admin/agent-identities/required-claims/check', 'post'>;

/** The Control Plane's problems with a set of pinned claims, one sentence each (`member: problem`). */
export function claimsCheckProblems(check: RequiredClaimsCheck): string[] {
    return check.problems.map((p) => (p.member === null || p.member === undefined ? p.problem : `${p.member}: ${p.problem}`));
}

/** The tenant ID of an Entra issuer, or null. */
export function entraTenantOf(issuer: string): string | null {
    for (const re of ENTRA_ISSUERS) {
        const m = re.exec(issuer.trim());
        if (m) return m[1];
    }
    return null;
}

/** The rows a new agent identity of `kind` starts with. */
export function prefilledClaimRows(kind: WorkloadKind | null, issuer = ''): ClaimRow[] {
    if (kind === 'entra') {
        const tid = entraTenantOf(issuer);
        return tid ? [{ name: 'tid', type: 'string', value: tid }] : [];
    }
    if (kind === 'github_actions') {
        return [
            { name: 'repository', type: 'string', value: '' },
            { name: 'environment', type: 'string', value: '' },
        ];
    }
    return [];
}


// ---------------------------------------------------------------------------
// Coded refusals of the issuer and agent routes
// ---------------------------------------------------------------------------

/** `, and 12 more` when a refusal names part of the identities it counts. */
export function orphansMore(named: number, total: number | undefined): string {
    return total !== undefined && total > named ? `, and ${total - named} more` : '';
}

/** A sentence for a coded refusal of the issuer and agent routes: what it was refused for, and what to do. */
export function identityRefusalSentence(refusal: ServerRefusal): string {
    const { context } = refusal;
    switch (refusal.code) {
        case 'idp_change_orphans_agents': {
            const agentIds = (getArray(context, 'agent_ids') ?? []).filter((id): id is string => typeof id === 'string');
            return `This change would leave agent identities that use this provider unable to authenticate: ${agentIds.join(', ')}${orphansMore(agentIds.length, getNumber(context, 'agents_total'))}. Change their subjects or pinned claims first.`;
        }
        case 'aws_server_id_exists':
            return 'Another AWS IAM provider of this tenant has this server id. Generate a new one.';
        case 'idp_preset_invalid': {
            const problem = getString(context, 'problem');
            // The message mostly repeats the problem, which is said once.
            const more = refusal.message && !(problem && refusal.message.includes(problem)) ? ` ${refusal.message}` : '';
            return `The provider does not fit its kind: ${getString(context, 'field') ?? 'a field'} (${problem ?? 'invalid'}).${more}`;
        }
        case 'verify_token_core_unavailable':
            return 'The gateway could not be reached to verify the token. Try again when it is running.';
        default:
            return refusal.message ?? refusal.code;
    }
}

// ---------------------------------------------------------------------------
// "Verify a token"
// ---------------------------------------------------------------------------

/** The checks of a verification, in the order the gateway runs them. */
export const VERIFY_CHECKS = [
    'format',
    'idp',
    'issuer',
    'key',
    'algorithm',
    'signature',
    'audience',
    'expiry',
    'not_before',
    'issued_at',
    'lifetime',
    'subject',
    'spiffe_id',
    'trust_domain',
    'aws_request',
    'aws_sts',
    'aws_principal',
    'agent',
    'required_claims',
    'acting_group',
    'policy',
] as const;

type VerifyAnswer = ApiResponse<'/v1/admin/idps/{idp_id}/verify-token', 'post'>;
type CheckStatus = VerifyAnswer['checks'][number]['status'];
const CHECK_STATUSES = ['pass', 'fail', 'skipped'] as const satisfies readonly CheckStatus[];
const USABLE_ON = ['governed_routes', 'token_exchange_only'] as const satisfies readonly NonNullable<VerifyAnswer['usable_on']>[];

export interface VerifyCheck {
    check: string;
    status: (typeof CHECK_STATUSES)[number];
    detail: string | null;
}

export interface VerifyClaims {
    iss?: string;
    sub?: string;
    aud?: string[];
    iat?: number;
    exp?: number;
    nbf?: number;
    kid?: string;
    alg?: string;
}

export interface VerifyTokenResult {
    verified: boolean;
    usableOn: (typeof USABLE_ON)[number] | null;
    checks: VerifyCheck[];
    claims: VerifyClaims | null;
    agent: { id: string; name: string; stands: boolean } | null;
    actingGroup: { id: string; name: string } | null;
    level: string | null;
    verdict: { outcome: string; reason: string | null; required: string | null; aiSystemId: string | null } | null;
}

const unreadable = (why: string) => new Error(`The verification answer could not be read: ${why}.`);

function claimsOf(value: unknown): VerifyClaims | null {
    if (!isRecord(value)) return null;
    const claims: VerifyClaims = {};
    for (const key of ['iss', 'sub', 'kid', 'alg'] as const) {
        const v = getString(value, key);
        if (v !== undefined) claims[key] = v;
    }
    for (const key of ['iat', 'exp', 'nbf'] as const) {
        const v = getNumber(value, key);
        if (v !== undefined) claims[key] = v;
    }
    const aud = value.aud;
    if (typeof aud === 'string') claims.aud = [aud];
    else if (Array.isArray(aud)) claims.aud = aud.filter((a): a is string => typeof a === 'string');
    return claims;
}

/**
 * Reads the answer of "verify a token". Only the registered claims are kept:
 * the gateway sends no others, and the console shows no others.
 */
export function verifyTokenResultOf(value: unknown): VerifyTokenResult {
    const verified = getBoolean(value, 'verified');
    const rawChecks = getArray(value, 'checks');
    if (verified === undefined || rawChecks === undefined) throw unreadable('no verdict or no checks');
    const checks = rawChecks.map((item): VerifyCheck => {
        const check = getString(item, 'check');
        const status = getString(item, 'status');
        const known = CHECK_STATUSES.find((s) => s === status);
        if (!check || !known) throw unreadable('a check without a name or a known status');
        return { check, status: known, detail: getString(item, 'detail') ?? null };
    });
    const usable = getString(value, 'usable_on');
    const agent = getRecord(value, 'agent');
    const group = getRecord(value, 'acting_group');
    const verdict = getRecord(value, 'verdict');
    const agentId = getString(agent, 'id');
    const groupId = getString(group, 'id');
    const outcome = getString(verdict, 'outcome');
    return {
        verified,
        usableOn: USABLE_ON.find((u) => u === usable) ?? null,
        checks,
        claims: claimsOf(getRecord(value, 'claims')),
        agent: agentId ? { id: agentId, name: getString(agent, 'name') ?? agentId, stands: getBoolean(agent, 'stands') ?? false } : null,
        actingGroup: groupId ? { id: groupId, name: getString(group, 'name') ?? groupId } : null,
        level: getString(value, 'level') ?? null,
        verdict: outcome
            ? { outcome, reason: getString(verdict, 'reason') ?? null, required: getString(verdict, 'required') ?? null, aiSystemId: getString(verdict, 'ai_system_id') ?? null }
            : null,
    };
}
