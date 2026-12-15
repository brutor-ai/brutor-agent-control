/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The identity policy: what credential a caller of a resource group must
 * present, and what the console reads of it.
 *
 * A group's effective policy is resolved from the development default, the
 * tenant default, every explicit policy down the group's hierarchy, the
 * production floor of an AI System in a production stage, and the high-risk
 * floor, field by field, the stricter value winning. The Control Plane
 * resolves it; the console shows the result, where each field comes from,
 * and the floor a group's own policy may not go below.
 *
 * Every answer of the identity routes is read here, through `narrow.ts`, and
 * nowhere else. The shapes below are the generated Control Plane types; where
 * the Control Plane answers a member as a free dictionary (a resolved policy,
 * a source) or as a free string (a credential's kind and level), the shape
 * reads it as the policy or the vocabulary it is. An answer that does not
 * have them is refused (an error the screen shows), never read as a weaker
 * policy.
 */

import type { Answered, ApiResponse } from './api/controlPlaneTypes';
import type { components } from './generated/control-plane-api';
import { getArray, getBoolean, getNumber, getRecord, getString, isRecord } from './narrow';
import { refusalCode, serverRefusal } from './serverRefusal';

type Schemas = components['schemas'];

// ---------------------------------------------------------------------------
// Permissions
// ---------------------------------------------------------------------------

/** Read a group's identity policy and an AI System's credentials. */
export const IDENTITY_POLICY_READ = 'identity_policy:read';
/** Write a group's identity policy and the tenant identity default. */
export const IDENTITY_POLICY_MANAGE = 'identity_policy:manage';

// ---------------------------------------------------------------------------
// Vocabulary
// ---------------------------------------------------------------------------

/** The credential levels, weakest first. */
export const ASSURANCE_LEVELS = ['key', 'bound_key', 'workload', 'workload_pop'] as const satisfies readonly Schemas['IdentityPolicyModel']['min_assurance'][];
export type AssuranceLevel = (typeof ASSURANCE_LEVELS)[number];

export const POLICY_MODES = ['audit', 'enforce'] as const satisfies readonly Schemas['IdentityPolicyModel']['mode'][];
export type PolicyMode = (typeof POLICY_MODES)[number];

export const CREDENTIAL_KINDS = [
    'api_key',
    'workload_token',
    'x509_svid',
    'brutor_token',
    'human_session',
    'mcp_oauth_token',
    'platform_service',
    'anonymous',
] as const;
export type CredentialKind = (typeof CREDENTIAL_KINDS)[number];

export const SOURCE_KINDS = ['default', 'tenant_default', 'explicit', 'lifecycle', 'risk_floor', 'intersection', 'union'] as const;
export type PolicySourceKind = (typeof SOURCE_KINDS)[number];

/**
 * The class of a client address's network, as the gateway stamps it: four
 * decided from the address alone, `cloud` and `other` (every other public
 * address) told apart only by the published cloud IP ranges.
 */
export const NETWORK_CLASSES = ['loopback', 'private', 'cgnat', 'link_local', 'cloud', 'other'] as const;
export type NetworkClass = (typeof NETWORK_CLASSES)[number];

export const NETWORK_CLASS_LABELS: Record<NetworkClass, string> = {
    loopback: 'Loopback',
    private: 'Private (RFC 1918, ULA)',
    cgnat: 'Carrier-grade NAT',
    link_local: 'Link-local',
    cloud: 'Cloud provider',
    other: 'Other public',
};

/** The classes only the cloud IP ranges tell apart: a rule naming one fails closed without usable ranges. */
export const RANGE_DEPENDENT_CLASSES: readonly NetworkClass[] = ['cloud', 'other'];

export const isNetworkClass = (value: unknown): value is NetworkClass => (NETWORK_CLASSES as readonly unknown[]).includes(value);

/** A network class in words; a value the console does not know is shown as it is. */
export const networkClassText = (cls: string): string => (isNetworkClass(cls) ? NETWORK_CLASS_LABELS[cls] : cls);

/** Classes as the Control Plane stores them: distinct, in byte order (`sorted` in Python). */
export function sortedClasses(classes: readonly NetworkClass[]): NetworkClass[] {
    return [...new Set(classes)].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

/** The fields of a policy, in the order the Control Plane names them. */
export const POLICY_FIELDS = [
    'mode',
    'min_assurance',
    'allow_user_keys',
    'allowed_issuers',
    'max_token_lifetime_s',
    'max_key_ttl_days',
    'network_findings_include_workload',
    'key_refused_network_classes',
] as const satisfies readonly (keyof IdentityPolicy)[];
export type PolicyField = (typeof POLICY_FIELDS)[number];

export const LEVEL_LABELS: Record<AssuranceLevel, string> = {
    key: 'Key',
    bound_key: 'Bound key',
    workload: 'Workload',
    workload_pop: 'Workload + proof of possession',
};

export const KIND_LABELS: Record<CredentialKind, string> = {
    api_key: 'API key',
    workload_token: 'Workload token',
    x509_svid: 'X.509 SVID',
    brutor_token: 'Brutor token',
    human_session: 'Person (session)',
    mcp_oauth_token: "Person (MCP client's OAuth token)",
    platform_service: 'Platform service',
    anonymous: 'Anonymous',
};

export const FIELD_LABELS: Record<PolicyField, string> = {
    mode: 'Mode',
    min_assurance: 'Minimum credential level',
    allow_user_keys: 'Personal API keys',
    allowed_issuers: 'Identity providers',
    max_token_lifetime_s: 'Longest workload token',
    max_key_ttl_days: 'Longest API key lifetime',
    network_findings_include_workload: 'Network findings for workload credentials',
    key_refused_network_classes: 'Networks API keys are refused from',
};

/** What the network-findings member means, in one line. */
export const NETWORK_FINDINGS_WORKLOAD_MEANING =
    'Also raise the network findings (first seen network, concurrent networks, first seen client) for workload credentials. They always run for API keys, whatever this says.';

/** What the refused-classes member does, in one line. */
export const KEY_REFUSED_CLASSES_MEANING =
    'API keys of this group used from a network of a chosen class are refused (enforce) or recorded as would be refused (audit). Workload credentials are never refused by it. None chosen refuses nothing.';

/** The warning beside a rule naming `cloud` or `other` while the cloud IP ranges are not usable. */
export const RANGES_NOT_USABLE_WARNING =
    'The cloud IP ranges are missing, incomplete or older than 30 days: the gateway cannot tell cloud from other public networks, so a rule naming either refuses API keys from every public address until the ranges are refreshed.';

/** The same warning when the classification status could not be read. */
export const RANGES_UNKNOWN_WARNING =
    'Whether the cloud IP ranges are usable could not be read. Without usable ranges (every provider loaded and at most 30 days old) the gateway cannot tell cloud from other public networks, and a rule naming either refuses API keys from every public address.';

// ---------------------------------------------------------------------------
// Choosing how agents authenticate
// ---------------------------------------------------------------------------

/** The docs guide that compares the ways an agent can authenticate. */
export const CHOOSING_IDENTITY_PATH = '/build-demo-system-agent/identity/choosing/';
export const CHOOSING_IDENTITY_URL = `https://docs.brutor.ai${CHOOSING_IDENTITY_PATH}`;

/** One option an administrator chooses between: what it proves, and what a copy of the credential can do. */
export interface TradeOff {
    option: string;
    label: string;
    proves: string;
    copied: string;
}

/** The credential levels, weakest first. */
export const LEVEL_TRADE_OFFS: readonly TradeOff[] = [
    { option: 'key', label: 'Key', proves: 'Only that the caller holds the key.', copied: 'Works from anywhere until it is revoked.' },
    {
        option: 'bound_key',
        label: 'Bound key',
        proves: 'The call came from an allowed network with an unexpired key, not which workload made it.',
        copied: 'Works from inside the allowed networks until the key expires.',
    },
    {
        option: 'workload',
        label: 'Workload',
        proves: 'An identity provider you trust vouches for this agent\'s workload.',
        copied: 'Works until the token expires (minutes).',
    },
    {
        option: 'workload_pop',
        label: 'Workload + proof of possession',
        proves: 'The caller holds the workload\'s private key.',
        copied: 'Useless without the private key.',
    },
];

/**
 * The levels a policy may require, by the Control Plane's own rule: a
 * group's policy may not require less than the floor it inherits (its
 * `inherited_floor.min_assurance`; a write below it is refused with
 * `identity_policy_below_floor`), and the tenant default has no floor
 * (`floor` null). The floor is the server's: it is `workload` for an AI
 * System in production, lowered to `bound_key` by a gate exception of the
 * system or by the tenant setting for network-bound keys, and never for a
 * high-risk system. So `bound_key` is offered exactly where the server
 * accepts it. `current`, the level a stored policy holds, is shown even
 * below the floor, so that it can be seen and raised.
 */
export function levelsToOffer(floor: AssuranceLevel | null, current?: string): AssuranceLevel[] {
    const lowest = floor === null ? 0 : levelRank(floor);
    return ASSURANCE_LEVELS.filter((level) => levelRank(level) >= lowest || level === current);
}

/** An API key against workload identity, in the API key dialog. */
export const KEY_TRADE_OFFS: readonly TradeOff[] = [
    { ...LEVEL_TRADE_OFFS[0], label: 'API key (level key)' },
    { ...LEVEL_TRADE_OFFS[2], label: 'Workload identity, instead of a key (level workload)' },
];

export const KEY_PRODUCTION_NOTE = 'An AI System in production requires workload identity: the gateway refuses API keys for it.';

/** What applies where nothing else contributes: audit, level key. */
export const DEVELOPMENT_DEFAULT: IdentityPolicy = {
    mode: 'audit',
    min_assurance: 'key',
    allow_user_keys: true,
    allowed_issuers: null,
    max_token_lifetime_s: 3600,
    max_key_ttl_days: null,
    network_findings_include_workload: false,
    key_refused_network_classes: [],
};

/** The personal-key ceiling, in days, when no tenant default sets one. */
export const DEFAULT_USER_KEY_TTL_DAYS = 90;

/** The token lifetime a policy may require, in seconds, and the key lifetime ceiling, in days. */
export const TOKEN_LIFETIME_RANGE = { min: 60, max: 3600 } as const;
export const KEY_TTL_RANGE = { min: 1, max: 3650 } as const;

export function levelRank(level: AssuranceLevel): number {
    return ASSURANCE_LEVELS.indexOf(level);
}

const isLevel = (value: unknown): value is AssuranceLevel => (ASSURANCE_LEVELS as readonly unknown[]).includes(value);
const isMode = (value: unknown): value is PolicyMode => (POLICY_MODES as readonly unknown[]).includes(value);
const isKind = (value: unknown): value is CredentialKind => (CREDENTIAL_KINDS as readonly unknown[]).includes(value);
const isSourceKind = (value: unknown): value is PolicySourceKind => (SOURCE_KINDS as readonly unknown[]).includes(value);

// ---------------------------------------------------------------------------
// Shapes
// ---------------------------------------------------------------------------

/**
 * The members of a policy the console reads at the boundary (`lib/narrow.ts`)
 * into typed members.
 */
interface NetworkPolicyMembers {
    /** Also raise the network findings for workload credentials (key credentials always have them). */
    network_findings_include_workload: boolean;
    /** Network classes an API key of the group is refused from; [] refuses nothing. Stored sorted. */
    key_refused_network_classes: NetworkClass[];
}

/** A complete policy, stored on a group or resolved: the Control Plane's model, all eight members and no other. */
export type IdentityPolicy = Omit<Schemas['IdentityPolicyModel'], keyof NetworkPolicyMembers> & NetworkPolicyMembers;

/** The tenant identity default: a policy and the personal-key ceiling. */
export type IdentityPolicyDefault = Omit<Schemas['IdentityPolicyDefaultModel'], keyof NetworkPolicyMembers> & NetworkPolicyMembers;

/**
 * Where a field of the effective policy comes from. The Control Plane
 * answers it as a free dictionary; these are the members it writes.
 */
export interface PolicySource {
    kind: PolicySourceKind;
    group_id?: string;
    group_name?: string;
    stage?: string;
    risk_tier?: string;
    /** A production floor lowered to `bound_key` by a gate exception of the AI System. */
    lowered_by_exception?: boolean;
    /** A production floor lowered to `bound_key` by the tenant setting that accepts network-bound keys in production. */
    lowered_by_tenant_setting?: boolean;
}

type PolicyAnswer = ApiResponse<'/v1/admin/resource-groups/{group_id}/identity-policy', 'get'>;

/**
 * `GET` and `PUT /v1/admin/resource-groups/{group_id}/identity-policy`: the
 * Control Plane's answer, with the members it answers as free dictionaries
 * read as policies and sources.
 */
export type IdentityPolicyResponse = Omit<PolicyAnswer, 'policy' | 'effective' | 'inherited_floor' | 'sources'> & {
    /** The group's own stored policy. */
    policy: IdentityPolicy | null;
    effective: IdentityPolicy;
    /** What the group inherits: its own policy may not be looser. */
    inherited_floor: IdentityPolicy;
    sources: Record<PolicyField, PolicySource>;
};

type CredentialsAnswer = ApiResponse<'/v1/admin/ai-systems/{ai_system_id}/identity/credentials', 'get'>;

/**
 * One credential an AI System has seen (`GET …/identity/credentials`): the
 * Control Plane's item, with its kind and level read as the vocabulary's.
 * `credential_ref` is null for a credential that has no reference.
 */
export type IdentityCredential = Omit<CredentialsAnswer['items'][number], 'credential_kind' | 'credential_assurance'> & {
    credential_kind: CredentialKind;
    /** null for kinds outside the ladder (a person's session, the platform service, anonymous). */
    credential_assurance: AssuranceLevel | null;
    /** Distinct client networks (/24 or /48) of its calls in the window. */
    networks: number;
    /** The network class of its latest call; null when that call had no client address. */
    last_network_class: NetworkClass | null;
    /**
     * X.509-SVIDs: an agent's certificates are listed once per SPIFFE ID
     * (`x509:<spiffe_id>`), with the number of certificates seen in the
     * window; null for every other kind.
     */
    certificate_count: number | null;
    /** The live certificate denials of the agent the item names; null when it names none. */
    certificate_denial_count: number | null;
};

export type IdentityCredentialList = Omit<CredentialsAnswer, 'items'> & { items: IdentityCredential[] };

/** A credential that keeps the lifecycle gate's workload identity requirement unmet: the Control Plane's, with its level read. */
export type OffendingCredential = Omit<Answered<Schemas['OffendingCredential']>, 'credential_assurance'> & {
    credential_assurance: AssuranceLevel | null;
};

// ---------------------------------------------------------------------------
// Reading the answers
// ---------------------------------------------------------------------------

const optionalString = (value: unknown, key: string): string | null | undefined => {
    if (!isRecord(value) || value[key] === null || value[key] === undefined) return null;
    return getString(value, key);
};

/** A complete policy, or null when `value` is not one. */
export function parseIdentityPolicy(value: unknown): IdentityPolicy | null {
    if (!isRecord(value)) return null;
    const mode = value.mode;
    const level = value.min_assurance;
    const allowUserKeys = getBoolean(value, 'allow_user_keys');
    const lifetime = getNumber(value, 'max_token_lifetime_s');
    const issuers = value.allowed_issuers;
    const ttl = value.max_key_ttl_days;
    const includeWorkload = getBoolean(value, 'network_findings_include_workload');
    const refused = value.key_refused_network_classes;
    if (!isMode(mode) || !isLevel(level) || allowUserKeys === undefined || lifetime === undefined || includeWorkload === undefined) return null;
    if (issuers !== null && !(Array.isArray(issuers) && issuers.every((issuer) => typeof issuer === 'string'))) return null;
    if (ttl !== null && getNumber(value, 'max_key_ttl_days') === undefined) return null;
    // Every member is required: a policy without one is not a policy (the Control Plane answers all eight).
    // The classes are distinct: a repeated one is not read away.
    if (!Array.isArray(refused) || !refused.every(isNetworkClass) || new Set(refused).size !== refused.length) return null;
    return {
        mode,
        min_assurance: level,
        allow_user_keys: allowUserKeys,
        allowed_issuers: Array.isArray(issuers) ? issuers.filter((issuer): issuer is string => typeof issuer === 'string') : null,
        max_token_lifetime_s: lifetime,
        max_key_ttl_days: ttl === null ? null : (ttl as number),
        network_findings_include_workload: includeWorkload,
        key_refused_network_classes: sortedClasses(refused),
    };
}

function parseSource(value: unknown): PolicySource | null {
    if (!isRecord(value) || !isSourceKind(value.kind)) return null;
    const source: PolicySource = { kind: value.kind };
    for (const key of ['group_id', 'group_name', 'stage', 'risk_tier'] as const) {
        const text = getString(value, key);
        if (text !== undefined) source[key] = text;
    }
    for (const key of ['lowered_by_exception', 'lowered_by_tenant_setting'] as const) {
        const lowered = getBoolean(value, key);
        if (lowered !== undefined) source[key] = lowered;
    }
    return source;
}

function unreadable(what: string): Error {
    return new Error(`The Control Plane's answer about ${what} could not be read.`);
}

/** The answer of the identity policy route; throws when it does not have its shape. */
export function parseIdentityPolicyResponse(value: unknown): IdentityPolicyResponse {
    const what = 'the identity policy';
    const groupId = getString(value, 'group_id');
    const effective = parseIdentityPolicy(getRecord(value, 'effective'));
    const floor = parseIdentityPolicy(getRecord(value, 'inherited_floor'));
    const stored = isRecord(value) ? value.policy : undefined;
    const policy = stored === null ? null : parseIdentityPolicy(stored);
    const sourcesIn = getRecord(value, 'sources');
    if (!isRecord(value) || groupId === undefined || !effective || !floor || (stored !== null && !policy) || !sourcesIn) throw unreadable(what);
    const sources: Partial<Record<PolicyField, PolicySource>> = {};
    for (const field of POLICY_FIELDS) {
        const source = parseSource(sourcesIn[field]);
        if (!source) throw unreadable(what);
        sources[field] = source;
    }
    // The compliance profile's framework blocks, read with the tier for the high-risk decision.
    const frameworks: Record<string, Record<string, unknown>> = {};
    for (const [name, block] of Object.entries(getRecord(value, 'compliance_frameworks') ?? {})) {
        if (isRecord(block)) frameworks[name] = block;
    }
    return {
        group_id: groupId,
        group_name: getString(value, 'group_name') ?? groupId,
        is_ai_system: getBoolean(value, 'is_ai_system') ?? false,
        lifecycle_stage: getString(value, 'lifecycle_stage') ?? null,
        eu_ai_act_risk_tier: getString(value, 'eu_ai_act_risk_tier') ?? null,
        compliance_frameworks: frameworks,
        attributed_to_ai_system: getBoolean(value, 'attributed_to_ai_system') ?? false,
        policy,
        effective,
        inherited_floor: floor,
        sources: sources as Record<PolicyField, PolicySource>,
        max_user_key_ttl_days: getNumber(value, 'max_user_key_ttl_days') ?? 90,
    };
}

function parseCredential(value: unknown): IdentityCredential | null {
    const ref = optionalString(value, 'credential_ref');
    const kind = isRecord(value) ? value.credential_kind : undefined;
    const level = isRecord(value) ? value.credential_assurance : undefined;
    const calls = getNumber(value, 'calls');
    if (ref === undefined || !isKind(kind) || !(level === null || level === undefined || isLevel(level)) || calls === undefined) return null;
    const strings = ['first_seen', 'last_seen', 'api_key_id', 'api_key_name', 'agent_id'] as const;
    const read = Object.fromEntries(strings.map((key) => [key, optionalString(value, key)])) as Record<(typeof strings)[number], string | null | undefined>;
    if (strings.some((key) => read[key] === undefined)) return null;
    const last = isRecord(value) ? value.last_network_class : undefined;
    const lastClass = isNetworkClass(last) ? last : null;
    return {
        credential_ref: ref,
        credential_kind: kind,
        credential_assurance: level ?? null,
        calls,
        below_policy_calls: getNumber(value, 'below_policy_calls') ?? 0,
        refused_calls: getNumber(value, 'refused_calls') ?? 0,
        first_seen: read.first_seen ?? null,
        last_seen: read.last_seen ?? null,
        api_key_id: read.api_key_id ?? null,
        api_key_name: read.api_key_name ?? null,
        agent_id: read.agent_id ?? null,
        token_count: getNumber(value, 'token_count') ?? null,
        networks: getNumber(value, 'networks') ?? 0,
        last_network_class: lastClass,
        certificate_count: getNumber(value, 'certificate_count') ?? null,
        certificate_denial_count: getNumber(value, 'certificate_denial_count') ?? null,
    };
}

/** The answer of the credentials route; throws when it does not have its shape. */
export function parseIdentityCredentials(value: unknown): IdentityCredentialList {
    const items = getArray(value, 'items');
    if (!items) throw unreadable('the credentials of this AI System');
    const parsed = items.map(parseCredential);
    if (parsed.some((item) => item === null)) throw unreadable('the credentials of this AI System');
    const list = parsed as IdentityCredential[];
    return { items: list, total: getNumber(value, 'total') ?? list.length };
}

/**
 * The offending credentials a gate requirement carries (the workload
 * identity requirement, when unmet), or null when it carries none. An entry
 * that cannot be read is left out; the total is the Control Plane's.
 */
export function offendingCredentialsOf(requirement: unknown): { items: OffendingCredential[]; total: number } | null {
    const listed = getArray(requirement, 'offending_credentials');
    if (!listed) return null;
    const items = listed.flatMap((entry): OffendingCredential[] => {
        const ref = optionalString(entry, 'credential_ref');
        const kind = getString(entry, 'credential_kind');
        const level = isRecord(entry) ? entry.credential_assurance : undefined;
        const calls = getNumber(entry, 'calls');
        const lastSeen = optionalString(entry, 'last_seen');
        if (ref === undefined || kind === undefined || !(level === null || level === undefined || isLevel(level)) || calls === undefined || lastSeen === undefined) return [];
        return [{ credential_ref: ref, credential_kind: kind, credential_assurance: level ?? null, calls, last_seen: lastSeen }];
    });
    return { items, total: getNumber(requirement, 'offending_total') ?? items.length };
}

/** Why an agent of a system cannot present the level the system needs. */
export const AGENT_UNABLE_REASONS = ['issuer_not_allowed', 'form_not_offered', 'no_credential', 'below_level'] as const;
export type AgentUnableReason = (typeof AGENT_UNABLE_REASONS)[number];

/** The unmet reason of the workload identity requirement when the level cannot be presented. */
export const REQUIRED_LEVEL_NOT_PRESENTABLE = 'required_level_not_presentable';

export interface CredentialFormView {
    form: string;
    level: AssuranceLevel;
    label: string;
}

export interface AgentUnable {
    agent_id: string;
    name: string;
    idp_server_id: string | null;
    group_id: string;
    reason: AgentUnableReason;
    required: AssuranceLevel;
    required_differs: boolean;
    reaches: AssuranceLevel | null;
    forms: string[];
    forms_not_offered: string[];
    /**
     * Each form with whether the agent can present it and, when not, the
     * registry's reason codes (the credential forms route answers the same).
     */
    form_verdicts: Array<{ form: string; presentable: boolean; reasons: string[] }>;
}

/** Whether a level can be presented, as the gate answers it. */
export interface Presentability {
    required: AssuranceLevel;
    stage: string;
    lowered_by: string[];
    installation_offers_level: boolean;
    offered_forms: CredentialFormView[];
    agents_total: number;
    agents_unable: AgentUnable[];
    agents_unable_total: number;
    docs_url: string | null;
}

const strings = (value: unknown, key: string): string[] =>
    (getArray(value, key) ?? []).filter((item): item is string => typeof item === 'string');

const isAgentUnableReason = (value: unknown): value is AgentUnableReason =>
    (AGENT_UNABLE_REASONS as readonly unknown[]).includes(value);

/**
 * The unmet reasons a gate requirement carries (`required_level_not_presentable`,
 * `credentials_below_level`, …), or an empty list.
 */
export function unmetReasonsOf(requirement: unknown): string[] {
    return strings(requirement, 'unmet_reasons');
}

/**
 * Why the level a system needs cannot be presented: the level, the forms this
 * installation offers, the agents that cannot present it. Null when the
 * requirement carries no such answer or it cannot be read. An agent entry that
 * cannot be read is left out; the total is the Control Plane's.
 */
export function presentabilityOf(requirement: unknown): Presentability | null {
    const value = getRecord(requirement, 'presentability');
    if (!value) return null;
    const required = value.required;
    const stage = getString(value, 'stage');
    const offers = getBoolean(value, 'installation_offers_level');
    if (!isLevel(required) || stage === undefined || offers === undefined) return null;
    const offered = (getArray(value, 'offered_forms') ?? []).flatMap((entry): CredentialFormView[] => {
        const form = getString(entry, 'form');
        const level = isRecord(entry) ? entry.level : undefined;
        if (form === undefined || !isLevel(level)) return [];
        return [{ form, level, label: getString(entry, 'label') ?? form }];
    });
    const agents = (getArray(value, 'agents_unable') ?? []).flatMap((entry): AgentUnable[] => {
        const agentId = getString(entry, 'agent_id');
        const name = getString(entry, 'name');
        const groupId = getString(entry, 'group_id');
        const reason = isRecord(entry) ? entry.reason : undefined;
        const agentRequired = isRecord(entry) ? entry.required : undefined;
        const reaches = isRecord(entry) ? entry.reaches : undefined;
        if (agentId === undefined || name === undefined || groupId === undefined || !isAgentUnableReason(reason) || !isLevel(agentRequired)) return [];
        return [{
            agent_id: agentId,
            name,
            idp_server_id: optionalString(entry, 'idp_server_id') ?? null,
            group_id: groupId,
            reason,
            required: agentRequired,
            required_differs: getBoolean(entry, 'required_differs') ?? false,
            reaches: isLevel(reaches) ? reaches : null,
            forms: strings(entry, 'forms'),
            forms_not_offered: strings(entry, 'forms_not_offered'),
            form_verdicts: (getArray(entry, 'form_verdicts') ?? []).flatMap((verdict) => {
                const form = getString(verdict, 'form');
                return form === undefined ? [] : [{ form, presentable: getBoolean(verdict, 'presentable') ?? false, reasons: strings(verdict, 'reasons') }];
            }),
        }];
    });
    return {
        required,
        stage,
        lowered_by: strings(value, 'lowered_by'),
        installation_offers_level: offers,
        offered_forms: offered,
        agents_total: getNumber(value, 'agents_total') ?? agents.length,
        agents_unable: agents,
        agents_unable_total: getNumber(value, 'agents_unable_total') ?? agents.length,
        docs_url: getString(value, 'docs_url') ?? null,
    };
}

/** Why one agent cannot present the level, as a sentence fragment. */
export function agentUnableText(agent: AgentUnable): string {
    let why: string;
    switch (agent.reason) {
        case 'issuer_not_allowed':
            why = `its identity provider${agent.idp_server_id ? ` ${agent.idp_server_id}` : ''} is not an allowed issuer`;
            break;
        case 'form_not_offered':
            why = `configured for ${agent.forms_not_offered.join(', ')}, which this installation does not offer`;
            break;
        case 'no_credential':
            why = 'no workload issuer and no API key it can use';
            break;
        case 'below_level':
            why = `reaches ${agent.reaches ? LEVEL_LABELS[agent.reaches] : 'no level'} at most (${agent.forms.join(', ')})`;
            break;
    }
    return agent.required_differs ? `${why}; its group requires ${LEVEL_LABELS[agent.required]}` : why;
}

/**
 * A credential's identity in a list: the Control Plane counts a credential
 * per reference, kind and level, and a reference may be null.
 */
export function credentialKey(credential: Pick<OffendingCredential, 'credential_ref' | 'credential_kind' | 'credential_assurance'>): string {
    return `${credential.credential_kind}|${credential.credential_assurance ?? ''}|${credential.credential_ref ?? ''}`;
}

/** The tenant identity default of a tenant record, or null when none is set. Throws when it is set but cannot be read. */
export function identityPolicyDefaultOf(tenant: unknown): IdentityPolicyDefault | null {
    if (!isRecord(tenant) || tenant.identity_policy_default === null || tenant.identity_policy_default === undefined) return null;
    const stored = tenant.identity_policy_default;
    const policy = parseIdentityPolicy(stored);
    const ceiling = getNumber(stored, 'max_user_key_ttl_days');
    if (!policy || ceiling === undefined) throw new Error('The tenant identity default could not be read.');
    return { ...policy, max_user_key_ttl_days: ceiling };
}

// ---------------------------------------------------------------------------
// Saying it
// ---------------------------------------------------------------------------

/** Where a field comes from, as a sentence fragment: "inherited from Lending (lifecycle: active)". */
export function sourceText(source: PolicySource, acting?: { group_id: string }): string {
    let text: string;
    switch (source.kind) {
        case 'default':
            text = 'the development default';
            break;
        case 'tenant_default':
            text = 'the tenant default';
            break;
        case 'intersection':
            text = 'the intersection of the issuer lists of the hierarchy';
            break;
        case 'union':
            text = 'the union of the classes several policies of the hierarchy refuse';
            break;
        default: {
            const what =
                source.kind === 'explicit'
                    ? 'explicit policy'
                    : source.kind === 'lifecycle'
                      ? `lifecycle: ${source.stage ?? 'production'}`
                      : `high-risk floor: ${source.risk_tier ?? 'high'}`;
            const who = acting && source.group_id === acting.group_id ? 'this group' : `inherited from ${source.group_name ?? source.group_id ?? 'an ancestor'}`;
            text = `${who} (${what})`;
        }
    }
    if (source.lowered_by_exception) text = `${text}, lowered by a gate exception`;
    if (source.lowered_by_tenant_setting) text = `${text}, network-bound keys accepted (tenant setting)`;
    return text;
}

/** A field's value as the console shows it. */
export function fieldValueText(field: PolicyField, value: unknown): string {
    // A value of a shape the field does not take is shown as the JSON it is.
    const raw = (): string => (typeof value === 'string' ? value : JSON.stringify(value) ?? 'nothing');
    if (field === 'min_assurance' && isLevel(value)) return LEVEL_LABELS[value];
    if (field === 'allow_user_keys') return value === true ? 'accepted' : value === false ? 'refused' : raw();
    if (field === 'allowed_issuers') return Array.isArray(value) ? (value.length ? value.map((v) => (typeof v === 'string' ? v : JSON.stringify(v))).join(', ') : 'none') : value === null ? 'any' : raw();
    if (field === 'max_token_lifetime_s') return typeof value === 'number' ? `${value} s` : raw();
    if (field === 'max_key_ttl_days') return value === null ? 'no ceiling' : typeof value === 'number' ? `${value} days` : raw();
    if (field === 'network_findings_include_workload') return value === true ? 'API keys and workload credentials' : value === false ? 'API keys only' : raw();
    if (field === 'key_refused_network_classes') {
        if (!Array.isArray(value)) return raw();
        if (value.length === 0) return 'none (no network class refused)';
        return value.map((cls) => (isNetworkClass(cls) ? NETWORK_CLASS_LABELS[cls] : JSON.stringify(cls))).join(', ');
    }
    return raw();
}

/**
 * An entry of a contract diff about the AI System's identity policy
 * (`kind: "identity_policy"`), in words: the field, its value before and
 * after. A loosened field is in the diff's `widened` list, a tightened one in
 * `narrowed`; an explicit policy set or removed that moves no field (it
 * equals the default) is in `changed`, with `field: "policy"`. null for any
 * other entry.
 */
export function identityDiffText(entry: { kind: string; field?: string; from?: unknown; to?: unknown }): string | null {
    if (entry.kind !== 'identity_policy') return null;
    const field = POLICY_FIELDS.find((name) => name === entry.field);
    if (field) return `Identity policy · ${FIELD_LABELS[field]}: ${fieldValueText(field, entry.from)} → ${fieldValueText(field, entry.to)}`;
    if (entry.field === 'policy') {
        return `Identity policy: ${entry.to === null || entry.to === undefined ? 'the explicit policy was removed' : 'an explicit policy was set'}, the same as the default; no field moved`;
    }
    return null;
}

// ---------------------------------------------------------------------------
// Checking a policy before it is sent
// ---------------------------------------------------------------------------

/** What the Control Plane would refuse in a policy's values, per field (empty when nothing). */
export function validatePolicy(policy: IdentityPolicy): Partial<Record<PolicyField, string>> {
    const problems: Partial<Record<PolicyField, string>> = {};
    if (policy.allowed_issuers !== null) {
        if (policy.allowed_issuers.length === 0) problems.allowed_issuers = 'Choose at least one identity provider, or accept any.';
        else if (new Set(policy.allowed_issuers).size !== policy.allowed_issuers.length) problems.allowed_issuers = 'An identity provider is listed twice.';
        else if (policy.allowed_issuers.length > 50) problems.allowed_issuers = 'At most 50 identity providers.';
    }
    const lifetime = policy.max_token_lifetime_s;
    if (!Number.isInteger(lifetime) || lifetime < TOKEN_LIFETIME_RANGE.min || lifetime > TOKEN_LIFETIME_RANGE.max) {
        problems.max_token_lifetime_s = `Between ${TOKEN_LIFETIME_RANGE.min} and ${TOKEN_LIFETIME_RANGE.max} seconds.`;
    }
    const ttl = policy.max_key_ttl_days;
    if (ttl !== null && (!Number.isInteger(ttl) || ttl < KEY_TTL_RANGE.min || ttl > KEY_TTL_RANGE.max)) {
        problems.max_key_ttl_days = `Between ${KEY_TTL_RANGE.min} and ${KEY_TTL_RANGE.max} days, or empty for no ceiling.`;
    }
    const classes: readonly unknown[] = Array.isArray(policy.key_refused_network_classes) ? policy.key_refused_network_classes : [];
    if (!Array.isArray(policy.key_refused_network_classes)) problems.key_refused_network_classes = 'A list of network classes; empty refuses none.';
    else if (!classes.every(isNetworkClass)) problems.key_refused_network_classes = `Only these classes: ${NETWORK_CLASSES.join(', ')}.`;
    else if (new Set(classes).size !== classes.length) problems.key_refused_network_classes = 'A network class is listed twice.';
    return problems;
}

/**
 * The fields in which `policy` is looser than `floor`, in policy order: what
 * the Control Plane refuses in a group's own policy.
 */
export function fieldsBelowFloor(policy: IdentityPolicy, floor: IdentityPolicy): PolicyField[] {
    const looser: Record<PolicyField, boolean> = {
        mode: floor.mode === 'enforce' && policy.mode === 'audit',
        min_assurance: levelRank(policy.min_assurance) < levelRank(floor.min_assurance),
        allow_user_keys: policy.allow_user_keys && !floor.allow_user_keys,
        allowed_issuers:
            floor.allowed_issuers !== null &&
            (policy.allowed_issuers === null || policy.allowed_issuers.some((issuer) => !floor.allowed_issuers?.includes(issuer))),
        max_token_lifetime_s: policy.max_token_lifetime_s > floor.max_token_lifetime_s,
        max_key_ttl_days: floor.max_key_ttl_days !== null && (policy.max_key_ttl_days === null || policy.max_key_ttl_days > floor.max_key_ttl_days),
        network_findings_include_workload: floor.network_findings_include_workload && !policy.network_findings_include_workload,
        // A child may add a class to what its floor refuses, never remove one.
        key_refused_network_classes: floor.key_refused_network_classes.some((cls) => !policy.key_refused_network_classes.includes(cls)),
    };
    return POLICY_FIELDS.filter((field) => looser[field]);
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

/** One field the floor refused in a policy write. */
export interface FloorProblem {
    field: string;
    requested: unknown;
    floor: unknown;
    source: PolicySource | null;
}

export interface PolicyRefusal {
    code: 'identity_policy_below_floor' | 'identity_policy_unknown_issuer' | 'permission_denied';
    message: string;
    problems: FloorProblem[];
    issuers?: string[];
}

/** The refusal of a policy write (group policy or tenant default), or null when the error is not one. */
export function policyRefusal(error: unknown): PolicyRefusal | null {
    const coded = serverRefusal(error);
    const code = coded?.code;
    if (!coded || (code !== 'identity_policy_below_floor' && code !== 'identity_policy_unknown_issuer' && code !== 'permission_denied')) return null;
    const detail = coded.context;
    const problems = (getArray(detail, 'problems') ?? []).flatMap((problem): FloorProblem[] => {
        const field = getString(problem, 'field');
        if (field === undefined || !isRecord(problem)) return [];
        return [{ field, requested: problem.requested, floor: problem.floor, source: parseSource(problem.source) }];
    });
    const refusal: PolicyRefusal = { code, message: coded.message ?? code, problems };
    const issuers = getArray(detail, 'issuers');
    if (issuers) refusal.issuers = issuers.filter((issuer): issuer is string => typeof issuer === 'string');
    return refusal;
}

export const KEY_MINT_REFUSALS = [
    'key_refused_by_identity_policy',
    'user_key_not_allowed',
    'key_expiry_required',
    'key_expiry_exceeds_ceiling',
    'key_network_binding_required',
    'allowed_cidrs_too_wide',
    'allowed_cidrs_invalid',
] as const;
export type KeyMintRefusalCode = (typeof KEY_MINT_REFUSALS)[number];

/** A key create or edit refused by the identity policy: its code and the console's sentence, or null when the error is not one. */
export function keyMintRefusal(error: unknown, groupId?: string): { code: KeyMintRefusalCode; text: string } | null {
    const coded = serverRefusal(error);
    if (!coded || !(KEY_MINT_REFUSALS as readonly string[]).includes(coded.code)) return null;
    const known = coded.code as KeyMintRefusalCode;
    const detail = coded.context;
    const message = coded.message ?? known;
    const network = networkRefusalText(known, detail);
    if (network !== null) return { code: known, text: network };
    const effective = parseIdentityPolicy(getRecord(detail, 'effective_policy'));
    if (!effective) return { code: known, text: message };
    const source = parseSource(getRecord(getRecord(detail, 'sources'), 'min_assurance'));
    const acting = groupId ? { group_id: groupId } : undefined;
    switch (known) {
        case 'key_refused_by_identity_policy':
            return {
                code: known,
                text:
                    `The identity policy of this group requires credential level ${effective.min_assurance}` +
                    (source ? ` (${sourceText(source, acting)})` : '') +
                    '; an API key is level key, so the gateway would refuse it. ' +
                    'Authenticate the agent with workload identity, or develop in a separate AI System.',
            };
        case 'user_key_not_allowed':
            return {
                code: known,
                text: 'The identity policy of this group does not accept personal API keys. Create a shared key, or authenticate the agent with workload identity.',
            };
        case 'key_expiry_required':
            return {
                code: known,
                text:
                    effective.max_key_ttl_days !== null
                        ? `This key needs an expiry date: the identity policy allows keys to live at most ${effective.max_key_ttl_days} days.`
                        : 'This key needs an expiry date: a personal key always has one.',
            };
        case 'key_expiry_exceeds_ceiling':
            return {
                code: known,
                text:
                    (effective.max_key_ttl_days !== null
                        ? `The expiry is later than the identity policy allows (at most ${effective.max_key_ttl_days} days from now). `
                        : 'The expiry is later than the identity policy allows. ') + message,
            };
        default:
            return { code: known, text: message };
    }
}

/** An entry of a refused CIDR list: the value, as the Control Plane names it (a string, or `{value}`). */
function entryValue(entry: unknown): string | null {
    if (typeof entry === 'string') return entry;
    return getString(entry, 'value') ?? null;
}

/** The sentence of a refusal about a key's networks, or null for any other code. */
function networkRefusalText(code: KeyMintRefusalCode, detail: Readonly<Record<string, unknown>>): string | null {
    switch (code) {
        case 'key_network_binding_required':
            return (
                'The identity policy of this group requires credential level bound_key: this key needs allowed networks and an expiry date. ' +
                'A key without both is level key, and the gateway would refuse it.'
            );
        case 'allowed_cidrs_too_wide': {
            const v4 = getNumber(detail, 'min_ipv4_prefix_length') ?? BOUND_KEY_MIN_PREFIX.ipv4;
            const v6 = getNumber(detail, 'min_ipv6_prefix_length') ?? BOUND_KEY_MIN_PREFIX.ipv6;
            const entries = (getArray(detail, 'entries') ?? []).map(entryValue).filter((value): value is string => value !== null);
            return (
                `This AI System is served at bound_key in production, so each allowed network must be at least /${v4} (IPv4) or /${v6} (IPv6)` +
                (entries.length ? `; too wide: ${entries.join(', ')}.` : '.')
            );
        }
        case 'allowed_cidrs_invalid': {
            const entries = (getArray(detail, 'entries') ?? []).flatMap((entry): string[] => {
                const value = entryValue(entry);
                const problem = getString(entry, 'problem');
                const said = problem !== undefined && isCidrProblem(problem) ? CIDR_PROBLEM_TEXT[problem] : problem;
                return value === null && said === undefined ? [] : [`${value ?? 'the list'} (${said ?? 'not accepted'})`];
            });
            return `Not a list of allowed networks the gateway accepts: ${entries.length ? entries.join('; ') : 'check every entry'}.`;
        }
        default:
            return null;
    }
}

// ---------------------------------------------------------------------------
// An API key under the policy
// ---------------------------------------------------------------------------

/** The levels an API key can reach: `key`, or `bound_key` when it is bound to networks and expires within the ceiling. */
export type KeyLevel = Extract<AssuranceLevel, 'key' | 'bound_key'>;

export type KeyStanding =
    | { level: KeyLevel; standing: 'met' }
    | { level: KeyLevel; standing: 'refused_after_promotion' }
    | { level: KeyLevel; standing: 'below_policy' | 'refused'; required: AssuranceLevel };

/**
 * What the gateway does with an API key of this group under its effective
 * policy, at the level the key can reach (`reachable_level`). A key the
 * policy accepts today in a group an AI System governs, while no production
 * floor applies (the effective level is key), is still refused once that
 * system is in production: a production AI System requires workload
 * identity, or bound_key where its floor was lowered.
 */
export function keyStanding(policy: IdentityPolicyResponse, scope: string, level: KeyLevel = 'key'): KeyStanding {
    const { effective } = policy;
    const belowLevel = levelRank(effective.min_assurance) > levelRank(level);
    const personalRefused = scope === 'user' && !effective.allow_user_keys;
    if (belowLevel || personalRefused) {
        return { level, standing: effective.mode === 'enforce' ? 'refused' : 'below_policy', required: effective.min_assurance };
    }
    if (policy.attributed_to_ai_system && levelRank(effective.min_assurance) < levelRank('bound_key')) return { level, standing: 'refused_after_promotion' };
    return { level, standing: 'met' };
}

// ---------------------------------------------------------------------------
// Bound API keys: the networks a key may be used from
// ---------------------------------------------------------------------------

/**
 * The narrowest prefixes a network of a bound key may have by default, where
 * an AI System in production is served at `bound_key` (a gate exception, or
 * the tenant setting): IPv4 /28, IPv6 /64. The tenant setting may only
 * tighten them.
 */
export const BOUND_KEY_MIN_PREFIX = { ipv4: 28, ipv6: 64 } as const;

/** The prefix lengths the tenant setting accepts: as narrow as a single address, never wider than the defaults. */
export const NETWORK_BOUND_PREFIX_RANGE = { ipv4: { min: 28, max: 32 }, ipv6: { min: 64, max: 128 } } as const;

/** The key lifetime ceiling, in days, of a production floor lowered to `bound_key`, unless something stricter applies. */
export const LOWERED_FLOOR_KEY_TTL_DAYS = 90;

/** How many networks a key may be bound to, and the prefixes an entry may have. */
export const ALLOWED_CIDRS_LIMITS = { max: 20, ipv4: { min: 8, max: 32 }, ipv6: { min: 32, max: 128 } } as const;

export const CIDR_PROBLEMS = ['not_a_cidr', 'host_bits_set', 'prefix_out_of_range', 'ipv4_mapped', 'duplicate', 'empty', 'too_many'] as const;
export type CidrProblem = (typeof CIDR_PROBLEMS)[number];
const isCidrProblem = (value: string): value is CidrProblem => (CIDR_PROBLEMS as readonly string[]).includes(value);

export const CIDR_PROBLEM_TEXT: Record<CidrProblem, string> = {
    not_a_cidr: 'not a network in CIDR form, such as 10.1.2.0/24',
    host_bits_set: 'host bits set: write the network address',
    prefix_out_of_range: 'prefix out of range: IPv4 /8 to /32, IPv6 /32 to /128',
    ipv4_mapped: 'an IPv4-mapped IPv6 network: write the IPv4 form',
    duplicate: 'listed twice',
    empty: 'no network listed: leave the list empty for a key that is not bound',
    too_many: `more than ${ALLOWED_CIDRS_LIMITS.max} networks`,
};

/** One problem of a CIDR list: at an entry, or of the whole list (`index` and `value` null). */
export interface CidrListProblem {
    index: number | null;
    value: string | null;
    problem: CidrProblem;
}

interface ParsedCidr {
    family: 4 | 6;
    address: bigint;
    prefix: number;
}

function parseIpv4(text: string): bigint | null {
    const parts = text.split('.');
    if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/.test(part) || Number(part) > 255)) return null;
    return parts.reduce((sum, part) => (sum << 8n) + BigInt(Number(part)), 0n);
}

function parseIpv6(text: string): bigint | null {
    if (!/^[0-9a-fA-F:.]+$/.test(text) || text.split('::').length > 2) return null;
    let tail: bigint | null = null;
    let body = text;
    const lastColon = text.lastIndexOf(':');
    if (text.slice(lastColon + 1).includes('.')) {
        tail = parseIpv4(text.slice(lastColon + 1));
        if (tail === null) return null;
        body = `${text.slice(0, lastColon + 1)}0:0`;
    }
    const [head, rest] = body.split('::');
    const groups = (part: string | undefined): string[] => (part ? part.split(':') : []);
    const front = groups(head);
    const back = groups(rest);
    const missing = 8 - front.length - back.length;
    if (rest === undefined ? missing !== 0 : missing < 1) return null;
    const all = [...front, ...Array<string>(rest === undefined ? 0 : missing).fill('0'), ...back];
    if (all.some((group) => !/^[0-9a-fA-F]{1,4}$/.test(group))) return null;
    const value = all.reduce((sum, group) => (sum << 16n) + BigInt(parseInt(group, 16)), 0n);
    return tail === null ? value : (value & ~0xffffffffn) | tail;
}

function parseCidr(text: string): ParsedCidr | null {
    const match = /^([^/\s]+)\/(\d{1,3})$/.exec(text);
    if (!match) return null;
    const prefix = Number(match[2]);
    const v4 = parseIpv4(match[1]);
    if (v4 !== null) return { family: 4, address: v4, prefix };
    const v6 = match[1].includes(':') ? parseIpv6(match[1]) : null;
    return v6 === null ? null : { family: 6, address: v6, prefix };
}

const IPV4_MAPPED_PREFIX = 0xffffn << 32n;

/** The problem of one entry, or null when the entry is a network the Control Plane accepts. */
function cidrProblem(text: string): Exclude<CidrProblem, 'duplicate' | 'empty' | 'too_many'> | null {
    const cidr = parseCidr(text);
    if (!cidr) return 'not_a_cidr';
    const bits = cidr.family === 4 ? 32 : 128;
    if (cidr.family === 6 && cidr.address >> 32n === IPV4_MAPPED_PREFIX >> 32n) return 'ipv4_mapped';
    const range = cidr.family === 4 ? ALLOWED_CIDRS_LIMITS.ipv4 : ALLOWED_CIDRS_LIMITS.ipv6;
    if (cidr.prefix < range.min || cidr.prefix > range.max) return 'prefix_out_of_range';
    const hostMask = (1n << BigInt(bits - cidr.prefix)) - 1n;
    if ((cidr.address & hostMask) !== 0n) return 'host_bits_set';
    return null;
}

/**
 * What the Control Plane would refuse in a key's allowed networks (422
 * `allowed_cidrs_invalid`), entry by entry, in list order; empty when it
 * accepts the list. An empty list and one over the limit are refused as a
 * whole.
 */
export function validateAllowedCidrs(list: readonly string[]): CidrListProblem[] {
    if (list.length === 0) return [{ index: null, value: null, problem: 'empty' }];
    if (list.length > ALLOWED_CIDRS_LIMITS.max) return [{ index: null, value: null, problem: 'too_many' }];
    const seen = new Set<string>();
    return list.flatMap((value, index): CidrListProblem[] => {
        const problem = cidrProblem(value);
        if (problem) return [{ index, value, problem }];
        const cidr = parseCidr(value);
        const identity = cidr ? `${cidr.family}|${cidr.address}|${cidr.prefix}` : value;
        if (seen.has(identity)) return [{ index, value, problem: 'duplicate' }];
        seen.add(identity);
        return [];
    });
}

/** The networks an administrator typed (one per line, or separated by commas), or null when none: a key not bound to networks. */
export function parseAllowedCidrsInput(text: string): string[] | null {
    const entries = text
        .split(/[\n,]/)
        .map((entry) => entry.trim())
        .filter((entry) => entry !== '');
    return entries.length ? entries : null;
}

/** Whether a network is wider than the minimum prefixes; one that cannot be read counts as wider. */
export function cidrWiderThan(text: string, minPrefix: { ipv4: number; ipv6: number }): boolean {
    const cidr = parseCidr(text);
    if (!cidr) return true;
    return cidr.prefix < (cidr.family === 4 ? minPrefix.ipv4 : minPrefix.ipv6);
}

/**
 * The level a key can reach under a group's effective policy, whatever
 * network a call comes from: `bound_key` when it is bound to networks, has an
 * expiry within the policy's key lifetime ceiling and, where the production
 * floor was lowered to `bound_key`, no network wider than the minimum
 * prefixes; otherwise `key`. The Control Plane answers the same level as a
 * key's `reachable_level`.
 */
export function reachableLevel(
    key: { allowed_cidrs: readonly string[] | null; expires_in_days: number | null },
    effective: Pick<IdentityPolicy, 'max_key_ttl_days'>,
    lowered: boolean,
    minPrefix: { ipv4: number; ipv6: number },
): KeyLevel {
    if (!key.allowed_cidrs || key.allowed_cidrs.length === 0 || key.expires_in_days === null) return 'key';
    if (effective.max_key_ttl_days !== null && key.expires_in_days > effective.max_key_ttl_days) return 'key';
    if (lowered && key.allowed_cidrs.some((cidr) => cidrWiderThan(cidr, minPrefix))) return 'key';
    return 'bound_key';
}

/** Whether the production floor of a policy answer was lowered to `bound_key` (by an exception or the tenant setting). */
export function floorLowered(policy: Pick<IdentityPolicyResponse, 'sources'>): boolean {
    const source = policy.sources.min_assurance;
    return Boolean(source.lowered_by_exception || source.lowered_by_tenant_setting);
}

/** What a key in the list says about its networks, its rotation and the level it can reach. */
export interface KeyNetwork {
    /** null: not bound to networks. */
    allowed_cidrs: string[] | null;
    /** The key this one succeeded. */
    rotated_from_id: string | null;
    /** Set on a key that was rotated: it stops working at this time. */
    rotation_overlap_until: string | null;
    last_used_ip: string | null;
    /** The /24 (IPv4) or /48 (IPv6) the last call came from. */
    last_used_network: string | null;
    /** That network's class, as the gateway recorded it; null when not known. */
    last_used_network_class: NetworkClass | null;
    reachable_level: KeyLevel;
}

const stringOrNull = (value: unknown, key: string): string | null => getString(value, key) ?? null;

/** A key of the list, read for its networks; a member the answer does not carry reads as unbound, never rotated, never used, level key. */
export function keyNetworkOf(key: unknown): KeyNetwork {
    const cidrs = getArray(key, 'allowed_cidrs');
    const level = isRecord(key) ? key.reachable_level : undefined;
    const lastClass = isRecord(key) ? key.last_used_network_class : undefined;
    return {
        allowed_cidrs: cidrs ? cidrs.filter((cidr): cidr is string => typeof cidr === 'string') : null,
        rotated_from_id: stringOrNull(key, 'rotated_from_id'),
        rotation_overlap_until: stringOrNull(key, 'rotation_overlap_until'),
        last_used_ip: stringOrNull(key, 'last_used_ip'),
        last_used_network: stringOrNull(key, 'last_used_network'),
        last_used_network_class: isNetworkClass(lastClass) ? lastClass : null,
        reachable_level: level === 'bound_key' ? 'bound_key' : 'key',
    };
}

/** A level as a key's badge shows it: `bound_key` says it is network-attributed. */
export function levelBadgeText(level: AssuranceLevel): string {
    return level === 'bound_key' ? 'bound_key · network-attributed' : level;
}

// ---------------------------------------------------------------------------
// Rotating a key
// ---------------------------------------------------------------------------

/** The overlap a rotation leaves the old key, in hours. */
export const ROTATION_OVERLAP_HOURS = { min: 1, max: 168, default: 24 } as const;

/** The answer of a rotation: the successor (its secret shown once) and the predecessor, which ends at the overlap. */
export interface Rotation {
    successor: { id: string; name: string; key_prefix: string; expires_at: string | null };
    secret: string;
    predecessor: { id: string; expires_at: string; rotation_overlap_until: string };
}

/** The answer of `POST …/api-keys/{key_id}/rotate`; throws when it does not have its shape. */
export function parseRotation(value: unknown): Rotation {
    const id = getString(value, 'id');
    const secret = getString(value, 'key_value');
    const predecessor = getRecord(value, 'predecessor');
    const predecessorId = getString(predecessor, 'id');
    const ends = getString(predecessor, 'expires_at');
    const overlap = getString(predecessor, 'rotation_overlap_until');
    if (id === undefined || secret === undefined || predecessorId === undefined || ends === undefined || overlap === undefined) {
        throw unreadable('the rotated key');
    }
    return {
        successor: { id, name: getString(value, 'name') ?? id, key_prefix: getString(value, 'key_prefix') ?? '', expires_at: stringOrNull(value, 'expires_at') },
        secret,
        predecessor: { id: predecessorId, expires_at: ends, rotation_overlap_until: overlap },
    };
}

/** Why a rotation was refused, in words, or null when the error is not a refusal the console reads. */
export function rotationRefusal(error: unknown): string | null {
    const code = refusalCode(error);
    if (code === 'key_already_rotated') {
        return 'This key is already being rotated: its successor exists, and it stops working at the end of the overlap.';
    }
    if (code === 'key_not_rotatable') {
        return 'Only a usable key can be rotated: this key is revoked, expired or disabled, or it is the platform service key.';
    }
    return keyMintRefusal(error)?.text ?? null;
}

// ---------------------------------------------------------------------------
// Network-bound keys accepted in production (tenant setting)
// ---------------------------------------------------------------------------

/** The setting as the tenant holds it: the minimum prefixes, and who turned it on and when. */
export interface NetworkBoundSetting {
    min_ipv4_prefix_length: number;
    min_ipv6_prefix_length: number;
    enabled_at: string | null;
    enabled_by: string | null;
}

/** What the setting weakens, stated where it is turned on, in the trade-offs and in the docs. */
export const NETWORK_BOUND_RISK =
    'A network-bound key proves only that a call came from an allowed network with an unexpired key, not that it came from ' +
    "this AI System's workload. Traffic from any other system on the same network that holds a copy of the key is attributed to this agent.";

/** The six guardrails that hold while the setting is on. */
export const NETWORK_BOUND_GUARDRAILS: readonly string[] = [
    'Only a bound key qualifies: a plain API key never meets a production floor.',
    `Each production bound key is pinned to narrow networks, at least /${BOUND_KEY_MIN_PREFIX.ipv4} for IPv4 and /${BOUND_KEY_MIN_PREFIX.ipv6} for IPv6 by default (the setting may only tighten them); a wider network is refused when the key is saved, and makes the key level key at request time.`,
    'The network findings run for every API key and raise Assurance Inbox items: first seen network (a /24 or /48 the key was not used from before), concurrent networks (the key used from two networks within 10 minutes; critical in production) and first seen client. For bound keys in production they cannot be switched off.',
    `The key lifetime ceiling (${LOWERED_FLOOR_KEY_TTL_DAYS} days unless something stricter applies) and key rotation apply.`,
    'The assurance report, the Identity tab and every run state the level as network-attributed, with the share of traffic at it.',
    'Never for a high-risk AI System, and never for personal keys.',
];

/**
 * The setting of a tenant record, or null when it is off. A stored object
 * that leaves a length out has the default. Throws when the value is set and
 * not an object: never read as off.
 */
export function networkBoundSettingOf(tenant: unknown): NetworkBoundSetting | null {
    const setting = readNetworkBoundSetting(isRecord(tenant) ? tenant.network_bound_keys_in_production : undefined);
    if (setting === undefined) throw new Error('The setting for network-bound keys in production could not be read.');
    return setting;
}

/** A stored value of the setting: null when off, undefined when it is set and not an object. */
function readNetworkBoundSetting(stored: unknown): NetworkBoundSetting | null | undefined {
    if (stored === null || stored === undefined) return null;
    if (!isRecord(stored)) return undefined;
    return {
        min_ipv4_prefix_length: getNumber(stored, 'min_ipv4_prefix_length') ?? BOUND_KEY_MIN_PREFIX.ipv4,
        min_ipv6_prefix_length: getNumber(stored, 'min_ipv6_prefix_length') ?? BOUND_KEY_MIN_PREFIX.ipv6,
        enabled_at: stringOrNull(stored, 'enabled_at'),
        enabled_by: stringOrNull(stored, 'enabled_by'),
    };
}

/** The minimum prefixes a tenant's bound keys must keep under a lowered floor: the setting's, or the defaults. */
export function minPrefixOf(setting: NetworkBoundSetting | null): { ipv4: number; ipv6: number } {
    return setting ? { ipv4: setting.min_ipv4_prefix_length, ipv6: setting.min_ipv6_prefix_length } : { ...BOUND_KEY_MIN_PREFIX };
}

export type NetworkBoundSettingCheck =
    | { valid: true; effective_min_prefix: { ipv4: number; ipv6: number } | null }
    | { valid: false; code: 'network_bound_setting_invalid' };

/**
 * Whether the Control Plane accepts a value of the setting as a request
 * sends it (null turns it off), and the minimum prefixes it then holds. Only
 * the two lengths may be sent, as whole numbers in range; who turned it on
 * and when are the server's.
 */
export function validateNetworkBoundSetting(value: unknown): NetworkBoundSettingCheck {
    if (value === null) return { valid: true, effective_min_prefix: null };
    const refused = { valid: false, code: 'network_bound_setting_invalid' } as const;
    if (!isRecord(value)) return refused;
    const members = { min_ipv4_prefix_length: NETWORK_BOUND_PREFIX_RANGE.ipv4, min_ipv6_prefix_length: NETWORK_BOUND_PREFIX_RANGE.ipv6 };
    if (Object.keys(value).some((key) => !(key in members))) return refused;
    for (const [key, range] of Object.entries(members)) {
        const length = value[key];
        if (length === undefined) continue;
        if (typeof length !== 'number' || !Number.isInteger(length) || length < range.min || length > range.max) return refused;
    }
    return {
        valid: true,
        effective_min_prefix: {
            ipv4: getNumber(value, 'min_ipv4_prefix_length') ?? BOUND_KEY_MIN_PREFIX.ipv4,
            ipv6: getNumber(value, 'min_ipv6_prefix_length') ?? BOUND_KEY_MIN_PREFIX.ipv6,
        },
    };
}

// ---------------------------------------------------------------------------
// Gate exceptions
// ---------------------------------------------------------------------------

/** What lowered a production floor to `bound_key`. */
export const LOWERED_BY = ['gate_exception', 'tenant_setting'] as const;
export type LoweredBy = (typeof LOWERED_BY)[number];
const isLoweredBy = (value: unknown): value is LoweredBy => (LOWERED_BY as readonly unknown[]).includes(value);

export const LOWERED_BY_LABELS: Record<LoweredBy, string> = {
    gate_exception: 'a gate exception',
    tenant_setting: 'the tenant setting (network-bound keys accepted in production)',
};

/** A justification's length, in characters, and the longest an exception may last, in days. */
export const EXCEPTION_JUSTIFICATION_LENGTH = { min: 20, max: 4000 } as const;
export const EXCEPTION_MAX_DAYS = 180;

/**
 * A gate exception of an AI System: its production floor accepts
 * `bound_key` instead of workload identity until it expires or is revoked.
 * A revoked one is kept as evidence.
 */
export interface GateException {
    id: string;
    ai_system_id: string;
    requirement: string;
    granted_level: string;
    justification: string;
    granted_by: string;
    /** null when the Control Plane does not state it. */
    granted_at: string | null;
    expires_at: string;
    /** Not revoked, and not yet expired. */
    active: boolean;
    revoked_at: string | null;
    revoked_by: string | null;
}

/** One gate exception, or null when `value` is not one. */
export function parseGateException(value: unknown): GateException | null {
    const strings = ['id', 'ai_system_id', 'requirement', 'granted_level', 'justification', 'granted_by', 'expires_at'] as const;
    const read = Object.fromEntries(strings.map((key) => [key, getString(value, key)])) as Record<(typeof strings)[number], string | undefined>;
    const active = getBoolean(value, 'active');
    if (strings.some((key) => read[key] === undefined) || active === undefined) return null;
    const grantedAt = optionalString(value, 'granted_at');
    const revokedAt = optionalString(value, 'revoked_at');
    const revokedBy = optionalString(value, 'revoked_by');
    if (grantedAt === undefined || revokedAt === undefined || revokedBy === undefined) return null;
    return { ...(read as Record<(typeof strings)[number], string>), granted_at: grantedAt, active, revoked_at: revokedAt, revoked_by: revokedBy };
}

/** The answer of `GET …/gate-exceptions`; throws when an entry cannot be read. */
export function parseGateExceptions(value: unknown): { items: GateException[]; total: number } {
    const items = getArray(value, 'items');
    const parsed = (items ?? []).map(parseGateException);
    if (!items || parsed.some((item) => item === null)) throw unreadable('the gate exceptions of this AI System');
    const list = parsed as GateException[];
    return { items: list, total: getNumber(value, 'total') ?? list.length };
}

/** The draft of a grant: the date input's value (`YYYY-MM-DD`), the end of the exception. */
export interface ExceptionDraft {
    justification: string;
    expiresAt: string;
}

/** The instant an exception drafted to end on `date` ends: the start of that day, UTC. Null when the date cannot be read. */
export function exceptionExpiry(date: string): Date | null {
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return null;
    const at = new Date(`${date}T00:00:00Z`);
    return Number.isNaN(at.getTime()) ? null : at;
}

/** What the Control Plane would refuse in a grant (empty when nothing). */
export function validateExceptionDraft(draft: ExceptionDraft, now: Date = new Date()): Partial<Record<keyof ExceptionDraft, string>> {
    const problems: Partial<Record<keyof ExceptionDraft, string>> = {};
    const length = draft.justification.trim().length;
    if (length < EXCEPTION_JUSTIFICATION_LENGTH.min || length > EXCEPTION_JUSTIFICATION_LENGTH.max) {
        problems.justification = `Between ${EXCEPTION_JUSTIFICATION_LENGTH.min} and ${EXCEPTION_JUSTIFICATION_LENGTH.max} characters: why the system cannot use workload identity yet, and what will change.`;
    }
    const expiry = exceptionExpiry(draft.expiresAt);
    if (!expiry) problems.expiresAt = 'Choose the day the exception ends.';
    else if (expiry.getTime() <= now.getTime()) problems.expiresAt = 'The exception must end in the future.';
    else if (expiry.getTime() > now.getTime() + EXCEPTION_MAX_DAYS * 86_400_000) problems.expiresAt = `An exception lasts at most ${EXCEPTION_MAX_DAYS} days.`;
    return problems;
}

/** Why a grant or a revoke was refused, in words, or null when the error is not one of those refusals. */
export function exceptionRefusal(error: unknown): string | null {
    switch (refusalCode(error)) {
        case 'exception_not_allowed_for_high_risk':
            return 'A high-risk AI System (risk tier high or unacceptable) cannot be granted an exception: it always requires workload identity with proof of possession in production.';
        case 'exception_exists':
            return 'This AI System already has an active exception. Revoke it first, or wait for it to end.';
        case 'exception_window_invalid':
            return `The exception must end in the future, and at most ${EXCEPTION_MAX_DAYS} days from now.`;
        case 'exception_not_active':
            return 'This exception is no longer active: it was revoked or has ended.';
        default:
            return null;
    }
}

/**
 * What a satisfied workload identity requirement holds when a lowered floor
 * met it: what lowered it, the tenant setting and the exception in force.
 */
export interface FloorEvidence {
    lowered_by: LoweredBy[];
    tenant_setting: NetworkBoundSetting | null;
    gate_exception: GateException | null;
}

/** The evidence a gate requirement carries, or null when it carries none. */
export function floorEvidenceOf(requirement: unknown): FloorEvidence | null {
    const evidence = getRecord(requirement, 'evidence');
    const lowered = (getArray(evidence, 'lowered_by') ?? []).filter(isLoweredBy);
    if (!evidence || lowered.length === 0) return null;
    const setting = getRecord(evidence, 'tenant_setting');
    return {
        lowered_by: lowered,
        tenant_setting: setting ? networkBoundSettingOf({ network_bound_keys_in_production: setting }) : null,
        gate_exception: parseGateException(evidence.gate_exception),
    };
}

// ---------------------------------------------------------------------------
// The identity summary, run attribution and the report section
// ---------------------------------------------------------------------------

/** Calls per level, and those outside the ladder (a person's session, the platform service, anonymous). */
export type CallsByLevel = Record<AssuranceLevel | 'outside_ladder', number>;

function callsByLevelOf(value: unknown): CallsByLevel {
    const counts = getRecord(value, 'calls_by_level');
    return {
        key: getNumber(counts, 'key') ?? 0,
        bound_key: getNumber(counts, 'bound_key') ?? 0,
        workload: getNumber(counts, 'workload') ?? 0,
        workload_pop: getNumber(counts, 'workload_pop') ?? 0,
        outside_ladder: getNumber(counts, 'outside_ladder') ?? 0,
    };
}

/** A share 0–1, null, or undefined when the value is neither (unreadable). */
function shareOf(value: unknown): number | null | undefined {
    const share = isRecord(value) ? value.network_attributed_share : undefined;
    if (share === null || share === undefined) return null;
    return typeof share === 'number' && share >= 0 && share <= 1 ? share : undefined;
}

/** The network findings of API keys, as the Control Plane names them (without `identity.`). */
export const NETWORK_FINDINGS = ['first_seen_network', 'concurrent_networks', 'first_seen_client'] as const;
export type NetworkFinding = (typeof NETWORK_FINDINGS)[number];

export const NETWORK_FINDING_LABELS: Record<NetworkFinding, string> = {
    first_seen_network: 'First seen network',
    concurrent_networks: 'Concurrent networks',
    first_seen_client: 'First seen client',
};

/** What each network finding means. */
export const NETWORK_FINDING_MEANING: Record<NetworkFinding, string> = {
    first_seen_network: 'An API key was used from a network not seen for it before (a network is the /24 or /48 of the client address). Its first network is its baseline, not a finding.',
    concurrent_networks: 'An API key was used from two or more networks within 10 minutes: a copy of the key may be in use elsewhere.',
    first_seen_client: 'An API key was used by a client not seen for it before (a client is the product and major version its user agent names). Its first client is its baseline.',
};

/** What the console and the report say where a system's floor is lowered to network-bound keys. */
export const NETWORK_FINDINGS_GUARDRAIL_STATEMENT =
    'Network findings run for every network-bound key of this system in production and cannot be switched off.';

/** The identity findings of the detector, as the Control Plane names them (without `identity.`). */
export const IDENTITY_FINDINGS = ['below_policy', 'key_in_production', ...NETWORK_FINDINGS] as const;
export type IdentityFinding = (typeof IDENTITY_FINDINGS)[number];

export const IDENTITY_FINDING_LABELS: Record<IdentityFinding, string> = {
    below_policy: 'Below policy',
    key_in_production: 'API key in production',
    ...NETWORK_FINDING_LABELS,
};

export const IDENTITY_FINDING_MEANING: Record<IdentityFinding, string> = {
    below_policy: 'A call was served below the identity policy (audit mode): in enforce mode it would have been refused.',
    key_in_production: 'A plain API key was used for an AI System in production, where workload identity is required.',
    ...NETWORK_FINDING_MEANING,
};

export const isIdentityFinding = (value: unknown): value is IdentityFinding => (IDENTITY_FINDINGS as readonly unknown[]).includes(value);

/** `GET …/identity/summary`, as far as the console shows it. */
export interface IdentitySummary {
    window_days: number;
    calls_by_level: CallsByLevel;
    /** Calls at `bound_key` over the calls on the ladder; null when there were none. */
    network_attributed_share: number | null;
    lowered_by: LoweredBy[];
    /** Distinct networks the system's API keys were used from, and per class. */
    networks: { distinct: number; by_class: Record<string, number> };
    /** Open identity findings of the system, per finding, and the open findings partners posted about it. */
    open_findings: Record<IdentityFinding | 'external', number>;
    /** The floor is lowered: the network findings of its keys cannot be switched off. */
    network_findings_guarded: boolean;
}

/** The answer of the identity summary route; throws when the share or what lowered the floor cannot be read. */
export function parseIdentitySummary(value: unknown): IdentitySummary {
    const share = shareOf(value);
    const lowered = getArray(value, 'lowered_by') ?? [];
    const open = getRecord(value, 'open_findings');
    const networks = getRecord(value, 'networks');
    const guarded = getBoolean(value, 'network_findings_guarded');
    if (!isRecord(value) || share === undefined || !lowered.every(isLoweredBy) || !open || !networks || guarded === undefined) {
        throw unreadable('the identity summary of this AI System');
    }
    const byClass = getRecord(networks, 'by_class') ?? {};
    return {
        window_days: getNumber(value, 'window_days') ?? 30,
        calls_by_level: callsByLevelOf(value),
        network_attributed_share: share,
        lowered_by: lowered,
        networks: {
            distinct: getNumber(networks, 'distinct') ?? 0,
            by_class: Object.fromEntries(Object.keys(byClass).map((cls) => [cls, getNumber(byClass, cls) ?? 0])),
        },
        open_findings: {
            below_policy: getNumber(open, 'below_policy') ?? 0,
            key_in_production: getNumber(open, 'key_in_production') ?? 0,
            first_seen_network: getNumber(open, 'first_seen_network') ?? 0,
            concurrent_networks: getNumber(open, 'concurrent_networks') ?? 0,
            first_seen_client: getNumber(open, 'first_seen_client') ?? 0,
            external: getNumber(open, 'external') ?? 0,
        },
        network_findings_guarded: guarded,
    };
}

/** One network an API key was used from (never a full address). */
export interface SightedNetwork {
    source_network: string;
    network_class: string;
    network_label: string | null;
    first_seen: string | null;
    last_seen: string | null;
    calls: number;
    /** An administrator marked it expected for the key. */
    expected: boolean;
}

/** One client (`<product>/<major>`) an API key was used by. */
export interface SightedClient {
    client_label: string;
    first_seen: string | null;
    last_seen: string | null;
    calls: number;
}

/** Where one credential of an AI System was used from: an API key, or a workload credential. */
export interface CredentialSightings {
    credential_ref: string;
    credential_class: 'key' | 'workload';
    /** An API key's id; null for a workload credential. */
    api_key_id: string | null;
    api_key_name: string | null;
    /** An API key bound to networks; null for a workload credential. */
    bound: boolean | null;
    /** The agent identity a workload credential authenticates as. */
    agent_identity_id: string | null;
    /** The 20 newest networks and clients: a preview of the totals. */
    networks: SightedNetwork[];
    networks_total: number;
    client_labels: SightedClient[];
    client_labels_total: number;
}

export interface CredentialSightingsList {
    items: CredentialSightings[];
    total: number;
}

function sightedNetworkOf(entry: unknown): SightedNetwork | null {
    const network = getString(entry, 'source_network');
    const cls = getString(entry, 'network_class');
    if (network === undefined || cls === undefined) return null;
    return {
        source_network: network,
        network_class: cls,
        network_label: getString(entry, 'network_label') ?? null,
        first_seen: getString(entry, 'first_seen') ?? null,
        last_seen: getString(entry, 'last_seen') ?? null,
        calls: getNumber(entry, 'calls') ?? 0,
        expected: getBoolean(entry, 'expected') ?? false,
    };
}

function sightedClientOf(entry: unknown): SightedClient | null {
    const label = getString(entry, 'client_label');
    if (label === undefined) return null;
    return {
        client_label: label,
        first_seen: getString(entry, 'first_seen') ?? null,
        last_seen: getString(entry, 'last_seen') ?? null,
        calls: getNumber(entry, 'calls') ?? 0,
    };
}

function credentialSightingsOf(entry: unknown): CredentialSightings | null {
    const ref = getString(entry, 'credential_ref');
    const cls = getString(entry, 'credential_class');
    const id = getString(entry, 'api_key_id') ?? null;
    const networks = (getArray(entry, 'networks') ?? []).map(sightedNetworkOf);
    const clients = (getArray(entry, 'client_labels') ?? []).map(sightedClientOf);
    const networksTotal = getNumber(entry, 'networks_total');
    const clientsTotal = getNumber(entry, 'client_labels_total');
    if (ref === undefined || (cls !== 'key' && cls !== 'workload') || networks.includes(null) || clients.includes(null)) return null;
    if (networksTotal === undefined || clientsTotal === undefined) return null;
    // An API key names its id; a workload credential names none.
    if ((cls === 'key') !== (id !== null)) return null;
    return {
        credential_ref: ref,
        credential_class: cls,
        api_key_id: id,
        api_key_name: getString(entry, 'api_key_name') ?? null,
        bound: cls === 'key' ? (getBoolean(entry, 'bound') ?? false) : null,
        agent_identity_id: getString(entry, 'agent_identity_id') ?? null,
        networks: networks as SightedNetwork[],
        networks_total: networksTotal,
        client_labels: clients as SightedClient[],
        client_labels_total: clientsTotal,
    };
}

/** The answer of the identity networks route; throws when an item cannot be read. */
export function parseIdentityNetworks(value: unknown): CredentialSightingsList {
    const items = getArray(value, 'items');
    if (!items) throw unreadable('where the credentials of this AI System were used from');
    const parsed = items.map(credentialSightingsOf);
    if (parsed.includes(null)) throw unreadable('where the credentials of this AI System were used from');
    const list = parsed as CredentialSightings[];
    return { items: list, total: getNumber(value, 'total') ?? list.length };
}

// ---------------------------------------------------------------------------
// Network classification status (`GET /v1/admin/identity/network-classification`)
// ---------------------------------------------------------------------------

/** The ages of the cloud IP ranges the core judges at (each "older than"): the docs' and the copy's numbers. */
export const RANGE_AGE_DAYS = { warning: 14, critical: 25, refused_after: 30 } as const;

/** A range file's age as the core judges it (`level` in the status), freshest first. */
export const RANGE_LEVELS = ['fresh', 'warning', 'critical', 'stale'] as const;
export type RangeLevel = (typeof RANGE_LEVELS)[number];

/** What the console shows of a provider: its level, with `refusing` for a stale or unloaded file (a cloud / other rule fails closed). */
export type RangeAge = 'fresh' | 'warning' | 'critical' | 'refusing';

export interface CloudRangeProvider {
    provider: string;
    fetched_at: string | null;
    prefixes: number;
    loaded: boolean;
    /** Why it was not loaded (file_name_invalid, missing, too_large, sha256_mismatch, unparsable). */
    error: string | null;
    /** Fetched longer ago than 30 days, or ahead of the clock (the core's judgement). */
    stale: boolean;
    /** The file's age level, the core's judgement; null when no file is loaded. */
    level: RangeLevel | null;
}

export interface NetworkClassification {
    cloud_ranges: {
        configured: boolean;
        providers: CloudRangeProvider[];
        stale: boolean;
        /** Why nothing could be read (provenance_missing, too_large, provenance_unparsable, provenance_invalid). */
        error: string | null;
    };
    mmdb: { configured: boolean; files: { database_type: string | null; build_epoch: number | null; loaded: boolean; error: string | null }[] };
    loaded_at: string | null;
    key_rule: {
        /** The core can tell cloud from other now: a rule naming either is enforced as written, not failing closed. */
        ranges_usable: boolean;
        stale_after_days: number;
    };
}

/** The answer of the network classification route; throws when it does not have its shape. */
export function parseNetworkClassification(value: unknown): NetworkClassification {
    const ranges = getRecord(value, 'cloud_ranges');
    const mmdb = getRecord(value, 'mmdb');
    const rule = getRecord(value, 'key_rule');
    const configured = getBoolean(ranges, 'configured');
    const usable = getBoolean(rule, 'ranges_usable');
    const mmdbConfigured = getBoolean(mmdb, 'configured');
    if (!ranges || !mmdb || !rule || configured === undefined || usable === undefined || mmdbConfigured === undefined) {
        throw unreadable('the network classification of the gateway');
    }
    const providers = (getArray(ranges, 'providers') ?? []).flatMap((entry): CloudRangeProvider[] => {
        const provider = getString(entry, 'provider');
        const loaded = getBoolean(entry, 'loaded');
        if (provider === undefined || loaded === undefined) return [];
        // The level is the core's word on the file's age: a loaded file
        // without a level the core sends is not a status the console can
        // read as usable.
        const level = isRecord(entry) ? entry.level : undefined;
        const known = (RANGE_LEVELS as readonly unknown[]).includes(level);
        if (loaded ? !known : !(level === null || known)) throw unreadable('the network classification of the gateway');
        return [{
            provider,
            fetched_at: getString(entry, 'fetched_at') ?? null,
            prefixes: getNumber(entry, 'prefixes') ?? 0,
            loaded,
            error: getString(entry, 'error') ?? null,
            stale: getBoolean(entry, 'stale') ?? false,
            level: known ? (level as RangeLevel) : null,
        }];
    });
    return {
        cloud_ranges: { configured, providers, stale: getBoolean(ranges, 'stale') ?? false, error: getString(ranges, 'error') ?? null },
        mmdb: {
            configured: mmdbConfigured,
            files: (getArray(mmdb, 'files') ?? []).flatMap((entry) => {
                const loaded = getBoolean(entry, 'loaded');
                return loaded === undefined
                    ? []
                    : [{ database_type: getString(entry, 'database_type') ?? null, build_epoch: getNumber(entry, 'build_epoch') ?? null, loaded, error: getString(entry, 'error') ?? null }];
            }),
        },
        loaded_at: getString(value, 'loaded_at') ?? null,
        key_rule: { ranges_usable: usable, stale_after_days: getNumber(rule, 'stale_after_days') ?? RANGE_AGE_DAYS.refused_after },
    };
}

const DAY_MS = 24 * 60 * 60 * 1000;

/** Whole days since `fetchedAt`; null when unknown or unreadable. */
export function rangeAgeDays(fetchedAt: string | null, now: Date = new Date()): number | null {
    if (!fetchedAt) return null;
    const at = Date.parse(fetchedAt);
    return Number.isNaN(at) ? null : Math.max(0, Math.floor((now.getTime() - at) / DAY_MS));
}

/** Whole days until a file fetched at `fetchedAt` goes stale (`staleAfterDays` after its fetch), never below zero; null when unknown. */
export function rangeDaysLeft(fetchedAt: string | null, staleAfterDays: number, now: Date = new Date()): number | null {
    if (!fetchedAt) return null;
    const at = Date.parse(fetchedAt);
    return Number.isNaN(at) ? null : Math.max(0, Math.floor((at + staleAfterDays * DAY_MS - now.getTime()) / DAY_MS));
}

/** What the console shows of a provider, from the core's level: `refusing` when it is stale or not loaded. */
function providerAge(p: CloudRangeProvider): RangeAge {
    if (!p.loaded || p.stale || p.level === null || p.level === 'stale') return 'refusing';
    return p.level;
}

function daysLeftText(left: number | null): string {
    if (left === null) return '';
    return left === 0 ? ', less than a day left' : `, ${left} ${left === 1 ? 'day' : 'days'} left`;
}

const PROVIDER_LABELS: Record<string, string> = { aws: 'AWS', gcp: 'Google Cloud', azure: 'Azure' };

/** One line per thing the status says, and the worst age of the ranges. */
export interface ClassificationText {
    ranges: string;
    providers: { provider: string; text: string; age: RangeAge }[];
    mmdb: string;
    /** The worst age of a listed provider; `refusing` when the ranges are not configured or unreadable. */
    worst: RangeAge;
    /** Whether a key rule naming cloud or other is enforced as written now. */
    keyRule: string;
}

export function classificationText(status: NetworkClassification, now: Date = new Date()): ClassificationText {
    const limit = status.key_rule.stale_after_days;
    const providers = status.cloud_ranges.providers.map((p) => {
        const label = PROVIDER_LABELS[p.provider] ?? p.provider;
        const days = rangeAgeDays(p.fetched_at, now);
        const age = providerAge(p);
        const left = daysLeftText(rangeDaysLeft(p.fetched_at, limit, now));
        const when = p.fetched_at ? `${label} ranges of ${p.fetched_at.slice(0, 10)}` : `${label} ranges of an unknown date`;
        const verdict =
            age === 'refusing' ? ': stale' : age === 'critical' ? `: critical${left} (refresh now)` : age === 'warning' ? `: warning${left} (refresh soon)` : '';
        const text = !p.loaded
            ? `${label}: not loaded (${p.error ?? 'unknown reason'})`
            : `${when}${days !== null ? `, ${days} ${days === 1 ? 'day' : 'days'} old` : ''}${verdict}`;
        return { provider: p.provider, text, age };
    });
    const order: RangeAge[] = ['fresh', 'warning', 'critical', 'refusing'];
    const unusable = !status.cloud_ranges.configured || status.cloud_ranges.error !== null || providers.length === 0;
    const worst = unusable ? 'refusing' : providers.reduce<RangeAge>((w, p) => (order.indexOf(p.age) > order.indexOf(w) ? p.age : w), 'fresh');
    return {
        ranges: !status.cloud_ranges.configured
            ? 'Cloud IP ranges: not configured (cloud addresses are classed as other).'
            : status.cloud_ranges.error
              ? `Cloud IP ranges: unreadable (${status.cloud_ranges.error}).`
              : providers.length === 0
                ? 'Cloud IP ranges: configured, no provider listed.'
                : `Cloud IP ranges: ${providers.map((p) => p.text).join(' · ')}.`,
        providers,
        mmdb: status.mmdb.configured
            ? `IP intelligence database: ${status.mmdb.files.every((f) => f.loaded) ? 'loaded' : 'configured, not every file loaded'}.`
            : 'IP intelligence database: not configured.',
        worst,
        keyRule: status.key_rule.ranges_usable
            ? `A rule refusing cloud or other networks is enforced as written (ranges at most ${limit} days old).`
            : `A rule refusing cloud or other networks fails closed now: it refuses API keys from every public address until the ranges are usable again (every provider loaded and at most ${limit} days old).`,
    };
}

/** A share as a percentage. */
export function shareText(share: number): string {
    return `${Math.round(share * 1000) / 10}%`;
}

/** Who a call is attributed to, from its credential's level: whoever holds the key, the network, or the workload. */
export const CREDENTIAL_ATTRIBUTIONS = ['possession', 'network', 'workload'] as const;
export type CredentialAttribution = (typeof CREDENTIAL_ATTRIBUTIONS)[number];

export const ATTRIBUTION_LABELS: Record<CredentialAttribution, string> = {
    possession: 'Possession-attributed',
    network: 'Network-attributed',
    workload: 'Workload-attributed',
};

export const ATTRIBUTION_MEANING: Record<CredentialAttribution, string> = {
    possession: 'Made with a plain API key: attributed to whoever holds the key, from anywhere.',
    network: 'Made with a bound key: attributed by network and key, not by workload. Any process inside the allowed networks holding a copy of the key is counted as this AI System.',
    workload: 'Made with a workload credential an identity provider you trust vouched for.',
};

/** A run's `credential_attribution`, or null when it has none on the ladder (or one the console does not know). */
export function credentialAttributionOf(run: unknown): CredentialAttribution | null {
    const value = isRecord(run) ? run.credential_attribution : undefined;
    return (CREDENTIAL_ATTRIBUTIONS as readonly unknown[]).includes(value) ? (value as CredentialAttribution) : null;
}

/** What the report states about traffic at `bound_key`. */
export const IDENTITY_ASSURANCE_STATEMENT =
    'Traffic at bound_key is attributed by network and key, not by workload: any process inside the allowed ranges holding a copy of the key is counted as this AI System.';

/** The report's `identity_assurance` section. */
export interface IdentityAssuranceSection {
    effective: IdentityPolicy | null;
    sources: Partial<Record<PolicyField, PolicySource>>;
    calls_by_level: CallsByLevel;
    network_attributed_share: number | null;
    /** The exceptions in force during the period. */
    exceptions: GateException[];
    /** The tenant setting during the period, with who turned it on and when. */
    network_bound_keys_in_production: NetworkBoundSetting | null;
    statement: string;
    /** The identity findings of the period: per finding, and the open ones (at most 20). */
    findings: ReportFindings | null;
    /** The calls by network class, the cloud labels seen and how the ranges stood at report time. */
    networks: ReportNetworks | null;
    /** Whether a lowered floor was in force, and so whether the network findings were always on. */
    network_findings_guardrail: { applies: boolean; statement: string } | null;
    /** What partners reported about the system, per source. */
    external_findings: ReportExternalFindings | null;
}

/** The dispositions a resolved finding is counted under. */
export const REPORT_DISPOSITIONS = ['true_positive', 'false_positive', 'expected', 'fixed'] as const;

export interface ReportFindingCounts {
    raised: number;
    open: number;
    resolved: Record<(typeof REPORT_DISPOSITIONS)[number], number>;
}

export interface ReportOpenFinding {
    inbox_item_id: string;
    /** The finding without `identity.`, or as named when the console does not know it. */
    finding: string;
    credential_ref: string | null;
    severity: string;
    last_seen_at: string | null;
    guarded_key: boolean;
}

export interface ReportFindings {
    by_finding: Record<string, ReportFindingCounts>;
    open: ReportOpenFinding[];
}

/** The network classes a call is counted under in the report: the six, and `unknown` (no client address). */
export const REPORT_CALL_CLASSES = [...NETWORK_CLASSES, 'unknown'] as const;

export interface ReportNetworks {
    calls_by_class: Record<(typeof REPORT_CALL_CLASSES)[number], number>;
    distinct_source_networks: number;
    top_cloud_labels: { label: string; calls: number }[];
    runs_source_network_count: { p50: number | null; max: number | null };
    /** How the ranges stood at report time; null with the reason when the gateway did not answer. */
    classification: { cloud_ranges: { provider: string; fetched_at: string | null; loaded: boolean; stale: boolean }[]; stale: boolean; mmdb_configured: boolean } | null;
    classification_error: string | null;
}

export interface ReportSourceFindings {
    raised: number;
    open: number;
    affects_health: boolean;
    max_severity: string | null;
    /** Findings whose severity the source's policy capped. */
    capped: number;
}

export interface ReportExternalFindings {
    by_source: Record<string, ReportSourceFindings>;
    statement: string;
}

/** What the report says about partners' findings when the section does not say it. */
export const EXTERNAL_FINDINGS_STATEMENT = 'Reported by external sources and not verified by Brutor; they never change enforcement.';

const countOf = (value: unknown, key: string): number => getNumber(value, key) ?? 0;

function reportFindingsOf(value: unknown): ReportFindings | null {
    if (!isRecord(value)) return null;
    const byFinding: Record<string, ReportFindingCounts> = {};
    for (const [name, counts] of Object.entries(getRecord(value, 'by_finding') ?? {})) {
        const resolved = getRecord(counts, 'resolved');
        byFinding[name.replace(/^identity\./, '')] = {
            raised: countOf(counts, 'raised'),
            open: countOf(counts, 'open'),
            resolved: Object.fromEntries(REPORT_DISPOSITIONS.map((d) => [d, countOf(resolved, d)])) as ReportFindingCounts['resolved'],
        };
    }
    const open = (getArray(value, 'open') ?? []).flatMap((entry): ReportOpenFinding[] => {
        const id = getString(entry, 'inbox_item_id');
        const finding = getString(entry, 'finding');
        if (id === undefined || finding === undefined) return [];
        return [{
            inbox_item_id: id,
            finding: finding.replace(/^identity\./, ''),
            credential_ref: getString(entry, 'credential_ref') ?? null,
            severity: getString(entry, 'severity') ?? 'warning',
            last_seen_at: getString(entry, 'last_seen_at') ?? null,
            guarded_key: getBoolean(entry, 'guarded_key') ?? false,
        }];
    });
    return { by_finding: byFinding, open };
}

function reportNetworksOf(value: unknown): ReportNetworks | null {
    if (!isRecord(value)) return null;
    const calls = getRecord(value, 'calls_by_class');
    const runs = getRecord(value, 'runs_source_network_count');
    const classification = getRecord(value, 'classification');
    const optionalCount = (key: string): number | null => getNumber(runs, key) ?? null;
    return {
        calls_by_class: Object.fromEntries(REPORT_CALL_CLASSES.map((cls) => [cls, countOf(calls, cls)])) as ReportNetworks['calls_by_class'],
        distinct_source_networks: countOf(value, 'distinct_source_networks'),
        top_cloud_labels: (getArray(value, 'top_cloud_labels') ?? []).flatMap((entry) => {
            const label = getString(entry, 'label');
            return label === undefined ? [] : [{ label, calls: countOf(entry, 'calls') }];
        }),
        runs_source_network_count: { p50: optionalCount('p50'), max: optionalCount('max') },
        classification: classification
            ? {
                  cloud_ranges: (getArray(classification, 'cloud_ranges') ?? []).flatMap((entry) => {
                      const provider = getString(entry, 'provider');
                      return provider === undefined
                          ? []
                          : [{ provider, fetched_at: getString(entry, 'fetched_at') ?? null, loaded: getBoolean(entry, 'loaded') ?? false, stale: getBoolean(entry, 'stale') ?? false }];
                  }),
                  stale: getBoolean(classification, 'stale') ?? false,
                  mmdb_configured: getBoolean(classification, 'mmdb_configured') ?? false,
              }
            : null,
        classification_error: getString(value, 'classification_error') ?? null,
    };
}

function reportExternalOf(value: unknown): ReportExternalFindings | null {
    if (!isRecord(value)) return null;
    const bySource: Record<string, ReportSourceFindings> = {};
    for (const [source, counts] of Object.entries(getRecord(value, 'by_source') ?? {})) {
        bySource[source] = {
            raised: countOf(counts, 'raised'),
            open: countOf(counts, 'open'),
            affects_health: getBoolean(counts, 'affects_health') ?? false,
            max_severity: getString(counts, 'max_severity') ?? null,
            capped: countOf(counts, 'capped'),
        };
    }
    return { by_source: bySource, statement: getString(value, 'statement') ?? EXTERNAL_FINDINGS_STATEMENT };
}

/**
 * The `identity_assurance` section of a report, or null when the report does
 * not carry one. A member it cannot read is shown as absent; the statement
 * about `bound_key` traffic is always there.
 */
export function identityAssuranceSectionOf(report: unknown): IdentityAssuranceSection | null {
    const section = getRecord(report, 'identity_assurance');
    if (!section) return null;
    const sourcesIn = getRecord(section, 'sources') ?? {};
    const sources: Partial<Record<PolicyField, PolicySource>> = {};
    for (const field of POLICY_FIELDS) {
        const source = parseSource(sourcesIn[field]);
        if (source) sources[field] = source;
    }
    return {
        effective: parseIdentityPolicy(getRecord(section, 'effective')),
        sources,
        calls_by_level: callsByLevelOf(section),
        network_attributed_share: shareOf(section) ?? null,
        exceptions: (getArray(section, 'exceptions') ?? []).map(parseGateException).filter((item): item is GateException => item !== null),
        network_bound_keys_in_production: readNetworkBoundSetting(section.network_bound_keys_in_production) ?? null,
        statement: getString(section, 'statement') ?? IDENTITY_ASSURANCE_STATEMENT,
        findings: reportFindingsOf(section.findings),
        networks: reportNetworksOf(section.networks),
        network_findings_guardrail: isRecord(section.network_findings_guardrail)
            ? {
                  applies: getBoolean(section.network_findings_guardrail, 'applies') ?? false,
                  statement: getString(section.network_findings_guardrail, 'statement') ?? NETWORK_FINDINGS_GUARDRAIL_STATEMENT,
              }
            : null,
        external_findings: reportExternalOf(section.external_findings),
    };
}

/** A finding's name as the report shows it: its label, or the name the Control Plane gave. */
export function identityFindingLabel(name: string): string {
    return isIdentityFinding(name) ? IDENTITY_FINDING_LABELS[name] : name;
}

/** The report's finding rows: every finding of the detector (zero when none was raised), then any other named. */
export function reportFindingRows(findings: ReportFindings): { finding: string; label: string; counts: ReportFindingCounts }[] {
    const zero: ReportFindingCounts = { raised: 0, open: 0, resolved: { true_positive: 0, false_positive: 0, expected: 0, fixed: 0 } };
    const names = [...IDENTITY_FINDINGS, ...Object.keys(findings.by_finding).filter((name) => !isIdentityFinding(name)).sort()];
    return names.map((finding) => ({ finding, label: identityFindingLabel(finding), counts: findings.by_finding[finding] ?? zero }));
}

/** What the report says about the ranges at report time. */
export function reportClassificationText(networks: ReportNetworks): string {
    const c = networks.classification;
    if (!c) return `Network classification at report time: not known (${networks.classification_error ?? 'the gateway did not answer'}).`;
    const ranges = c.cloud_ranges.length
        ? c.cloud_ranges.map((p) => `${PROVIDER_LABELS[p.provider] ?? p.provider} ${p.loaded ? `of ${p.fetched_at ? p.fetched_at.slice(0, 10) : 'an unknown date'}${p.stale ? ' (stale)' : ''}` : '(not loaded)'}`).join(', ')
        : 'none';
    return `Network classification at report time: cloud IP ranges ${ranges}; IP intelligence database ${c.mmdb_configured ? 'configured' : 'not configured'}.`;
}

/** The sentences of the identity assurance section, as the report view and the printout both say them. */
export interface IdentityAssuranceText {
    /** The minimum level, as labelled. */
    level: string;
    /** Where it comes from, or null when the section does not say. */
    levelSource: string | null;
    share: string;
    /** One sentence per exception in force; empty when there was none. */
    exceptions: string[];
    noExceptions: string;
    setting: string;
}

const reportWhen = (iso: string | null): string => (iso ? new Date(iso).toLocaleString() : 'an unknown time');

export function identityAssuranceText(section: IdentityAssuranceSection): IdentityAssuranceText {
    const source = section.sources.min_assurance;
    const setting = section.network_bound_keys_in_production;
    return {
        level: section.effective ? fieldValueText('min_assurance', section.effective.min_assurance) : 'not stated',
        levelSource: source ? sourceText(source) : null,
        share:
            section.network_attributed_share === null
                ? 'No call on the credential ladder in the period.'
                : `${shareText(section.network_attributed_share)} of the calls on the ladder were network-attributed (bound_key).`,
        exceptions: section.exceptions.map(
            (exception) =>
                `Gate exception at ${exception.granted_level}, granted by ${exception.granted_by} on ${reportWhen(exception.granted_at)}, ending ${reportWhen(exception.expires_at)}` +
                (exception.revoked_at ? `, revoked by ${exception.revoked_by ?? 'an administrator'} on ${reportWhen(exception.revoked_at)}` : '') +
                `: ${exception.justification}`,
        ),
        noExceptions: 'No gate exception was in force during the period.',
        setting:
            'Network-bound keys accepted in production (tenant setting): ' +
            (setting
                ? `On, turned on by ${setting.enabled_by ?? 'an unknown administrator'} on ${reportWhen(setting.enabled_at)}; networks at least /${setting.min_ipv4_prefix_length} (IPv4) and /${setting.min_ipv6_prefix_length} (IPv6).`
                : 'Off during the period.'),
    };
}

/** The rows of the calls-by-level table: each level, its label, and its calls; the calls outside the ladder last. */
export function callsByLevelRows(calls: CallsByLevel): { key: AssuranceLevel | 'outside_ladder'; label: string; calls: number }[] {
    return [
        ...ASSURANCE_LEVELS.map((level) => ({ key: level, label: `${LEVEL_LABELS[level]}${level === 'bound_key' ? ' (network-attributed)' : ''}`, calls: calls[level] })),
        { key: 'outside_ladder' as const, label: 'Outside the ladder', calls: calls.outside_ladder },
    ];
}
