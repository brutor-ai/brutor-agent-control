/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Agent Skill conformance and admission, as the Control Plane serves them:
 * the dry-run conformance report, scan evidence, the admission decision, the
 * admission policy and its exceptions.
 *
 * The answers are read at the boundary (`lib/narrow.ts`) into the types
 * here; the bodies sent are checked against the generated contract.
 */

import { getBoolean, getNumber, getString, isRecord } from './narrow';
import type { InventorySummary } from './skillProvenance';

export const ADMISSION_MANAGE = 'agent_skill:admission:manage';
export const SKILL_PUBLISH = 'agent_skill:publish';

// ---------------------------------------------------------------------------
// Conformance (dry run)
// ---------------------------------------------------------------------------

/** One rule broken. `agentskills`: the specification; `brutor`: this product's limits and safety rules. */
export interface ConformanceDiagnostic {
    rule: string;
    source: 'agentskills' | 'brutor';
    field?: string | null;
    path?: string | null;
    message: string;
}

export interface ConformanceUpstream {
    repository: string;
    revision: string;
}

export interface ConformanceSkill {
    folder: string;
    directory: string;
    name: string;
    conforms: boolean;
    has_settings: boolean;
    version?: string | null;
    files_count: number;
    diagnostics: ConformanceDiagnostic[];
}

export interface ConformanceArchive {
    zip_filename: string;
    conforms: boolean;
    diagnostics: ConformanceDiagnostic[];
    skills: ConformanceSkill[];
    unassigned_files: string[];
    ignored_files: string[];
}

/** `POST /v1/admin/agent-skills/conformance`. */
export interface ConformanceUploadReport {
    upstream: ConformanceUpstream;
    conforms: boolean;
    archives: ConformanceArchive[];
}

/** `GET /v1/admin/agent-skills/{id}/conformance`. */
export interface ConformanceRowReport {
    upstream: ConformanceUpstream;
    skill_id: string;
    name: string;
    version: string;
    status: string;
    conforms: boolean;
    diagnostics: ConformanceDiagnostic[];
}

// ---------------------------------------------------------------------------
// Scans and admission
// ---------------------------------------------------------------------------

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export const SEVERITIES: readonly Severity[] = ['info', 'low', 'medium', 'high', 'critical'];

export type ScanStatus = 'clean' | 'findings' | 'error' | 'timeout' | 'not_run' | 'incomplete';

/**
 * A scanner's state for a version: a scan of this content still `queued` or
 * `running` in the Core Gateway (never clean), a stored status, no evidence
 * for this content (`not_scanned`), or evidence too old (`stale`).
 */
export type ScanState = ScanStatus | 'not_scanned' | 'stale' | 'queued' | 'running';

/** A queued scan: the Control Plane queues it, the Core Gateway runs and settles it. */
export type ScanRequestStatus = 'queued' | 'running' | 'done' | 'failed' | 'timeout';

export interface ScanRequestRecord {
    id: string;
    skill_id: string;
    content_hash: string;
    scanner_id: string;
    scanner_version: string;
    status: ScanRequestStatus;
    trigger: 'manual' | 'sync';
    requested_by?: string | null;
    attempts: number;
    error_code?: string | null;
    created_at?: string | null;
    started_at?: string | null;
    completed_at?: string | null;
    deadline_at?: string | null;
}

/** The origins an admission policy has a rule for: a version's lineage origin. */
export type SkillOrigin = 'manual' | 'zip' | 'git';
/** How a version was made (`origin_type`): a policy origin, or `new_version` for a copy, judged by its lineage's origin. */
export type SkillOriginType = SkillOrigin | 'new_version';
export const SKILL_ORIGINS: readonly SkillOrigin[] = ['manual', 'zip', 'git'];

export const ORIGIN_LABELS: Record<SkillOrigin, string> = {
    manual: 'Written in the console or API',
    zip: 'Imported from a zip',
    git: 'Synchronised from a skill source',
};

/** The scanner the images pin. */
export const CISCO_SKILL_SCANNER = 'cisco-skill-scanner';
export const SKILLSPECTOR = 'skillspector';
export const SCANNER_IDS: readonly string[] = [CISCO_SKILL_SCANNER, SKILLSPECTOR];

/** A finding: never the content, only where and what. */
export interface ScanFinding {
    rule_id: string;
    category: string;
    severity: Severity;
    analyzer?: string;
    file_path?: string | null;
    line?: number | null;
}

export interface ScanEvidence {
    id: string;
    /** The scan request this evidence settles. */
    scan_request_id?: string;
    skill_id: string;
    content_hash: string;
    scanner_id: string;
    scanner_version: string;
    rules_digest?: string | null;
    status: ScanStatus;
    error_code?: string | null;
    max_severity?: Severity | null;
    findings_count: number;
    findings: ScanFinding[];
    findings_truncated: boolean;
    analyzers: string[];
    /** Why an `incomplete` scan is partial (SkillSpector): reason codes, never clean. */
    incomplete_reasons?: string[];
    trigger: 'manual' | 'sync';
    requested_by?: string | null;
    started_at?: string | null;
    completed_at?: string | null;
    duration_ms?: number | null;
}

/** A version's scan evidence, with the `total` of every scan matching. */
export interface EvidenceList {
    skill_id: string;
    content_hash: string | null;
    evidence: ScanEvidence[];
    total: number;
    limit: number;
    offset: number;
}

export interface AdmissionRequirement {
    /** `content_identity`, `trusted_origin`, `scanner:<id>` or `separation_of_duties`. */
    requirement: string;
    satisfied: boolean;
    state: string;
    detail?: string | null;
    evidence_id?: string | null;
    exception_id?: string | null;
}

export interface AdmissionScanState {
    scanner_id: string;
    required: boolean;
    state: ScanState;
    evidence?: ScanEvidence | null;
    /** The newest scan request of this content, pending or settled. */
    request?: ScanRequestRecord | null;
}

/** The decision for one version, with the caller as the would-be publisher. */
export interface AdmissionDecision {
    admitted: boolean;
    skill_id: string;
    content_hash: string | null;
    /** The origin whose rule applies: the version's own, or its lineage's for a new version. */
    origin: SkillOrigin;
    /** The version's own `origin_type`. */
    origin_type?: SkillOriginType;
    policy_version: number;
    requirements: AdmissionRequirement[];
    scans: AdmissionScanState[];
    authors: string[];
    publisher?: string | null;
    /** The inventory's counts and trust status (without the dependency list). */
    dependencies?: InventorySummary | null;
}

/** A queued scan: its requests (each `queued`, or the one already pending) and the decision now. */
export interface ScanResult {
    requests: ScanRequestRecord[];
    admission: AdmissionDecision;
}

export type ExceptionKind = 'findings' | 'scanner_failure';

export interface AdmissionException {
    id: string;
    skill_id: string;
    content_hash: string;
    scanner_id: string;
    kind: ExceptionKind;
    reason: string;
    expires_at: string;
    created_by?: string | null;
    created_at?: string | null;
    revoked_at?: string | null;
    revoked_by?: string | null;
    revoke_reason?: string | null;
}

export interface ExceptionGrantBody {
    scanner_id: string;
    kind: ExceptionKind;
    reason: string;
    expires_at: string;
}

/** What a version's dependency inventory needs: nothing, every dependency pinned or locked, or also hashed. Both need a complete inventory. */
export type DependencyPinning = 'off' | 'pinned' | 'pinned_and_hashed';
export const DEPENDENCY_PINNING_MODES: readonly DependencyPinning[] = ['off', 'pinned', 'pinned_and_hashed'];

export interface OriginRule {
    required_scanners: string[];
    separation_of_duties: boolean;
    dependency_pinning: DependencyPinning;
}

export interface AdmissionPolicy {
    origins: Record<SkillOrigin, OriginRule>;
    trusted_origins: SkillOrigin[];
    block_severity: Severity;
    max_evidence_age_days: number;
    max_exception_days: number;
}

export interface AdmissionPolicyInForce {
    version: number;
    is_default: boolean;
    policy: AdmissionPolicy;
    reason?: string | null;
    created_by?: string | null;
    created_at?: string | null;
}

export interface AdmissionPolicyUpdateBody {
    expected_version: number;
    policy: AdmissionPolicy;
    reason?: string;
}

// ---------------------------------------------------------------------------
// Words
// ---------------------------------------------------------------------------

export type Tone = 'ok' | 'warn' | 'bad' | 'neutral';

export const SCAN_STATE_LABELS: Record<ScanState, string> = {
    clean: 'Clean',
    findings: 'Findings',
    error: 'Scan error',
    timeout: 'Scan timed out',
    not_run: 'Scan did not run',
    incomplete: 'Partly analysed',
    not_scanned: 'Not scanned',
    stale: 'Scan out of date',
    queued: 'Scanning… (queued)',
    running: 'Scanning…',
};

export const SCAN_STATE_HELP: Record<ScanState, string> = {
    clean: 'The scanner analysed this exact content and found nothing.',
    findings: 'The scanner analysed this exact content and reported findings.',
    error: 'The scanner failed. This is not a clean result.',
    timeout: 'The scanner ran out of time. This is not a clean result.',
    not_run: 'The scanner did not run. This is not a clean result.',
    incomplete: 'The scanner could not analyse everything. This is not a clean result.',
    not_scanned: 'No scan of this exact content exists. This is not a clean result: scan it.',
    stale: 'The newest scan is too old, or was made by another scanner version. This is not a clean result: scan it again.',
    queued: 'A scan of this exact content is queued for the Core Gateway. Not yet scanned: this is not a clean result.',
    running: 'The Core Gateway is scanning this exact content. Not yet scanned: this is not a clean result.',
};

/** A scan of this content is queued or running: not yet scanned. */
export function isScanPending(state: ScanState): boolean {
    return state === 'queued' || state === 'running';
}

/** Only `clean` reads as clean; every other state, `not_scanned` included, is a warning or a failure. */
export function scanStateTone(state: ScanState): Tone {
    switch (state) {
        case 'clean':
            return 'ok';
        case 'findings':
        case 'incomplete':
        case 'stale':
            return 'warn';
        case 'error':
        case 'timeout':
        case 'not_run':
            return 'bad';
        case 'not_scanned':
        case 'queued':
        case 'running':
            return 'neutral';
    }
}

export function severityRank(s: Severity): number {
    return SEVERITIES.indexOf(s);
}

/** A requirement as a person reads it. */
export function requirementLabel(requirement: string): string {
    if (requirement === 'content_identity') return 'Content identity (the version is not a draft)';
    if (requirement === 'trusted_origin') return 'Trusted origin';
    if (requirement === 'separation_of_duties') return 'Separation of duties (author is not publisher)';
    if (requirement === 'dependency_pinning') return 'Dependency pinning (the dependency inventory)';
    if (requirement.startsWith('scanner:')) return `Scanner ${requirement.slice('scanner:'.length)}`;
    return requirement;
}

/**
 * Why the publish of a version is refused, in words: each unsatisfied
 * requirement with the reason the Control Plane gave. Separation of duties
 * gets its own explanation.
 */
export function publishRefusalReasons(decision: AdmissionDecision): string[] {
    return decision.requirements
        .filter((r) => !r.satisfied)
        .map((r) => {
            if (r.requirement === 'separation_of_duties') return SEPARATION_OF_DUTIES_REASON;
            const detail = r.detail ? `: ${r.detail}` : '';
            return `${requirementLabel(r.requirement)}${detail}`;
        });
}

export const SEPARATION_OF_DUTIES_REASON =
    'Separation of duties: the admission policy requires the publisher to be none of the version\'s authors '
    + '(who created it, last changed it or one of its files, or imported or synchronised it). '
    + 'Another administrator who holds agent_skill:publish must publish it.';

/** The decision inside a refusal's body, or null when it holds none. */
export function asDecision(value: unknown): AdmissionDecision | null {
    if (!isRecord(value) || !Array.isArray(value.requirements)) return null;
    // The requirements are the Control Plane's own; each is checked for what is read from it.
    const requirements = value.requirements.filter(isRecord).map((r): AdmissionRequirement => ({
        requirement: getString(r, 'requirement') ?? '',
        satisfied: getBoolean(r, 'satisfied') === true,
        state: getString(r, 'state') ?? '',
        detail: getString(r, 'detail') ?? null,
        evidence_id: getString(r, 'evidence_id') ?? null,
        exception_id: getString(r, 'exception_id') ?? null,
    }));
    return {
        admitted: getBoolean(value, 'admitted') === true,
        skill_id: getString(value, 'skill_id') ?? '',
        content_hash: getString(value, 'content_hash') ?? null,
        origin: (getString(value, 'origin') as SkillOrigin | undefined) ?? 'manual',
        origin_type: getString(value, 'origin_type') as SkillOriginType | undefined,
        policy_version: getNumber(value, 'policy_version') ?? 0,
        requirements,
        scans: [],
        authors: [],
        publisher: getString(value, 'publisher') ?? null,
    };
}

/** The newest evidence of a scanner for the version's current content hash, if any. */
export function newestEvidence(list: readonly ScanEvidence[], contentHash: string | null | undefined, scannerId: string): ScanEvidence | undefined {
    return list.find((e) => e.scanner_id === scannerId && (contentHash == null || e.content_hash === contentHash));
}

/** The latest moment an exception may expire, `maxDays` from `now`, as a local `datetime-local` value. */
export function latestExceptionExpiry(now: Date, maxDays: number): Date {
    // A minute less than the limit: the Control Plane compares with its own clock.
    return new Date(now.getTime() + maxDays * 86_400_000 - 60_000);
}

/** Whether an exception expiry is in the future and within `maxDays`. Returns the problem, or null. */
export function exceptionExpiryProblem(expiresAt: Date | null, now: Date, maxDays: number): string | null {
    if (expiresAt === null || Number.isNaN(expiresAt.getTime())) return 'Choose when the exception expires.';
    if (expiresAt.getTime() <= now.getTime()) return 'The expiry must be in the future.';
    if (expiresAt.getTime() > latestExceptionExpiry(now, maxDays).getTime() + 60_000) {
        return `An exception lasts at most ${maxDays} days under the admission policy.`;
    }
    return null;
}

/** An exception is in force when it is neither revoked nor expired. */
export function exceptionInForce(e: AdmissionException, now: Date): boolean {
    return !e.revoked_at && new Date(e.expires_at).getTime() > now.getTime();
}

/** Whether the policy differs from another (for the form's "unsaved changes"). */
export function samePolicy(a: AdmissionPolicy, b: AdmissionPolicy): boolean {
    return JSON.stringify(normalisePolicy(a)) === JSON.stringify(normalisePolicy(b));
}

export function normalisePolicy(p: AdmissionPolicy): AdmissionPolicy {
    const origins = {} as Record<SkillOrigin, OriginRule>;
    for (const o of SKILL_ORIGINS) {
        origins[o] = {
            required_scanners: [...p.origins[o].required_scanners].sort(),
            separation_of_duties: p.origins[o].separation_of_duties,
            dependency_pinning: p.origins[o].dependency_pinning,
        };
    }
    return {
        origins,
        trusted_origins: [...p.trusted_origins].sort(),
        block_severity: p.block_severity,
        max_evidence_age_days: p.max_evidence_age_days,
        max_exception_days: p.max_exception_days,
    };
}

// ---------------------------------------------------------------------------
// Retention and enforcement: what the two settings do, in words
// ---------------------------------------------------------------------------

export const STORE_SKILL_CONTENT_HELP =
    'Off by default. When off, the log rows of skill traffic keep the content digests (sealed before anything is '
    + 'dropped), sizes, ids and verdicts, and never the content: not the SKILL.md a load returns, not a resource '
    + 'it reads, not a rendered template, not a script\'s arguments or output; the arguments an execution records '
    + 'are not kept either. When on, the body setting above applies to those rows as it does to every other row. '
    + 'Requires a retention policy: with none, skill content is not stored.';

export const ENFORCE_DECLARED_SKILLS_HELP =
    'Off by default. When off, a skill call whose resolved version or content hash the active contract does not '
    + 'declare is flagged on the record and served. When on, the gateway refuses it (proxy subtype '
    + 'skill_contract_undeclared). The setting is part of the contract.';
