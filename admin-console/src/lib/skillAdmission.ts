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

/** Who asked for a scan: a person, a source's automatic publication, or the sweep that scans published versions again. */
export type ScanTrigger = 'manual' | 'sync' | 'scheduled';

/** What a list says after a scan that no person asked for. */
export function scanTriggerNote(trigger: ScanTrigger): string {
    if (trigger === 'sync') return ' (source sync)';
    return trigger === 'scheduled' ? ' (scanned again by itself)' : '';
}

export interface ScanRequestRecord {
    id: string;
    skill_id: string;
    content_hash: string;
    scanner_id: string;
    scanner_version: string;
    status: ScanRequestStatus;
    trigger: ScanTrigger;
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
    trigger: ScanTrigger;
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

/** A place where a host runs a command when it loads the skill: never the command. */
export interface CommandOnLoad {
    file: string;
    line: number;
    form: 'inline' | 'block';
}

/** An `allowed-tools` entry without limits, in the check's own words. */
export interface PreapprovedShell {
    file: string;
    line: number;
    kind: 'shell' | 'interpreter' | 'package_runner' | 'downloader';
    tool?: string | null;
    program?: string | null;
}

/** What Brutor's own check of the version's files found (`content_check`). `read` false: some file could not be read, never clean. */
export interface ContentCheckResult {
    check: string;
    version: string;
    content_hash: string | null;
    read: boolean;
    unreadable: { file: string; reason: string }[];
    commands_on_load: { count: number; truncated: boolean; locations: CommandOnLoad[] };
    preapproved_shells: { count: number; truncated: boolean; grants: PreapprovedShell[] };
    /** Both were found: a host that honours both runs the command and asks nobody. */
    combined: boolean;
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
    /** Commands run on load and pre-approved shells, whatever the policy does about them. */
    content_check?: ContentCheckResult | null;
}

/** A queued scan: its requests (each `queued`, or the one already pending) and the decision now. */
export interface ScanResult {
    requests: ScanRequestRecord[];
    admission: AdmissionDecision;
}

export type ExceptionKind = 'findings' | 'scanner_failure' | 'commands_on_load' | 'preapproved_shells';

/** What an exception to the content check names as its scanner. */
export const CONTENT_CHECK = 'brutor-content-check';

export const EXCEPTION_KIND_LABELS: Record<ExceptionKind, string> = {
    findings: 'Accept findings',
    scanner_failure: 'Accept a scanner failure',
    commands_on_load: 'Accept commands run on load',
    preapproved_shells: 'Accept pre-approved shells',
};

/** What an exception already granted does, after its subject. */
export const EXCEPTION_KIND_DOES: Record<ExceptionKind, string> = {
    findings: 'accepts findings',
    scanner_failure: 'accepts a scanner failure',
    commands_on_load: 'accepts commands run on load',
    preapproved_shells: 'accepts pre-approved shells',
};

/** The kinds that fit what the exception is about. */
export function exceptionKindsFor(scannerId: string): readonly ExceptionKind[] {
    return scannerId === CONTENT_CHECK ? ['commands_on_load', 'preapproved_shells'] : ['findings', 'scanner_failure'];
}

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

/** What a finding of the content check does: shown with the decision, or it blocks publication and distribution. */
export type ContentRule = 'report' | 'block';
export const CONTENT_RULES: readonly ContentRule[] = ['report', 'block'];

export interface OriginRule {
    required_scanners: string[];
    separation_of_duties: boolean;
    dependency_pinning: DependencyPinning;
    commands_on_load: ContentRule;
    preapproved_shells: ContentRule;
}

export interface AdmissionPolicy {
    origins: Record<SkillOrigin, OriginRule>;
    trusted_origins: SkillOrigin[];
    block_severity: Severity;
    max_evidence_age_days: number;
    max_exception_days: number;
    /** A published version is scanned again when its evidence is older than this many days; 0: never by itself. */
    rescan_days: number;
    on_bad_rescan: OnBadRescan;
}

/** What a new scan with findings the policy blocks does to a published version. */
export type OnBadRescan = 'alert' | 'switch_off';
export const ON_BAD_RESCAN: readonly OnBadRescan[] = ['alert', 'switch_off'];

/** The mark of a published version whose newest complete scan has findings the policy blocks (`rescan_finding`). */
export interface RescanFinding {
    scanner_id: string;
    evidence_id: string;
    max_severity?: string | null;
    findings_count: number;
    scanned_at: string;
    /** It was switched off for it, and still is off. */
    switched_off: boolean;
}

export const NOT_RECALLED = 'Copies that were already distributed or exported are not recalled.';

/** The mark in one sentence. */
export function rescanSentence(f: RescanFinding): string {
    const worst = f.max_severity ? `, the worst ${f.max_severity}` : '';
    return `A new scan by ${f.scanner_id} has findings the admission policy blocks (${f.findings_count}${worst}): this version would not be published now. `
        + (f.switched_off ? 'The policy switched it off.' : 'The policy did not switch it off.');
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
    if (requirement === 'commands_on_load') return 'No command runs when a host loads the skill';
    if (requirement === 'preapproved_shells') return 'No shell is pre-approved without limits';
    if (requirement === 'dependency_pinning') return 'Dependency pinning (the dependency inventory)';
    if (requirement.startsWith('scanner:')) return `Scanner ${requirement.slice('scanner:'.length)}`;
    return requirement;
}

/** An unmet requirement as the reason for a refusal: what is wrong, not what should be. */
export function unmetLabel(requirement: string): string {
    if (requirement === 'commands_on_load') return 'Commands run on load';
    if (requirement === 'preapproved_shells') return 'Shells pre-approved without limits';
    return requirementLabel(requirement);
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
            return `${unmetLabel(r.requirement)}${detail}`;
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
            commands_on_load: p.origins[o].commands_on_load,
            preapproved_shells: p.origins[o].preapproved_shells,
        };
    }
    return {
        origins,
        trusted_origins: [...p.trusted_origins].sort(),
        block_severity: p.block_severity,
        max_evidence_age_days: p.max_evidence_age_days,
        max_exception_days: p.max_exception_days,
        rescan_days: p.rescan_days,
        on_bad_rescan: p.on_bad_rescan,
    };
}

// ---------------------------------------------------------------------------
// The policy's fields, in words
// ---------------------------------------------------------------------------

export const POLICY_HELP =
    'Scan results and exceptions count for one exact content of a version only. When the content changes, they no longer count.';

export const DEFAULT_POLICY_HELP =
    'No policy is saved, so the default applies. An imported skill needs a clean scan and a publisher who is not one of its '
    + 'authors. A skill written in the console needs neither. A command that runs when a host loads the skill blocks an '
    + 'imported skill, and is only reported for one written in the console.';

export const REQUIRED_SCANNER_HELP =
    'A version is published only when this scanner has a fresh result for its exact content that is clean, or has only '
    + 'findings below the severity threshold. A scan that is missing, failed, timed out or partial blocks the publication.';

export const SEPARATION_OF_DUTIES_HELP =
    'Whoever publishes a version must not be one of its authors. An author is a person who created it, last changed it or one '
    + 'of its files, or imported or synchronised it. No exception waives this.';

export const DEPENDENCY_PINNING_HELP =
    'The skill runner never installs what a skill declares as a dependency. Use this check when the skill is also installed '
    + 'elsewhere, for example by an agent that runs pip install. It needs a complete list with every dependency pinned or '
    + 'locked, or also hashed. No exception waives this.';

export const CONTENT_RULE_HELP =
    'Report shows what Brutor finds in the files. Block refuses publication and distribution, also when a file cannot be '
    + 'read, until an exception accepts it for the exact content. This check needs no scanner.';

export const TRUSTED_ORIGIN_HELP = 'A version of an origin that is not trusted is never published.';

// ---------------------------------------------------------------------------
// Scanned again, in words
// ---------------------------------------------------------------------------

export const RESCAN_DAYS_HELP =
    'A scanner learns new rules, and a published skill stays as it is. Brutor asks for a new scan of every published version '
    + 'that is on when the newest result of a scanner its origin requires is older than this, or was made by another version '
    + 'of the scanner. The scans are spread over time, and a scan that a person asks for goes first. 0 turns it off.';

export const ON_BAD_RESCAN_HELP =
    'An administrator is always alerted, and the version is marked and no longer distributed. Switch off also turns the '
    + 'version off: the gateway then refuses it, also in a run that uses it already. Executions that run at that moment finish. '
    + 'A scan that fails or is only partial never switches anything off. ' + NOT_RECALLED;

// ---------------------------------------------------------------------------
// The content check, in words
// ---------------------------------------------------------------------------

export const COMMANDS_ON_LOAD_HELP =
    'Some hosts, Claude Code among them, run commands written in a SKILL.md as soon as the skill loads: an exclamation '
    + 'mark followed by a command in backticks, or a code block that opens with an exclamation mark. The model never sees '
    + 'the command and cannot refuse it. Brutor does not run it, but a copy you distribute or export can reach a host that does.';

export const PREAPPROVED_SHELLS_HELP =
    'allowed-tools lists the tools a host may use without asking while the skill is active. An entry without limits, such '
    + 'as Bash, Bash(node:*) or npx, lets the skill run anything. An entry with limits, such as Bash(git status *), is not '
    + 'reported. Brutor does not follow allowed-tools, but a host that receives a copy may.';

const GRANT_KIND_WORDS: Record<PreapprovedShell['kind'], string> = {
    shell: 'any command',
    interpreter: 'any program for this interpreter',
    package_runner: 'any package or container',
    downloader: 'any address',
};

/** `Bash (node): any program for this interpreter`. */
export function preapprovedShellWords(g: PreapprovedShell): string {
    const name = g.tool === '*' ? 'Every tool' : g.tool ?? g.program ?? 'A tool';
    const program = g.tool && g.program ? ` (${g.program})` : '';
    return `${name}${program}: ${GRANT_KIND_WORDS[g.kind] ?? g.kind}`;
}

const UNREADABLE_WORDS: Record<string, string> = {
    skill_md_missing: 'the version has no SKILL.md to check',
    not_readable: 'it is not text, or not the file the content hash names',
    content_identity_mismatch: 'the stored content is not what its content hash names',
    frontmatter_unreadable: 'its frontmatter cannot be read',
    allowed_tools_unreadable: 'its allowed-tools cannot be read',
};

export function unreadableWords(reason: string): string {
    return UNREADABLE_WORDS[reason] ?? reason;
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
