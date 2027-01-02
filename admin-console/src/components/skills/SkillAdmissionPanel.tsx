/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The skill page's Admission tab: what the tenant's admission policy says
 * about this version, scanner by scanner.
 *
 * - The scan state of each scanner. A version nobody scanned reads "Not
 *   scanned", never clean: only a complete analysis with nothing found reads
 *   "Clean".
 * - The evidence list, with each finding's rule, category, severity, file and
 *   line. The Control Plane keeps no snippet, so none is shown.
 * - A scan trigger. The scan is queued for the Core Gateway, which runs it
 *   in the skill runner: while it is queued or running the scanner reads
 *   "Scanning…" (never clean) and the tab polls until it is settled. A scan
 *   that timed out or failed reads as such, with its error code, and a
 *   partial analysis (SkillSpector `incomplete`) names its reasons: none of
 *   them is ever clean. The scan requests are listed with their times.
 * - The dependency inventory's summary, and a dependency-pinning requirement
 *   when the policy asks for one (the Provenance tab has the inventory).
 * - What Brutor's own check of the files found: commands a host runs when it
 *   loads the skill, and shells `allowed-tools` pre-approves without limits
 *   (`SkillContentCheck`), by file and line.
 * - Exceptions: bound to the version's content hash, at most
 *   `max_exception_days` long, with a reason; granted and revoked under
 *   `agent_skill:admission:manage`.
 * - Why a publish is refused, in words, separation of duties included.
 */

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, Loader2, ScanSearch, ShieldOff, XCircle } from 'lucide-react';
import toast from 'react-hot-toast';
import { useGateway } from '../../hooks/useGateway';
import { useScannerTrouble } from '../../hooks/useScannerTrouble';
import { errorMessage } from '../../lib/narrow';
import {
    ADMISSION_MANAGE,
    CONTENT_CHECK,
    EXCEPTION_KIND_DOES,
    EXCEPTION_KIND_LABELS,
    ORIGIN_LABELS,
    SCAN_STATE_HELP,
    SCAN_STATE_LABELS,
    SCANNER_IDS,
    SEPARATION_OF_DUTIES_REASON,
    SKILL_PUBLISH,
    exceptionExpiryProblem,
    exceptionInForce,
    exceptionKindsFor,
    isScanPending,
    latestExceptionExpiry,
    publishRefusalReasons,
    requirementLabel,
    scanStateTone,
    scanTriggerNote,
    type AdmissionDecision,
    type AdmissionException,
    type AdmissionPolicyInForce,
    type ExceptionKind,
    type ScanEvidence,
    type ScanRequestRecord,
    type ScanState,
    type Tone,
} from '../../lib/skillAdmission';
import { VERIFICATION_LABELS, incompleteReasonWords } from '../../lib/skillProvenance';
import SkillContentCheck from './SkillContentCheck';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';

const TONE_STYLE: Record<Tone, string> = {
    ok: 'bg-green-100 text-green-700',
    warn: 'bg-amber-100 text-amber-800',
    bad: 'bg-red-100 text-red-700',
    neutral: 'bg-gray-100 text-gray-700 border border-dashed border-gray-400',
};

/** A scan state. `not_scanned` is neutral and dashed, and its words say it is not clean. */
export const ScanStateBadge: React.FC<{ state: ScanState }> = ({ state }) => (
    <span
        className={`inline-flex items-center gap-1 px-2 py-0.5 text-xs font-medium rounded-full ${TONE_STYLE[scanStateTone(state)]}`}
        title={SCAN_STATE_HELP[state]}
        data-testid={`scan-state-${state}`}
    >
        {/* A pending scan spins: the Core Gateway has not settled it. */}
        {isScanPending(state) && <Loader2 className="w-3 h-3 animate-spin" aria-hidden="true" />}
        {SCAN_STATE_LABELS[state]}
    </span>
);

const SEVERITY_STYLE: Record<string, string> = {
    critical: 'bg-red-100 text-red-800',
    high: 'bg-red-50 text-red-700',
    medium: 'bg-amber-100 text-amber-800',
    low: 'bg-yellow-50 text-yellow-800',
    info: 'bg-gray-100 text-gray-700',
};

/** Why a scan analysed only part of the content: never clean. */
const IncompleteReasons: React.FC<{ reasons: readonly string[] }> = ({ reasons }) => (
    <div className="text-xs text-amber-800" data-testid="scan-incomplete-reasons">
        <p className="font-medium">Partly analysed: this is not a clean result.</p>
        <ul className="list-disc ml-5">
            {reasons.map((r) => <li key={r}><code className="font-mono">{r}</code>: {incompleteReasonWords(r)}</li>)}
        </ul>
    </div>
);

/** A scan request: its scanner, its status (queued and running spin, failed and timeout are shown as such, never as clean) and its times. */
const REQUEST_WORDS: Record<ScanRequestRecord['status'], string> = {
    queued: 'Queued: waiting for the Core Gateway',
    running: 'Running in the skill runner',
    done: 'Done: see the evidence',
    failed: 'Failed: not a clean result',
    timeout: 'Timed out: not a clean result',
};

const ScanRequestRow: React.FC<{ request: ScanRequestRecord }> = ({ request }) => {
    const pendingNow = request.status === 'queued' || request.status === 'running';
    const bad = request.status === 'failed' || request.status === 'timeout';
    return (
        <li className="border border-default rounded-lg px-3 py-2 text-xs flex flex-wrap items-center gap-2" data-testid="scan-request">
            <span className="font-mono text-default">{request.scanner_id} {request.scanner_version}</span>
            <span className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full ${bad ? 'bg-red-100 text-red-700' : pendingNow ? TONE_STYLE.neutral : 'bg-gray-100 text-gray-700'}`} data-testid={`scan-request-${request.status}`}>
                {pendingNow && <Loader2 className="w-3 h-3 animate-spin" aria-hidden="true" />}
                {REQUEST_WORDS[request.status]}
            </span>
            {request.error_code && <span className="font-mono text-red-700">{request.error_code}</span>}
            <span className="text-muted">
                {request.attempts} attempt{request.attempts === 1 ? '' : 's'}
                {request.created_at ? ` · requested ${new Date(request.created_at).toLocaleString()}` : ''}
                {request.requested_by ? ` by ${request.requested_by}` : ''}
                {scanTriggerNote(request.trigger)}
                {pendingNow && request.deadline_at ? ` · deadline ${new Date(request.deadline_at).toLocaleString()}` : ''}
                {request.completed_at ? ` · settled ${new Date(request.completed_at).toLocaleString()}` : ''}
            </span>
        </li>
    );
};

const EvidenceRow: React.FC<{ evidence: ScanEvidence }> = ({ evidence }) => {
    const [open, setOpen] = useState(false);
    return (
        <div className="border border-default rounded-lg" data-testid="scan-evidence">
            <button
                type="button"
                onClick={() => setOpen(!open)}
                className="w-full flex items-center gap-2 px-3 py-2 text-left text-xs"
                aria-expanded={open}
            >
                {open ? <ChevronDown className="w-3.5 h-3.5" /> : <ChevronRight className="w-3.5 h-3.5" />}
                <span className="font-mono text-default">{evidence.scanner_id} {evidence.scanner_version}</span>
                <ScanStateBadge state={evidence.status} />
                <span className="text-muted">{evidence.findings_count} finding{evidence.findings_count === 1 ? '' : 's'}</span>
                {evidence.max_severity && (
                    <span className={`px-1.5 py-0.5 rounded ${SEVERITY_STYLE[evidence.max_severity] ?? ''}`}>max {evidence.max_severity}</span>
                )}
                {evidence.error_code && <span className="font-mono text-red-700">{evidence.error_code}</span>}
                <span className="ml-auto text-muted">
                    {evidence.completed_at ? new Date(evidence.completed_at).toLocaleString() : ''}{evidence.requested_by ? ` by ${evidence.requested_by}` : ''}
                    {scanTriggerNote(evidence.trigger)}
                </span>
            </button>
            {open && (
                <div className="px-3 pb-3 space-y-2" data-testid="scan-evidence-detail">
                    <p className="text-xs text-muted">
                        Content hash <code className="font-mono break-all">{evidence.content_hash}</code>
                        {evidence.analyzers.length > 0 && <> · analysers {evidence.analyzers.join(', ')}</>}
                    </p>
                    {(evidence.incomplete_reasons?.length ?? 0) > 0 && (
                        <IncompleteReasons reasons={evidence.incomplete_reasons ?? []} />
                    )}
                    {evidence.findings.length > 0 ? (
                        <div className={`overflow-x-auto ${TABLE_CONTAINER}`}>
                            <table className="min-w-full text-xs">
                                <thead className={TABLE_THEAD}>
                                    <tr>
                                        <th className={TABLE_TH}>Rule</th>
                                        <th className={TABLE_TH}>Category</th>
                                        <th className={TABLE_TH}>Severity</th>
                                        <th className={TABLE_TH}>File</th>
                                        <th className={TABLE_TH}>Line</th>
                                    </tr>
                                </thead>
                                <tbody className={TABLE_TBODY}>
                                    {evidence.findings.map((f, i) => (
                                        <tr key={`${f.rule_id}-${f.file_path ?? ''}-${f.line ?? ''}-${i}`} data-testid="scan-finding">
                                            <td className="px-4 py-3 font-mono">{f.rule_id}</td>
                                            <td className="px-4 py-3">{f.category}</td>
                                            <td className="px-4 py-3">
                                                <span className={`px-1.5 py-0.5 rounded ${SEVERITY_STYLE[f.severity] ?? ''}`}>{f.severity}</span>
                                            </td>
                                            <td className="px-4 py-3 font-mono break-all">{f.file_path ?? ''}</td>
                                            <td className="px-4 py-3">{f.line ?? ''}</td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                    ) : (
                        <p className="text-xs text-muted">No findings recorded.</p>
                    )}
                    {evidence.findings_truncated && (
                        <p className="text-xs text-amber-800" data-testid="scan-findings-truncated">
                            The list is cut: the scanner reported more findings ({evidence.findings_count}) than are kept.
                        </p>
                    )}
                    <p className="text-xs text-muted">Findings name where and what, never the content: no snippet is stored.</p>
                </div>
            )}
        </div>
    );
};

interface Props {
    skillId: string;
    /** `draft`, `validated`, `published`, ... A draft has no content hash to scan. */
    status: string;
    /** The caller may scan (agent_skill:update or agent_skill:publish). */
    canScan: boolean;
    /** The caller holds agent_skill:admission:manage. */
    canManage: boolean;
    /** The caller holds agent_skill:publish. */
    canPublish: boolean;
    /** How often the tab asks again while a scan is queued or running. */
    pollIntervalMs?: number;
}

/** How often the tab asks again while a scan is queued or running. */
export const SCAN_POLL_INTERVAL_MS = 3000;

const SkillAdmissionPanel: React.FC<Props> = ({ skillId, status, canScan, canManage, canPublish, pollIntervalMs = SCAN_POLL_INTERVAL_MS }) => {
    const { gatewayClient } = useGateway();
    const { byId: scannerTrouble, failure: scannerFailure } = useScannerTrouble();
    const [decision, setDecision] = useState<AdmissionDecision | null>(null);
    const [evidence, setEvidence] = useState<ScanEvidence[]>([]);
    const [requests, setRequests] = useState<ScanRequestRecord[]>([]);
    const [exceptions, setExceptions] = useState<AdmissionException[]>([]);
    const [policy, setPolicy] = useState<AdmissionPolicyInForce | null>(null);
    const [error, setError] = useState('');
    const [scanning, setScanning] = useState(false);
    const isDraft = status === 'draft';

    const [attempt, setAttempt] = useState(0);
    const reload = useCallback(() => setAttempt((a) => a + 1), []);

    useEffect(() => {
        let cancelled = false;
        Promise.all([
            gatewayClient.getAgentSkillAdmission(skillId),
            gatewayClient.listAgentSkillScans(skillId, true),
            gatewayClient.listAgentSkillAdmissionExceptions(skillId),
            gatewayClient.getSkillAdmissionPolicy(),
            gatewayClient.listAgentSkillScanRequests(skillId, true),
        ]).then(
            ([d, e, x, p, r]) => {
                if (cancelled) return;
                setDecision(d);
                setEvidence(e.evidence);
                setRequests(r);
                setExceptions(x);
                setPolicy(p);
                setError('');
            },
            (err: unknown) => {
                if (!cancelled) setError(errorMessage(err, 'Failed to load the admission status'));
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, skillId, attempt]);

    // A scan runs in the Core Gateway, later: while one is queued or running,
    // ask again for the decision and the evidence until it is settled.
    // A poll that fails keeps polling (the failure is shown): a scan is never left reading "Scanning…" on a stale answer.
    const pending = decision?.scans.some((s) => isScanPending(s.state)) ?? false;
    // A scan of a published version that runs by itself leaves the decision as it was: it is watched too.
    const polling = pending || requests.some((r) => r.status === 'running');
    const [pollTick, setPollTick] = useState(0);
    useEffect(() => {
        if (!polling) return undefined;
        let cancelled = false;
        const timer = setTimeout(() => {
            Promise.all([
                gatewayClient.getAgentSkillAdmission(skillId),
                gatewayClient.listAgentSkillScans(skillId, true),
                gatewayClient.listAgentSkillScanRequests(skillId, true),
            ]).then(
                ([d, e, r]) => {
                    if (cancelled) return;
                    setDecision(d);
                    setEvidence(e.evidence);
                    setRequests(r);
                    setError('');
                },
                (err: unknown) => {
                    if (cancelled) return;
                    setError(errorMessage(err, 'Failed to load the admission status'));
                    setPollTick((t) => t + 1);
                },
            );
        }, pollIntervalMs);
        return () => {
            cancelled = true;
            clearTimeout(timer);
        };
    }, [gatewayClient, skillId, polling, decision, pollIntervalMs, pollTick]);

    const scan = async () => {
        setScanning(true);
        try {
            const result = await gatewayClient.scanAgentSkill(skillId);
            setDecision(result.admission);
            setRequests((old) => [...result.requests, ...old.filter((o) => !result.requests.some((n) => n.id === o.id))]);
            toast.success('Scan queued: the Core Gateway runs it');
        } catch (err) {
            toast.error(errorMessage(err, 'The scan failed'));
        } finally {
            setScanning(false);
        }
    };

    const refusals = useMemo(() => (decision ? publishRefusalReasons(decision) : []), [decision]);
    const sodUnmet = decision?.requirements.some((r) => r.requirement === 'separation_of_duties' && !r.satisfied) ?? false;
    const maxDays = policy?.policy.max_exception_days ?? 90;

    return (
        <div className="p-6 space-y-5 max-w-5xl" data-testid="skill-admission">
            {!decision && !error && <Loader2 className="w-5 h-5 text-primary-600 animate-spin" />}
            {error && <p className="text-sm text-red-700" data-testid="skill-admission-error">{error}</p>}

            {decision && (
                <>
                    <div className={`flex items-start gap-2 p-3 rounded-lg border ${decision.admitted ? 'border-green-200 bg-green-50' : 'border-amber-200 bg-amber-50'}`} data-testid="admission-verdict">
                        {decision.admitted
                            ? <CheckCircle2 className="w-4 h-4 text-green-600 mt-0.5 shrink-0" />
                            : <AlertTriangle className="w-4 h-4 text-amber-600 mt-0.5 shrink-0" />}
                        <div className="text-sm">
                            <p className="font-medium text-default">
                                {decision.admitted
                                    ? 'The admission policy admits this version for you to publish.'
                                    : 'The admission policy does not admit this version yet.'}
                            </p>
                            <p className="text-xs text-secondary mt-0.5" data-testid="admission-origin">
                                Origin: {ORIGIN_LABELS[decision.origin] ?? decision.origin}
                                {decision.origin_type === 'new_version' && ' (a new version: judged by the origin of its lineage)'}
                                {' '}· policy version {decision.policy_version === 0 ? '0 (the default)' : decision.policy_version}
                                {decision.content_hash && <> · content hash <code className="font-mono">{decision.content_hash.slice(0, 16)}</code></>}
                            </p>
                            {!canPublish && (
                                <p className="text-xs text-secondary mt-1" data-testid="admission-no-publish">
                                    Publishing needs the permission {SKILL_PUBLISH}; this account does not hold it.
                                </p>
                            )}
                        </div>
                    </div>

                    {isDraft && (
                        <p className="text-xs text-muted" data-testid="admission-draft-note">
                            A draft has no content hash to scan: validate it first. Scans and exceptions bind to the exact content of a validated version.
                        </p>
                    )}

                    {refusals.length > 0 && (
                        <div data-testid="admission-refusals" className="space-y-1">
                            <h4 className="text-xs font-semibold text-default">Why this version cannot be published yet</h4>
                            <ul className="list-disc ml-5 text-xs text-secondary space-y-0.5">
                                {refusals.map((r) => <li key={r}>{r}</li>)}
                            </ul>
                        </div>
                    )}
                    {sodUnmet && (
                        <p className="text-xs text-secondary" data-testid="admission-sod-explained">
                            Authors of this version: {decision.authors.length > 0 ? decision.authors.join(', ') : 'none recorded'}.
                            {' '}{SEPARATION_OF_DUTIES_REASON} No exception waives this.
                        </p>
                    )}

                    <section className="space-y-2">
                        <div className="flex items-center justify-between">
                            <h4 className="text-sm font-semibold text-default">Scanners</h4>
                            <button
                                onClick={() => void scan()}
                                disabled={!canScan || isDraft || scanning || pending}
                                title={!canScan ? 'Scanning needs agent_skill:update or agent_skill:publish' : isDraft ? 'Validate the draft first' : pending ? 'A scan of this content is queued or running' : 'Queue a scan of this version\'s exact content: the Core Gateway runs it in the skill runner\'s sandbox'}
                                className="px-2.5 py-1.5 text-xs font-medium text-primary-700 bg-primary-50 hover:bg-primary-100 rounded-lg flex items-center space-x-1 disabled:opacity-50"
                                data-testid="admission-scan"
                            >
                                {scanning || pending ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <ScanSearch className="w-3.5 h-3.5" />}
                                <span>{scanning || pending ? 'Scanning…' : 'Scan now'}</span>
                            </button>
                        </div>
                        {scannerFailure && <p className="text-xs text-amber-800" data-testid="admission-scanners-unknown">{scannerFailure}</p>}
                        {decision.scans.map((s) => (
                            <div key={s.scanner_id} className="flex flex-wrap items-center gap-2 text-xs border border-default rounded-lg px-3 py-2" data-testid="admission-scanner">
                                <span className="font-mono text-default">{s.scanner_id}</span>
                                <span className="text-muted">{s.required ? 'required for this origin' : 'not required for this origin'}</span>
                                <span className="ml-auto"><ScanStateBadge state={s.state} /></span>
                                {s.state === 'timeout' && s.request && (
                                    <span className="basis-full text-red-700" data-testid="admission-scanner-timeout">
                                        The scan was not finished by its deadline{s.request.deadline_at ? ` (${new Date(s.request.deadline_at).toLocaleString()})` : ''}: is the Core Gateway running? Scan again.
                                    </span>
                                )}
                                {s.state === 'incomplete' && (s.evidence?.incomplete_reasons?.length ?? 0) > 0 && (
                                    <div className="basis-full"><IncompleteReasons reasons={s.evidence?.incomplete_reasons ?? []} /></div>
                                )}
                                {s.state === 'error' && s.evidence?.error_code && (
                                    <span className="basis-full text-red-700" data-testid="admission-scanner-error">
                                        <span className="font-mono">{s.evidence.error_code}</span>
                                        {s.evidence.error_code === 'scanner_broken' && ': the scanner did not work on the machine the skill runner is on. The skill is not the cause.'}
                                    </span>
                                )}
                                {scannerTrouble[s.scanner_id] && (
                                    <span className="basis-full text-amber-800" data-testid="admission-scanner-trouble">
                                        This scanner cannot scan here now. {scannerTrouble[s.scanner_id]?.detail}
                                    </span>
                                )}
                            </div>
                        ))}
                        <p className="text-xs text-muted">
                            Local static analysis of the version&apos;s exact content: no network, no credentials. The Core Gateway runs each scan in the
                            skill runner and records its evidence; until it has, the scanner reads Scanning… and the version is not yet scanned. Evidence older than {policy?.policy.max_evidence_age_days ?? 30} days
                            or made by another scanner version is out of date.
                            {policy?.policy.rescan_days ? ` A published version that is on is scanned again by itself every ${policy.policy.rescan_days} days.` : ''} A scan that is missing, failed, timed out or analysed only part of the content is never clean.
                        </p>
                    </section>

                    {decision.content_check && (
                        <SkillContentCheck result={decision.content_check} requirements={decision.requirements} />
                    )}

                    <section className="space-y-2">
                        <h4 className="text-sm font-semibold text-default">Requirements</h4>
                        <ul className="space-y-1" data-testid="admission-requirements">
                            {decision.requirements.map((r) => (
                                <li key={r.requirement} className="flex items-start gap-2 text-xs" data-testid="admission-requirement">
                                    {r.satisfied
                                        ? <CheckCircle2 className="w-3.5 h-3.5 text-green-600 mt-0.5 shrink-0" />
                                        : <XCircle className="w-3.5 h-3.5 text-red-600 mt-0.5 shrink-0" />}
                                    <span>
                                        <span className="text-default">{requirementLabel(r.requirement)}</span>
                                        {r.detail && <span className="text-muted">: {r.detail}</span>}
                                        {r.exception_id && <span className="text-muted"> (exception {r.exception_id})</span>}
                                    </span>
                                </li>
                            ))}
                        </ul>
                        {decision.dependencies && (
                            <p className="text-xs text-muted" data-testid="admission-dependencies">
                                Dependencies: {decision.dependencies.dependency_count} declared, {decision.dependencies.unpinned_count} unpinned, {decision.dependencies.unhashed_count} unhashed
                                {decision.dependencies.complete ? '' : ' (the inventory is incomplete)'}; publisher trust: {VERIFICATION_LABELS[decision.dependencies.publisher_trust] ?? decision.dependencies.publisher_trust}.
                                The Provenance tab has the inventory.
                            </p>
                        )}
                    </section>
                </>
            )}

            {requests.length > 0 && (
                <section className="space-y-2" data-testid="admission-requests">
                    <h4 className="text-sm font-semibold text-default">Scan requests for the current content</h4>
                    <ul className="space-y-1.5">{requests.map((r) => <ScanRequestRow key={r.id} request={r} />)}</ul>
                </section>
            )}

            <section className="space-y-2">
                <h4 className="text-sm font-semibold text-default">Scan evidence for the current content</h4>
                {evidence.length === 0 ? (
                    <p className="text-xs text-muted" data-testid="admission-no-evidence">
                        Not scanned: there is no scan of this version&apos;s content. This is not a clean result.
                    </p>
                ) : (
                    <div className="space-y-1.5">{evidence.map((e) => <EvidenceRow key={e.id} evidence={e} />)}</div>
                )}
            </section>

            <ExceptionsSection
                skillId={skillId}
                exceptions={exceptions}
                maxDays={maxDays}
                canManage={canManage}
                disabled={isDraft}
                states={decision?.scans ?? []}
                reload={reload}
            />
        </div>
    );
};

const ExceptionsSection: React.FC<{
    skillId: string;
    exceptions: AdmissionException[];
    maxDays: number;
    canManage: boolean;
    disabled: boolean;
    states: AdmissionDecision['scans'];
    reload: () => void;
}> = ({ skillId, exceptions, maxDays, canManage, disabled, states, reload }) => {
    const { gatewayClient } = useGateway();
    const [scannerId, setScannerId] = useState<string>(SCANNER_IDS[0]);
    const [kindChoice, setKindChoice] = useState<ExceptionKind | null>(null);
    const [reason, setReason] = useState('');
    const [expires, setExpires] = useState('');
    const [busy, setBusy] = useState(false);
    const [problem, setProblem] = useState('');
    const [revoking, setRevoking] = useState<string | null>(null);
    const [revokeReason, setRevokeReason] = useState('');
    const now = new Date();

    // The kind that fits the scanner's current state, until the person chooses one.
    const state = states.find((s) => s.scanner_id === scannerId)?.state;
    const kinds = exceptionKindsFor(scannerId);
    const fits: ExceptionKind = scannerId === CONTENT_CHECK ? 'commands_on_load'
        : state && state !== 'clean' && state !== 'findings' ? 'scanner_failure' : 'findings';
    const kind: ExceptionKind = kindChoice && kinds.includes(kindChoice) ? kindChoice : fits;

    const grant = async () => {
        const at = expires ? new Date(expires) : null;
        const bad = !reason.trim() ? 'Say why the exception is granted.' : exceptionExpiryProblem(at, new Date(), maxDays);
        if (bad || !at) {
            setProblem(bad ?? 'Choose when the exception expires.');
            return;
        }
        setProblem('');
        setBusy(true);
        try {
            await gatewayClient.grantAgentSkillAdmissionException(skillId, {
                scanner_id: scannerId,
                kind,
                reason: reason.trim(),
                expires_at: at.toISOString(),
            });
            toast.success('Exception granted');
            setReason('');
            setExpires('');
            reload();
        } catch (err) {
            setProblem(errorMessage(err, 'Failed to grant the exception'));
        } finally {
            setBusy(false);
        }
    };

    const revoke = async (e: AdmissionException) => {
        if (!revokeReason.trim()) {
            setProblem('Say why the exception is revoked.');
            return;
        }
        setProblem('');
        try {
            await gatewayClient.revokeAgentSkillAdmissionException(skillId, e.id, revokeReason.trim());
            toast.success('Exception revoked');
            setRevoking(null);
            setRevokeReason('');
            reload();
        } catch (err) {
            toast.error(errorMessage(err, 'Failed to revoke the exception'));
        }
    };

    const maxLocal = (() => {
        const d = latestExceptionExpiry(now, maxDays);
        const pad = (n: number) => String(n).padStart(2, '0');
        return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
    })();

    return (
        <section className="space-y-2" data-testid="admission-exceptions">
            <h4 className="text-sm font-semibold text-default">Exceptions</h4>
            <p className="text-xs text-muted">
                An exception waives one scanner requirement (accepted findings, or a scanner that failed, timed out, analysed only part or did not run), or one finding of
                Brutor&apos;s content check (commands run on load, or pre-approved shells), for this
                version&apos;s exact content hash, with a reason, for at most {maxDays} days. A new version needs its own. The person who grants it is none of the version&apos;s
                authors. It never waives separation of duties, the trusted origins or any runtime rule.
            </p>
            {exceptions.length === 0 ? (
                <p className="text-xs text-muted" data-testid="admission-no-exceptions">No exception for this content.</p>
            ) : (
                <ul className="space-y-1.5">
                    {exceptions.map((e) => {
                        const live = exceptionInForce(e, now);
                        return (
                            <li key={e.id} className="border border-default rounded-lg px-3 py-2 text-xs space-y-0.5" data-testid="admission-exception">
                                <div className="flex items-center gap-2">
                                    <span className="font-mono">{e.scanner_id}</span>
                                    <span>{EXCEPTION_KIND_DOES[e.kind] ?? e.kind}</span>
                                    <span className={`px-1.5 py-0.5 rounded-full ${live ? 'bg-green-100 text-green-700' : 'bg-gray-100 text-gray-600'}`}>
                                        {e.revoked_at ? 'Revoked' : live ? 'In force' : 'Expired'}
                                    </span>
                                    {canManage && live && (
                                        <button onClick={() => { setRevoking(e.id); setRevokeReason(''); }} className="ml-auto text-red-700 hover:underline" data-testid="admission-revoke">
                                            <ShieldOff className="w-3.5 h-3.5 inline mr-1" />Revoke
                                        </button>
                                    )}
                                </div>
                                {revoking === e.id && (
                                    <div className="flex gap-2 pt-1" data-testid="admission-revoke-form">
                                        <input
                                            value={revokeReason}
                                            onChange={(ev) => setRevokeReason(ev.target.value)}
                                            placeholder="Why is it revoked? (required)"
                                            className="flex-1 px-2 py-1 text-xs border border-strong rounded bg-surface"
                                            aria-label="Revocation reason"
                                            data-testid="revoke-reason"
                                        />
                                        <button onClick={() => void revoke(e)} className="px-2 py-1 text-xs text-white bg-red-600 rounded" data-testid="revoke-submit">Revoke</button>
                                        <button onClick={() => setRevoking(null)} className="px-2 py-1 text-xs text-secondary">Cancel</button>
                                    </div>
                                )}
                                <p className="text-secondary">{e.reason}</p>
                                <p className="text-muted">
                                    Expires {new Date(e.expires_at).toLocaleString()} · granted by {e.created_by ?? 'unknown'} · content <code className="font-mono">{e.content_hash.slice(0, 12)}</code>
                                    {e.revoked_at && <> · revoked by {e.revoked_by ?? 'unknown'}: {e.revoke_reason}</>}
                                </p>
                            </li>
                        );
                    })}
                </ul>
            )}
            {canManage ? (
                <div className="border border-default rounded-lg p-3 space-y-2" data-testid="admission-grant-form">
                    <div className="flex flex-wrap gap-2">
                        <select value={scannerId} onChange={(e) => setScannerId(e.target.value)} className="px-2 py-1.5 text-xs border border-strong rounded bg-surface" aria-label="Scanner or check" data-testid="grant-scanner">
                            {SCANNER_IDS.map((s) => <option key={s} value={s}>{s}</option>)}
                            <option value={CONTENT_CHECK}>{CONTENT_CHECK}</option>
                        </select>
                        <select value={kind} onChange={(e) => setKindChoice(e.target.value as ExceptionKind)} className="px-2 py-1.5 text-xs border border-strong rounded bg-surface" aria-label="Kind" data-testid="grant-kind">
                            {kinds.map((k) => <option key={k} value={k}>{EXCEPTION_KIND_LABELS[k]}</option>)}
                        </select>
                        <input
                            type="datetime-local"
                            value={expires}
                            max={maxLocal}
                            onChange={(e) => setExpires(e.target.value)}
                            className="px-2 py-1.5 text-xs border border-strong rounded bg-surface"
                            aria-label="Expires"
                            data-testid="grant-expires"
                        />
                    </div>
                    <textarea
                        value={reason}
                        onChange={(e) => setReason(e.target.value)}
                        placeholder="Reason (required)"
                        rows={2}
                        className="w-full px-2 py-1.5 text-xs border border-strong rounded bg-surface"
                        data-testid="grant-reason"
                    />
                    {problem && <p className="text-xs text-red-700" data-testid="grant-problem">{problem}</p>}
                    <button
                        onClick={() => void grant()}
                        disabled={busy || disabled}
                        className="px-2.5 py-1.5 text-xs font-medium text-white bg-primary-600 hover:bg-primary-700 rounded-lg disabled:opacity-50"
                        data-testid="grant-submit"
                    >
                        Grant exception
                    </button>
                </div>
            ) : (
                <p className="text-xs text-muted" data-testid="admission-no-manage">Granting or revoking an exception needs {ADMISSION_MANAGE}.</p>
            )}
        </section>
    );
};

export default SkillAdmissionPanel;
