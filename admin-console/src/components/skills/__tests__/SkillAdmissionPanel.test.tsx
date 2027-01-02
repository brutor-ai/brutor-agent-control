/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Admission tab: "Not scanned" never looks clean, evidence shows findings
 * with rule, category, severity, file and line (no snippet), a scan can be
 * queued (the Core Gateway runs it: "Scanning..." while it is queued or
 * running, never clean, and the tab polls until it is settled), exceptions are bounded and gated on agent_skill:admission:manage,
 * and a refusal says why (separation of duties included).
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup, within } from '@testing-library/react';

import SkillAdmissionPanel from '../SkillAdmissionPanel';
import type { AdmissionDecision, ScanEvidence } from '../../../lib/skillAdmission';

const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn() }));
vi.mock('react-hot-toast', () => ({ default: toast }));

const client = {
    getAgentSkillAdmission: vi.fn(),
    getSkillRunnerStatus: vi.fn(),
    listAgentSkillScans: vi.fn(),
    listAgentSkillScanRequests: vi.fn(),
    listAgentSkillAdmissionExceptions: vi.fn(),
    getSkillAdmissionPolicy: vi.fn(),
    scanAgentSkill: vi.fn(),
    grantAgentSkillAdmissionException: vi.fn(),
    revokeAgentSkillAdmissionException: vi.fn(),
};
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));

const HASH = 'b'.repeat(64);

const decision = (over: Partial<AdmissionDecision> = {}): AdmissionDecision => ({
    admitted: false,
    skill_id: 's1',
    content_hash: HASH,
    origin: 'zip',
    policy_version: 0,
    requirements: [
        { requirement: 'content_identity', satisfied: true, state: 'ok' },
        { requirement: 'scanner:cisco-skill-scanner', satisfied: false, state: 'not_scanned', detail: 'no scan of this content hash: scan it' },
        { requirement: 'separation_of_duties', satisfied: false, state: 'publisher_is_author', detail: 'x' },
    ],
    scans: [{ scanner_id: 'cisco-skill-scanner', required: true, state: 'not_scanned', evidence: null }],
    authors: ['alice'],
    publisher: 'alice',
    ...over,
});

const evidence = (over: Partial<ScanEvidence> = {}): ScanEvidence => ({
    id: 'ev1',
    skill_id: 's1',
    content_hash: HASH,
    scanner_id: 'cisco-skill-scanner',
    scanner_version: '2.3.2',
    status: 'findings',
    max_severity: 'high',
    findings_count: 1,
    findings: [{ rule_id: 'CMD_INJECTION', category: 'injection', severity: 'high', analyzer: 'static', file_path: 'scripts/install.sh', line: 12 }],
    findings_truncated: false,
    analyzers: ['static'],
    trigger: 'manual',
    requested_by: 'bob',
    completed_at: '2026-11-25T10:00:00Z',
    ...over,
});

const policy = { version: 0, is_default: true, policy: { origins: {}, trusted_origins: [], block_severity: 'high', max_evidence_age_days: 30, max_exception_days: 90, rescan_days: 7, on_bad_rescan: 'alert' } };

function mount(over: Partial<{ status: string; canScan: boolean; canManage: boolean; canPublish: boolean }> = {}) {
    return render(<SkillAdmissionPanel skillId="s1" status="validated" canScan canManage canPublish pollIntervalMs={5} {...over} />);
}

const request = (status: 'queued' | 'running' | 'done') => ({
    id: 'sq-1', skill_id: 's1', content_hash: HASH, scanner_id: 'cisco-skill-scanner', scanner_version: '2.3.2',
    status, trigger: 'manual' as const, requested_by: 'bob', attempts: status === 'queued' ? 0 : 1,
    error_code: null, created_at: '2026-11-25T10:00:00Z', deadline_at: '2026-11-25T10:15:00Z',
});

const pending = (state: 'queued' | 'running') => decision({
    requirements: [
        { requirement: 'content_identity', satisfied: true, state: 'ok' },
        { requirement: 'scanner:cisco-skill-scanner', satisfied: false, state, detail: `the scan of this content hash is ${state} in the Core Gateway: not yet scanned` },
    ],
    scans: [{ scanner_id: 'cisco-skill-scanner', required: true, state, evidence: null, request: request(state) }],
});

beforeEach(() => {
    vi.clearAllMocks();
    client.getAgentSkillAdmission.mockResolvedValue(decision());
    client.getSkillRunnerStatus.mockResolvedValue({ state: 'ready', scanners: [] });
    client.listAgentSkillScans.mockResolvedValue({ skill_id: 's1', content_hash: HASH, evidence: [] });
    client.listAgentSkillAdmissionExceptions.mockResolvedValue([]);
    client.getSkillAdmissionPolicy.mockResolvedValue(policy);
    client.listAgentSkillScanRequests.mockResolvedValue([]);
});
afterEach(cleanup);

describe('SkillAdmissionPanel', () => {
    it('shows an unscanned version as Not scanned, not clean, and says so', async () => {
        mount();
        const scanner = await screen.findByTestId('admission-scanner');
        expect(within(scanner).getByTestId('scan-state-not_scanned')).toHaveTextContent('Not scanned');
        expect(screen.queryByTestId('scan-state-clean')).toBeNull();
        expect(screen.getByTestId('admission-no-evidence')).toHaveTextContent('not a clean result');
        expect(screen.getByTestId('admission-verdict')).toHaveTextContent('does not admit');
    });

    it('says a new version is judged by its lineage\'s origin', async () => {
        client.getAgentSkillAdmission.mockResolvedValue(decision({ origin: 'zip', origin_type: 'new_version' }));
        mount();
        expect(await screen.findByTestId('admission-origin')).toHaveTextContent(
            'Origin: Imported from a zip (a new version: judged by the origin of its lineage)');
    });

    it('names the origin alone for a version that is not a copy', async () => {
        mount();
        const origin = await screen.findByTestId('admission-origin');
        expect(origin).toHaveTextContent('Origin: Imported from a zip');
        expect(origin).not.toHaveTextContent('new version');
    });

    it('watches a scan that runs by itself, and says what it is', async () => {
        const clean = decision({ admitted: true, requirements: [], scans: [{ scanner_id: 'cisco-skill-scanner', required: true, state: 'clean', evidence: null }] });
        client.getAgentSkillAdmission.mockResolvedValue(clean);
        client.listAgentSkillScanRequests
            .mockResolvedValueOnce([{ ...request('running'), trigger: 'scheduled', requested_by: 'system:skill-rescan' }])
            .mockResolvedValue([{ ...request('done'), trigger: 'scheduled' }]);
        mount({ status: 'published' });
        expect(await screen.findByTestId('scan-request')).toHaveTextContent('scanned again by itself');
        expect(screen.getByTestId('admission-scan')).toBeEnabled();
        await waitFor(() => expect(screen.getByTestId('scan-request-done')).toBeInTheDocument());
    });

    it('grants an exception to the content check with a kind of its own', async () => {
        client.getAgentSkillAdmission.mockResolvedValue(decision({
            requirements: [{ requirement: 'commands_on_load', satisfied: false, state: 'found', detail: '1 command runs' }],
            content_check: {
                check: 'brutor-content-check', version: '1', content_hash: HASH, read: true, unreadable: [], combined: false,
                commands_on_load: { count: 1, truncated: false, locations: [{ file: 'SKILL.md', line: 7, form: 'inline' }] },
                preapproved_shells: { count: 0, truncated: false, grants: [] },
            },
        }));
        client.grantAgentSkillAdmissionException.mockResolvedValue({});
        mount();
        expect(await screen.findByTestId('content-check-commands')).toHaveTextContent('SKILL.md, line 7');
        expect(screen.getByTestId('admission-refusals')).toHaveTextContent('Commands run on load: 1 command runs');
        fireEvent.change(screen.getByTestId('grant-kind'), { target: { value: 'scanner_failure' } });
        fireEvent.change(screen.getByTestId('grant-scanner'), { target: { value: 'brutor-content-check' } });
        expect(screen.getByTestId('grant-kind')).toHaveValue('commands_on_load');
        expect(within(screen.getByTestId('grant-kind')).queryByText('Accept findings')).toBeNull();
        fireEvent.change(screen.getByTestId('grant-reason'), { target: { value: 'read by hand' } });
        fireEvent.change(screen.getByTestId('grant-expires'), { target: { value: new Date(Date.now() + 864e5).toISOString().slice(0, 16) } });
        fireEvent.click(screen.getByTestId('grant-submit'));
        await waitFor(() => expect(client.grantAgentSkillAdmissionException).toHaveBeenCalledWith('s1',
            expect.objectContaining({ scanner_id: 'brutor-content-check', kind: 'commands_on_load' })));
    });

    it('explains why a publish is refused, and the separation of duties', async () => {
        mount();
        const refusals = await screen.findByTestId('admission-refusals');
        expect(refusals).toHaveTextContent('Scanner cisco-skill-scanner: no scan of this content hash: scan it');
        expect(refusals).toHaveTextContent('Separation of duties');
        expect(screen.getByTestId('admission-sod-explained')).toHaveTextContent('Authors of this version: alice');
    });

    it('lists the findings with rule, category, severity, file and line, and no snippet', async () => {
        client.listAgentSkillScans.mockResolvedValue({ skill_id: 's1', content_hash: HASH, evidence: [evidence()] });
        mount();
        fireEvent.click(await screen.findByRole('button', { name: /cisco-skill-scanner 2.3.2/ }));
        const row = await screen.findByTestId('scan-finding');
        expect(row).toHaveTextContent('CMD_INJECTION');
        expect(row).toHaveTextContent('injection');
        expect(row).toHaveTextContent('high');
        expect(row).toHaveTextContent('scripts/install.sh');
        expect(row).toHaveTextContent('12');
        expect(screen.getByTestId('scan-evidence-detail')).toHaveTextContent('never the content');
    });

    it('queues a scan, shows Scanning... until the core settles it, and polls', async () => {
        const settled = decision({
            admitted: true,
            requirements: [{ requirement: 'scanner:cisco-skill-scanner', satisfied: true, state: 'clean' }],
            scans: [{ scanner_id: 'cisco-skill-scanner', required: true, state: 'clean', evidence: evidence({ status: 'clean', findings: [], findings_count: 0, max_severity: null }), request: request('done') }],
        });
        client.scanAgentSkill.mockResolvedValue({ requests: [request('queued')], admission: pending('queued') });
        mount();
        await screen.findByTestId('scan-state-not_scanned');
        client.getAgentSkillAdmission
            .mockResolvedValueOnce(pending('queued'))
            .mockResolvedValueOnce(pending('running'))
            .mockResolvedValue(settled);
        fireEvent.click(await screen.findByTestId('admission-scan'));
        await waitFor(() => expect(client.scanAgentSkill).toHaveBeenCalledWith('s1'));
        await waitFor(() => expect(toast.success).toHaveBeenCalledWith('Scan queued: the Core Gateway runs it'));
        // Queued or running: "Scanning...", never clean, and no new scan meanwhile.
        const badge = await screen.findByTestId('scan-state-queued');
        expect(badge).toHaveTextContent('Scanning');
        expect(screen.queryByTestId('scan-state-clean')).toBeNull();
        expect(screen.getByTestId('admission-scan')).toBeDisabled();
        // The tab polls until the scan is settled.
        expect(await screen.findByTestId('scan-state-clean')).toHaveTextContent('Clean');
        const calls = client.getAgentSkillAdmission.mock.calls.length;
        await new Promise((r) => setTimeout(r, 40));
        expect(client.getAgentSkillAdmission.mock.calls.length).toBe(calls);
    });

    it('a running scan reads Scanning..., never clean, and blocks publish with its reason', async () => {
        client.getAgentSkillAdmission.mockResolvedValue(pending('running'));
        mount();
        expect(await screen.findByTestId('scan-state-running')).toHaveTextContent('Scanning');
        expect(screen.getByTestId('admission-refusals')).toHaveTextContent('not yet scanned');
    });

    it('does not scan a draft, and says why', async () => {
        mount({ status: 'draft' });
        expect(await screen.findByTestId('admission-scan')).toBeDisabled();
        expect(screen.getByTestId('admission-draft-note')).toHaveTextContent('validate it first');
    });

    it('disables the scan without permission', async () => {
        mount({ canScan: false });
        expect(await screen.findByTestId('admission-scan')).toBeDisabled();
    });

    it('says the account cannot publish when it lacks agent_skill:publish', async () => {
        mount({ canPublish: false });
        expect(await screen.findByTestId('admission-no-publish')).toHaveTextContent('agent_skill:publish');
    });

    it('hides the grant form without agent_skill:admission:manage', async () => {
        mount({ canManage: false });
        expect(await screen.findByTestId('admission-no-manage')).toHaveTextContent('agent_skill:admission:manage');
        expect(screen.queryByTestId('admission-grant-form')).toBeNull();
    });

    it('grants an exception with a reason and an expiry inside the policy maximum', async () => {
        client.grantAgentSkillAdmissionException.mockResolvedValue({});
        mount();
        await screen.findByTestId('admission-grant-form');

        // No reason: refused before any call.
        fireEvent.click(screen.getByTestId('grant-submit'));
        expect(screen.getByTestId('grant-problem')).toHaveTextContent('why');
        expect(client.grantAgentSkillAdmissionException).not.toHaveBeenCalled();

        // Beyond 90 days: refused.
        fireEvent.change(screen.getByTestId('grant-reason'), { target: { value: 'reviewed by security' } });
        const far = new Date(Date.now() + 120 * 86_400_000);
        const local = (d: Date) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}T12:00`;
        fireEvent.change(screen.getByTestId('grant-expires'), { target: { value: local(far) } });
        fireEvent.click(screen.getByTestId('grant-submit'));
        expect(screen.getByTestId('grant-problem')).toHaveTextContent('at most 90 days');

        // Inside the maximum: sent, with the ISO expiry.
        const near = new Date(Date.now() + 30 * 86_400_000);
        fireEvent.change(screen.getByTestId('grant-expires'), { target: { value: local(near) } });
        fireEvent.click(screen.getByTestId('grant-submit'));
        await waitFor(() => expect(client.grantAgentSkillAdmissionException).toHaveBeenCalled());
        const [id, body] = client.grantAgentSkillAdmissionException.mock.calls[0] as [string, Record<string, unknown>];
        expect(id).toBe('s1');
        expect(body).toMatchObject({ scanner_id: 'cisco-skill-scanner', kind: 'scanner_failure', reason: 'reviewed by security' });
        expect(new Date(String(body.expires_at)).getTime()).toBeGreaterThan(Date.now());
    });

    it('shows the server refusal of a grant', async () => {
        client.grantAgentSkillAdmissionException.mockRejectedValue(new Error('an author of the version cannot grant it an exception'));
        mount();
        await screen.findByTestId('admission-grant-form');
        fireEvent.change(screen.getByTestId('grant-reason'), { target: { value: 'ok' } });
        const near = new Date(Date.now() + 5 * 86_400_000);
        fireEvent.change(screen.getByTestId('grant-expires'), { target: { value: `${near.getFullYear()}-${String(near.getMonth() + 1).padStart(2, '0')}-${String(near.getDate()).padStart(2, '0')}T12:00` } });
        fireEvent.click(screen.getByTestId('grant-submit'));
        expect(await screen.findByTestId('grant-problem')).toHaveTextContent('cannot grant');
    });

    it('lists an exception and revokes it with a reason', async () => {
        client.listAgentSkillAdmissionExceptions.mockResolvedValue([{
            id: 'x1', skill_id: 's1', content_hash: HASH, scanner_id: 'cisco-skill-scanner', kind: 'findings', reason: 'accepted risk',
            expires_at: new Date(Date.now() + 86_400_000).toISOString(), created_by: 'carol',
        }]);
        client.revokeAgentSkillAdmissionException.mockResolvedValue({});
        mount();
        const item = await screen.findByTestId('admission-exception');
        expect(item).toHaveTextContent('In force');
        expect(item).toHaveTextContent('accepted risk');
        fireEvent.click(within(item).getByTestId('admission-revoke'));
        fireEvent.click(screen.getByTestId('revoke-submit'));
        expect(screen.getByTestId('grant-problem')).toHaveTextContent('why');
        fireEvent.change(screen.getByTestId('revoke-reason'), { target: { value: 'no longer needed' } });
        fireEvent.click(screen.getByTestId('revoke-submit'));
        await waitFor(() => expect(client.revokeAgentSkillAdmissionException).toHaveBeenCalledWith('s1', 'x1', 'no longer needed'));
    });
});

describe('SkillAdmissionPanel: asynchronous scans, settled states and partial analyses', () => {
    const scanDecision = (state: AdmissionDecision['scans'][number]['state'], over: Partial<AdmissionDecision['scans'][number]> = {}) => decision({
        requirements: [{ requirement: 'scanner:cisco-skill-scanner', satisfied: false, state, detail: 'x' }],
        scans: [{ scanner_id: 'cisco-skill-scanner', required: true, state, evidence: null, ...over }],
    });

    it('shows a scan that missed its deadline as timed out, never as clean, with the way out', async () => {
        client.getAgentSkillAdmission.mockResolvedValue(scanDecision('timeout', { request: request('running') }));
        mount();
        expect(await screen.findByTestId('scan-state-timeout')).toHaveTextContent('Scan timed out');
        expect(screen.queryByTestId('scan-state-clean')).toBeNull();
        expect(screen.getByTestId('admission-scanner-timeout')).toHaveTextContent('is the Core Gateway running');
        // A timeout is terminal: the tab stops polling.
        const calls = client.getAgentSkillAdmission.mock.calls.length;
        await new Promise((r) => setTimeout(r, 40));
        expect(client.getAgentSkillAdmission.mock.calls.length).toBe(calls);
    });

    it('shows a scanner error with its code, never as clean', async () => {
        client.getAgentSkillAdmission.mockResolvedValue(scanDecision('error', { evidence: evidence({ status: 'error', error_code: 'runner_unreachable', findings: [], findings_count: 0, max_severity: null }) }));
        mount();
        expect(await screen.findByTestId('scan-state-error')).toHaveTextContent('Scan error');
        expect(screen.getByTestId('admission-scanner-error')).toHaveTextContent('runner_unreachable');
        expect(screen.queryByTestId('scan-state-clean')).toBeNull();
    });

    it('says that a scanner does not work here: of the failed scan, and before the next one', async () => {
        client.getSkillRunnerStatus.mockResolvedValue({ state: 'ready', scanners: [
            { id: 'cisco-skill-scanner', state: 'broken', detail: 'It ends without a report.', checked_at: null },
        ] });
        client.getAgentSkillAdmission.mockResolvedValue(scanDecision('error', { evidence: evidence({ status: 'error', error_code: 'scanner_broken', findings: [], findings_count: 0, max_severity: null }) }));
        mount();
        expect(await screen.findByTestId('admission-scanner-error')).toHaveTextContent('scanner_broken: the scanner did not work on the machine the skill runner is on. The skill is not the cause.');
        expect(await screen.findByTestId('admission-scanner-trouble')).toHaveTextContent('This scanner cannot scan here now. It ends without a report.');
    });

    it('lists the scan requests of the current content: queued and running spin, failed and timed out read as failures', async () => {
        client.listAgentSkillScanRequests.mockResolvedValue([
            { ...request('queued'), id: 'sq-q' },
            { ...request('running'), id: 'sq-r', attempts: 1 },
            { ...request('done'), id: 'sq-d', status: 'failed' as const, error_code: 'scan_failed', completed_at: '2026-11-25T10:05:00Z' },
            { ...request('done'), id: 'sq-t', status: 'timeout' as const, completed_at: '2026-11-25T10:20:00Z' },
        ]);
        mount();
        const rows = await screen.findAllByTestId('scan-request');
        expect(rows).toHaveLength(4);
        expect(within(rows[0]).getByTestId('scan-request-queued')).toHaveTextContent('Queued');
        expect(within(rows[1]).getByTestId('scan-request-running')).toHaveTextContent('Running');
        expect(within(rows[2]).getByTestId('scan-request-failed')).toHaveTextContent('not a clean result');
        expect(rows[2]).toHaveTextContent('scan_failed');
        expect(within(rows[3]).getByTestId('scan-request-timeout')).toHaveTextContent('Timed out');
    });

    it('names why a SkillSpector scan is incomplete, and never calls it clean', async () => {
        const incomplete = evidence({ scanner_id: 'skillspector', scanner_version: '1.0.0', status: 'incomplete', findings: [], findings_count: 0, max_severity: null, incomplete_reasons: ['runtime_limit', 'odd_new_code'] });
        client.getAgentSkillAdmission.mockResolvedValue(decision({
            requirements: [{ requirement: 'scanner:skillspector', satisfied: false, state: 'incomplete', detail: 'x' }],
            scans: [{ scanner_id: 'skillspector', required: true, state: 'incomplete', evidence: incomplete }],
        }));
        client.listAgentSkillScans.mockResolvedValue({ skill_id: 's1', content_hash: HASH, evidence: [incomplete] });
        mount();
        const scanner = await screen.findByTestId('admission-scanner');
        expect(within(scanner).getByTestId('scan-state-incomplete')).toHaveTextContent('Partly analysed');
        const reasons = within(scanner).getByTestId('scan-incomplete-reasons');
        expect(reasons).toHaveTextContent('not a clean result');
        expect(reasons).toHaveTextContent('runtime_limit');
        expect(reasons).toHaveTextContent('ran out of time');
        // A code this build does not know is shown as it is.
        expect(reasons).toHaveTextContent('odd_new_code');
        expect(screen.queryByTestId('scan-state-clean')).toBeNull();
    });

    it('keeps polling when one poll fails, and shows the failure', async () => {
        client.getAgentSkillAdmission
            .mockResolvedValueOnce(pending('queued'))
            .mockRejectedValueOnce(new Error('gateway unavailable'))
            .mockResolvedValue(scanDecision('error', { evidence: evidence({ status: 'error', error_code: 'x', findings: [], findings_count: 0, max_severity: null }) }));
        mount();
        await screen.findByTestId('scan-state-queued');
        expect(await screen.findByTestId('scan-state-error')).toBeInTheDocument();
        expect(screen.queryByTestId('skill-admission-error')).toBeNull();
    });

    it('reads the dependency pinning requirement and the inventory summary', async () => {
        client.getAgentSkillAdmission.mockResolvedValue(decision({
            requirements: [{ requirement: 'dependency_pinning', satisfied: false, state: 'unpinned', detail: '2 dependency(ies) neither pinned nor locked' }],
            dependencies: {
                stored: true, content_hash: HASH, publisher_trust: 'unknown', signature_files: ['x.sig'], complete: false, truncated: false,
                manifest_count: 1, dependency_count: 3, unpinned_count: 2, unhashed_count: 3, manifests: [],
            },
        }));
        mount();
        expect(await screen.findByTestId('admission-refusals')).toHaveTextContent('Dependency pinning (the dependency inventory): 2 dependency(ies) neither pinned nor locked');
        const deps = screen.getByTestId('admission-dependencies');
        expect(deps).toHaveTextContent('3 declared, 2 unpinned, 3 unhashed');
        expect(deps).toHaveTextContent('incomplete');
        expect(deps).toHaveTextContent('not verified');
    });
});
