/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The printable renderings of the two canonical assurance documents. The
 * JSON export is the artifact under signature; this page is only allowed to
 * *present* it, so the rules worth pinning are the ones that stop it from
 * saying more than the document does: absent facts are disclosed rather
 * than omitted, `unexplained` stays `unexplained`, and untrusted document
 * text is escaped before it reaches the page.
 */

import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { esc, identityAssuranceHtml, printAssuranceReport, printContractDocument } from '../printableDocuments';
import { DEVELOPMENT_DEFAULT, identityAssuranceSectionOf } from '../identityPolicy';
import { baselineValue, distributionSummary } from '../baselineFormat';

interface FakeWindow {
    title: string;
    html: string;
    printed: number;
}

let opened: FakeWindow[];
/** The documents handed to the browser as `blob:` addresses, by address. */
let documents: Map<string, string>;
let revoked: string[];

beforeEach(() => {
    opened = [];
    documents = new Map();
    revoked = [];
    // The page is a document of its own: a Blob of HTML at a `blob:` address.
    vi.stubGlobal(
        'Blob',
        class {
            readonly text: string;
            constructor(parts: string[]) {
                this.text = parts.join('');
            }
        },
    );
    vi.spyOn(URL, 'createObjectURL').mockImplementation((blob: Blob | MediaSource) => {
        const address = `blob:test/${documents.size + 1}`;
        documents.set(address, (blob as unknown as { text: string }).text);
        return address;
    });
    vi.spyOn(URL, 'revokeObjectURL').mockImplementation((address: string) => {
        revoked.push(address);
    });
    vi.spyOn(window, 'open').mockImplementation((address?: string | URL) => {
        const page = documents.get(String(address)) ?? '';
        const w: FakeWindow = { title: /<title>(.*?)<\/title>/.exec(page)?.[1] ?? '', html: page, printed: 0 };
        opened.push(w);
        const fake = {
            // The page has loaded: the real code waits for it.
            addEventListener: (_event: string, fn: () => void) => fn(),
            // The real code defers print() by a tick; run it immediately so
            // the test can assert the dialog was asked for.
            setTimeout: (fn: () => void) => {
                fn();
                return 0;
            },
            print: () => {
                w.printed += 1;
            },
        };
        return fake as unknown as Window;
    });
});

afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
});

const html = () => opened[0].html;

// ---------------------------------------------------------------- contract

const contractDoc = () => ({
    spec: 'brutor.ai-system-contract',
    spec_version: '1.0',
    generated_at: '2026-08-04T10:00:00Z',
    tenant_id: 'acme',
    system: { id: 'sys-1', name: 'Copilot', system_kind: 'agent' },
    contract: {
        version: 3,
        status: 'active',
        hash: 'abc123',
        hash_algorithm: 'sha256',
        created_at: '2026-07-01T00:00:00Z',
        created_by: 'priya',
        approved_at: '2026-07-02T00:00:00Z',
        approved_by: 'sam',
        promoted_at: '2026-07-03T00:00:00Z',
    },
    closure: {
        autonomy_level: 'supervised',
        ai_system: { eu_ai_act_risk_tier: 'high', intended_use: 'Draft replies' },
        composition: {
            models: [{ id: 'm1', name: 'gpt-5.2' }],
            tools: [],
        },
        operating_envelope: { p95_latency_ms: 1200 },
    },
});

describe('printContractDocument', () => {
    it('opens one window, writes it and asks for the print dialog', () => {
        printContractDocument(contractDoc());
        expect(opened).toHaveLength(1);
        expect(opened[0].printed).toBe(1);
        expect(html()).toContain('<h1>AI System Contract</h1>');
    });

    it('titles the window with the system and contract version', () => {
        printContractDocument(contractDoc());
        expect(opened[0].title).toBe('AI System Contract — Copilot v3');
    });

    it('renders the identity, hash and approval facts', () => {
        printContractDocument(contractDoc());
        expect(html()).toContain('Copilot');
        expect(html()).toContain('abc123');
        expect(html()).toContain('2026-07-02T00:00:00Z by sam');
    });

    it('says nothing of self-approval when a second person approved', () => {
        printContractDocument(contractDoc());
        expect(html()).not.toContain('self-approved');
    });

    it('says a self-approved contract had no second person', () => {
        const doc = contractDoc();
        (doc.contract as Record<string, unknown>).self_approved = true;
        printContractDocument(doc);
        expect(html()).toContain('2026-07-02T00:00:00Z by sam');
        expect(html()).toContain('self-approved: no second person');
    });

    it('omits the approval row entirely when nothing was approved', () => {
        const doc = contractDoc();
        delete (doc.contract as Record<string, unknown>).approved_by;
        printContractDocument(doc);
        expect(html()).not.toContain('<th>Approved</th>');
    });

    it('says "none" for an empty composition section rather than dropping it', () => {
        // A section silently missing reads as "not part of this contract";
        // an explicit "none (0)" reads as "nothing is bound here".
        printContractDocument(contractDoc());
        expect(html()).toContain('<th>tools</th>');
        expect(html()).toContain('none');
        expect(html()).toContain('(0)');
        expect(html()).toContain('gpt-5.2');
    });

    it('drops the envelope section when the contract has no envelope', () => {
        const doc = contractDoc();
        delete (doc.closure as Record<string, unknown>).operating_envelope;
        printContractDocument(doc);
        expect(html()).not.toContain('Operating envelope');
    });

    it('renders envelope terms when there is one', () => {
        printContractDocument(contractDoc());
        expect(html()).toContain('Operating envelope');
        expect(html()).toContain('p95_latency_ms');
        expect(html()).toContain('1200');
    });

    it('survives an empty document without throwing', () => {
        expect(() => printContractDocument({})).not.toThrow();
        expect(opened).toHaveLength(1);
    });

    it('escapes document text rather than letting it become markup', () => {
        printContractDocument({ system: { name: '<script>alert(1)</script>' } });
        expect(html()).not.toContain('<script>alert(1)</script>');
        expect(html()).toContain('&lt;script&gt;');
    });

    it('renders a nested object as JSON, never as [object Object]', () => {
        printContractDocument({
            closure: { operating_envelope: { budget: { max_usd: 50 } } },
        });
        expect(html()).not.toContain('[object Object]');
        expect(html()).toContain('max_usd');
    });

    it('writes nothing when the browser blocks the popup, and lets the page go', () => {
        vi.spyOn(window, 'open').mockReturnValue(null);
        expect(() => printContractDocument(contractDoc())).not.toThrow();
        expect(opened).toHaveLength(0);
        expect(revoked).toEqual(['blob:test/1']);
    });

    it('opens the page at its own address, lets it go once loaded, and never writes markup into a document', () => {
        printContractDocument(contractDoc());
        expect(opened).toHaveLength(1);
        expect(revoked).toEqual(['blob:test/1']);
        expect(opened[0].printed).toBe(1);
    });
});

// ------------------------------------------------------------------ report

const reportDoc = () => ({
    spec: 'brutor.ai-system-assurance-report',
    spec_version: '1.0',
    period_hours: 720,
    generated_at: '2026-08-04T10:00:00Z',
    identity: {
        name: 'Copilot',
        owner: 'RevOps',
        system_kind: 'agent',
        lifecycle_stage: 'active',
        eu_ai_act_risk_tier: 'high',
    },
    verdict: { status: 'assured_with_exceptions', conclusion: 'Held within bounds.', failing_dependencies: [] },
    health: { health_state: 'degraded', health_score: 0.72, reasons: ['cost above baseline'] },
    contract_compliance: {
        envelope: {
            terms: [
                { label: 'p95 latency', status: 'met', detail: '900ms' },
                { label: 'cost per run', status: 'breached' },
            ],
        },
    },
    exceptions: {
        guardrail_blocks: 4,
        policy_denials: 0,
        approval_requests: 2,
        automatic_responses: 1,
    },
    changes: {
        contract_versions_minted: [2, 3],
        attributed_model_changes: 1,
        attributed_dependency_changes: 0,
    },
    not_covered: ['Model internals', 'Vendor sub-processors'],
    non_drifting: {
        events: [
            {
                metric_key: 'tool_call_rate',
                baseline_value: 1.234,
                observed_value: 4.567,
                direction: 'up',
                severity: 'high',
                status: 'active',
            },
        ],
    },
    baselines: {
        metrics: [
            { metric_key: 'latency_ms', median: 800, mad: 40, state: 'ready', sample_count: 900 },
            {
                metric_key: 'tool_mix',
                distribution: { search: 0.6, write: 0.3, other: 0.1 },
                state: 'learning',
                sample_count: 20,
            },
        ],
    },
    recommended_controls: [
        { severity: 'high', control: 'Add a cost cap', subject: 'gpt-5.2', reason: 'spend drift' },
    ],
    assurance_summary: {
        status: { code: 'assured_with_exceptions', label: 'Assured with exceptions' },
        what_we_know: 'Runs stayed inside the envelope apart from cost.',
        what_prevents_full_assurance: ['Cost term breached'],
        recommended_action: 'Set a cap',
        why_it_matters: 'Unbounded spend is an unbounded blast radius.',
        level: { scale: 'Evidence maturity', level: 2, label: 'Measured', means: 'Baselines exist' },
        dimensions: {
            operational_evidence: { status: 'ok', detail: '1200 runs' },
            contract_assurance: { status: 'partial', detail: 'one term breached' },
            independent_evidence: { status: 'missing', detail: 'no external replay' },
        },
    },
});

describe('printAssuranceReport, commits that relied on a delegate\'s verdict', () => {
    const entry = {
        policy_id: 'recommend', action: 'mcp:apps/set_recommendation', dependency_id: 'dep1', outcome_id: 'screening_completed',
        mode: 'enforce', effect: 'deny', consumed: 41, refused_by_reason: { expired: 3 }, held_by_reason: {}, audit_would_refuse_by_reason: {},
        consumed_age_seconds: { count: 41, p50: 120, p95: 840 },
    };
    it('prints the section with the same words as the panel, escaped', () => {
        const r = { ...reportDoc(), consumptions: [{ ...entry, policy_id: 'a<b', audit_would_refuse_by_reason: { 'x<y': 1 } }] };
        printAssuranceReport(r);
        expect(html()).toContain('<h2>Commits that relied on a delegate&#39;s verdict</h2>');
        expect(html()).toContain('the system of record keeps its own version check');
        expect(html()).toContain('41 commits relied on the delegate');
        expect(html()).toContain('median 2 min, 95th percentile 14 min');
        expect(html()).toContain('a&lt;b');
        expect(html()).not.toContain('a<b');
        expect(html()).not.toContain('x<y');
    });
    it('prints a policy deleted since as such', () => {
        printAssuranceReport({ ...reportDoc(), consumptions: [{ ...entry, mode: null, effect: null }] });
        expect(html()).toContain('deleted since');
    });
    it('prints none for a report without the section', () => {
        printAssuranceReport(reportDoc());
        expect(html()).not.toContain('relied on a delegate');
    });
});

describe('printAssuranceReport — extension sections and level caps (1.13)', () => {
    it('prints a report without sections or caps with neither', () => {
        printAssuranceReport(reportDoc());
        expect(html()).not.toContain('limits the level');
        expect(html()).not.toContain('Sample extension check');
    });

    it('prints a section, a placeholder section and the cap with its reason', () => {
        const r = reportDoc() as Record<string, unknown>;
        r.extension_sections = [
            {
                key: 'sample_ext', title: 'Sample extension check', feature: 'f', summary: 'Two of three passed.',
                facts: [{ label: 'Median age', value: 12, unit: 'days' }], body: { available: true },
            },
            { key: 'broken_ext', title: 'Unreachable check', feature: 'f', summary: 'Not produced.', facts: [], body: { available: false } },
        ];
        r.assurance_summary = {
            status: { code: 'assured', label: 'Assured' }, conclusion: 'ok', dimensions: {},
            level: {
                level: 1, label: 'Observed', uncapped_level: 3,
                caps: [{ section: 'sample_ext', title: 'Sample extension check', rule: 'sample_ext/1', max_level: 1, reason: 'One record failed.', applied: true }],
                capped_by: { section: 'sample_ext', title: 'Sample extension check', rule: 'sample_ext/1', max_level: 1, reason: 'One record failed.' },
            },
        };
        printAssuranceReport(r);
        expect(html()).toContain('<h2>Sample extension check</h2>');
        expect(html()).toContain('<th>Median age</th><td>12 days</td>');
        expect(html()).toContain('could not be produced for this report');
        expect(html()).toContain('Capped at level 1 (the evidence earned 3) by Sample extension check: One record failed.');
        expect(html()).toContain('limits the level to 1 (applied): One record failed.');
    });
});

describe('printAssuranceReport', () => {
    it('titles itself a Report without an attestation and a Certificate with one', () => {
        printAssuranceReport(reportDoc());
        expect(html()).toContain('<h1>AI System Assurance Report</h1>');
        expect(html()).not.toContain('<h2>Attestation</h2>');

        opened = [];
        printAssuranceReport(reportDoc(), {
            attestation: { signed: true, report_sha256: 'deadbeef', signature: 'sig', public_key: 'pk' },
        });
        expect(html()).toContain('<h1>AI System Assurance Certificate</h1>');
        expect(html()).toContain('<h2>Attestation</h2>');
        expect(html()).toContain('deadbeef');
    });

    it('discloses an unsigned attestation with its reason instead of hiding it', () => {
        printAssuranceReport(reportDoc(), {
            attestation: { signed: false, unsigned_reason: 'no signing key configured', report_sha256: 'abc' },
        });
        expect(html()).toContain('unsigned');
        expect(html()).toContain('no signing key configured');
    });

    it('reads the verdict back without underscores and colours it', () => {
        printAssuranceReport(reportDoc());
        expect(html()).toContain('assured with exceptions');
        expect(html()).toContain('pill warn');
    });

    it('prints an envelope term the report does not grade as enforced, not graded', () => {
        const r = reportDoc();
        (r.contract_compliance as { envelope: { terms: Record<string, unknown>[] } }).envelope.terms.push(
            { label: 'New runs per credential in a window', status: 'not_graded', detail: 'no worst case is recorded' },
            { label: 'Tasks that complete', status: 'insufficient_evidence' },
        );
        printAssuranceReport(r);
        expect(html()).toContain('<span class="pill mut">enforced, not graded</span>');
        expect(html()).toContain('no worst case is recorded');
        expect(html()).not.toContain('not_graded');
        expect(html()).toContain('<span class="pill mut">insufficient evidence</span>');
        expect(html()).toContain('<span class="pill ok">met</span>');
        expect(html()).toContain('<span class="pill bad">breached</span>');
    });

    it('flags a verdict measured against observed history as conditional', () => {
        const r = reportDoc();
        (r.verdict as Record<string, unknown>).basis = 'observed_history';
        printAssuranceReport(r);
        expect(html()).toContain('conditional — measured against observed history');
    });

    it('does not add the conditional caveat when the basis is the contract', () => {
        printAssuranceReport(reportDoc());
        expect(html()).not.toContain('conditional — measured');
    });

    it('names the health score as an evidence score, not a bare percentage', () => {
        printAssuranceReport(reportDoc());
        expect(html()).toContain('degraded (evidence score 72%)');
        expect(html()).toContain('cost above baseline');
    });

    it('says "no score" rather than implying zero when health was never scored', () => {
        const r = reportDoc();
        delete (r.health as Record<string, unknown>).health_score;
        printAssuranceReport(r);
        expect(html()).toContain('(no score)');
        expect(html()).not.toContain('evidence score 0%');
    });

    it('states plainly when no envelope is under signature', () => {
        const r = reportDoc();
        delete (r.contract_compliance as Record<string, unknown>).envelope;
        printAssuranceReport(r);
        expect(html()).toContain('no operating envelope under signature');
    });

    it('renders each envelope term with its met/breached standing', () => {
        printAssuranceReport(reportDoc());
        expect(html()).toContain('p95 latency');
        expect(html()).toContain('pill ok">met');
        expect(html()).toContain('pill bad">breached');
    });

    it('renders baselines as a median ± MAD, or as a top-3 distribution', () => {
        printAssuranceReport(reportDoc());
        expect(html()).toContain('800 ± 40');
        expect(html()).toContain('search 60%');
        expect(html()).toContain('900 runs');
    });

    it('rounds drift values instead of printing raw floats', () => {
        printAssuranceReport(reportDoc());
        expect(html()).toContain('1.23');
        expect(html()).toContain('4.57');
        expect(html()).toContain('(up)');
    });

    it('labels an unattributed drift finding "unexplained" rather than guessing', () => {
        printAssuranceReport(reportDoc());
        expect(html()).toContain('unexplained');
    });

    it('renders an unmeasured drift value as an em dash, not as zero', () => {
        const r = reportDoc();
        (r.non_drifting as { events: Record<string, unknown>[] }).events[0].observed_value = null;
        printAssuranceReport(r);
        expect(html()).toContain('—');
    });

    it('omits the optional sections when the report has none', () => {
        printAssuranceReport({ identity: { name: 'Bare' }, verdict: { failing_dependencies: [] }, health: {} });
        expect(html()).not.toContain('Learned baselines');
        expect(html()).not.toContain('Drift findings');
        expect(html()).not.toContain('Recommended controls');
        expect(html()).not.toContain('Assurance status');
    });

    it('always states what the report does not cover', () => {
        printAssuranceReport(reportDoc());
        expect(html()).toContain('What this report does not cover');
        expect(html()).toContain('Vendor sub-processors');
        // Even with nothing listed, the heading stands.
        opened = [];
        printAssuranceReport({ identity: {}, verdict: { failing_dependencies: [] }, health: {} });
        expect(html()).toContain('What this report does not cover');
    });

    it('renders the assurance summary with its blockers and maturity level', () => {
        printAssuranceReport(reportDoc());
        expect(html()).toContain('ASSURED WITH EXCEPTIONS');
        expect(html()).toContain('Cost term breached');
        expect(html()).toContain('Evidence maturity');
        expect(html()).toContain('2 — Measured');
        // Dimensions are labelled in words, not by their wire keys.
        expect(html()).toContain('Independent evidence');
        expect(html()).not.toContain('independent_evidence');
    });

    it('falls back to the plain conclusion when the summary has no narrative', () => {
        const r = reportDoc();
        r.assurance_summary = { conclusion: 'Nothing conclusive.' } as never;
        printAssuranceReport(r);
        expect(html()).toContain('Nothing conclusive.');
        expect(html()).not.toContain('What we know');
    });

    it('escapes untrusted report text', () => {
        printAssuranceReport({
            identity: { name: '<img onerror=x>' },
            verdict: { failing_dependencies: [] },
            health: {},
        });
        expect(html()).not.toContain('<img onerror=x>');
        expect(html()).toContain('&lt;img onerror=x&gt;');
    });

    it('survives an empty report and still asks to print', () => {
        expect(() => printAssuranceReport({})).not.toThrow();
        expect(opened[0].printed).toBe(1);
    });
});

// ------------------------------------------------ Composite AI systems

describe('composite AI systems in the printed documents', () => {
    it('prints the dependency section, tested vs assumed, and the failing dependency', async () => {
        const { DEPENDENCY_HEALTH } = await import('../../components/ai-systems/__tests__/fixtures/dependencyHealthPayloads');
        printAssuranceReport({
            identity: { name: 'Brutor Demo System' },
            verdict: { status: 'assured_with_exceptions', conclusion: 'x', failing_dependencies: ['Scoring Service'] },
            signal_basis: 'runs',
            service: null,
            dependency_health: DEPENDENCY_HEALTH,
            not_covered: [],
        });
        expect(html()).toContain('critical dependencies not healthy');
        expect(html()).toContain('<h2>Dependencies</h2>');
        expect(html()).toContain('tested · Degraded');
        expect(html()).toContain('assumed, not tested');
        expect(html()).toContain('caps this system at degraded');
        expect(html()).toContain('Fallback did NOT hold');
        expect(html()).toContain('At the gateway boundary: 20 calls');
        // An external agent is never given a tested status.
        expect(html()).not.toContain('tested · Assumed');
    });

    it('prints a shared service’s basis, served calls and served-call drift', async () => {
        const { SERVICE_FACTS } = await import('../../components/ai-systems/__tests__/fixtures/dependencyHealthPayloads');
        printAssuranceReport({
            identity: { name: 'Scoring Service' },
            verdict: { status: 'assured', conclusion: 'x', failing_dependencies: [] },
            signal_basis: 'segments',
            service: SERVICE_FACTS,
            dependency_health: [],
            baselines: { metrics: [{ metric_key: 'action_count', basis: 'segments', state: 'ready', sample_count: 128, median: 4, mad: 1 }] },
            non_drifting: {
                events: [{ metric_key: 'cost_per_run', basis: 'segments', caller_system_id: 'sys-demo', severity: 'medium', status: 'active' }],
            },
            not_covered: [],
        });
        expect(html()).toContain('Assured from 128 served calls as a shared service');
        expect(html()).toContain('<h2>Served as a shared service</h2>');
        expect(html()).toContain('Actions per served call');
        expect(html()).toContain('128 served calls');
        expect(html()).toContain('Cost per served call');
        expect(html()).toContain('caller sys-demo');
        expect(html()).not.toContain('<h2>Dependencies</h2>');
    });

    it('prints the sealed dependency edges of a contract', async () => {
        const { CLOSURE_DEPENDENCIES } = await import('../../components/ai-systems/__tests__/fixtures/dependencyHealthPayloads');
        printContractDocument({
            system: { name: 'Brutor Demo System' },
            contract: { version: 4 },
            closure: { dependencies: CLOSURE_DEPENDENCIES },
        });
        expect(html()).toContain('<h2>Dependencies</h2>');
        expect(html()).toContain('pinned v2 · abcdef01');
        expect(html()).toContain('follows v2 · 98765432');
        expect(html()).toContain('agent card card-bureau');
    });

    // Report spec 1.6 — the printout carries the same
    // "Composition and dependencies" section as the report view.
    it('prints the Composition and dependencies section', async () => {
        const { COMPOSITION_SECTION } = await import('../../components/ai-systems/__tests__/fixtures/compositionReportSection');
        printAssuranceReport({ ...reportDoc(), composition: COMPOSITION_SECTION });
        const out = html();
        expect(out).toContain('<h2>Composition and dependencies</h2>');
        expect(out).toContain('limited → high via Lending Decision Engine');
        expect(out).toContain('Accepts only listed callers — enforced');
        expect(out).toContain('tested · Degraded (failing on reliability) · caps this system');
        expect(out).toContain('assumed, not tested');
        expect(out).toContain('task states: 12 completed, 2 failed, 1 input required');
        expect(out).toContain('Nordic Credit Bureau AB · supplier information on file (1)');
        expect(out).toContain('<span class="pill warn">gap</span> Group Address Services Ltd · supplier information MISSING');
        expect(out).toContain('Declares Address Validator separable — sealed as');
        expect(out).toContain('Shadow Batch Job — NOT accepted (refused at the gateway) · 2 calls');
        expect(out).toContain('Unaccepted caller: Enforced: Shadow Batch Job is not an accepted caller; 2 calls refused.');
    });

    it('a report without the composition section prints none', () => {
        printAssuranceReport(reportDoc());
        expect(html()).not.toContain('Composition and dependencies');
    });

    it('prints an edge’s supplier in the sealed contract terms', () => {
        printContractDocument({
            system: { name: 'Brutor Demo System' },
            contract: { version: 5 },
            closure: {
                dependencies: [
                    {
                        role: 'external',
                        depends_on_system_id: null,
                        agent_card_id: 'card-bureau',
                        criticality: 'degradable',
                        contributes_to_decision: true,
                        fallback: 'manual',
                        separability_rationale: null,
                        assumptions: {},
                        supplier_legal_entity: 'Nordic Credit Bureau AB',
                    },
                ],
            },
        });
        expect(html()).toContain('Supplier: Nordic Credit Bureau AB');
    });
});

// ------------------------------------------------ Agent releases

describe('agent implementation in print', () => {
    it('the contract prints each member agent’s implementation terms', () => {
        const doc = contractDoc();
        (doc.closure.composition as Record<string, unknown>).agent_identities = [
            { id: 'agent-1', name: 'Screening', implementation_name: 'screening-agent', approved_versions: ['1.5.0', '1.4.*'], require_release: true },
            { id: 'agent-2', name: 'Fraud <x>' },
        ];
        printContractDocument(doc);
        expect(html()).toContain('<h2>Agent implementation</h2>');
        expect(html()).toContain('must declare implementation “screening-agent”');
        expect(html()).toContain('approved releases: 1.4.*, 1.5.0');
        expect(html()).toContain('runs without a declared release are a finding');
        expect(html()).toContain('observe only');
        // Document text is escaped.
        expect(html()).toContain('Fraud &lt;x&gt;');
    });

    it('a contract with no member agents prints no agent implementation section', () => {
        printContractDocument(contractDoc());
        expect(html()).not.toContain('Agent implementation');
    });

    it('the report prints each member agent’s release, trust and approval', async () => {
        const { COMPOSITION_SECTION } = await import('../../components/ai-systems/__tests__/fixtures/compositionReportSection');
        printAssuranceReport({
            ...reportDoc(),
            composition: {
                ...COMPOSITION_SECTION,
                agents: [
                    {
                        id: 'agent-1', name: 'Screening', implementation_name: 'screening-agent',
                        approved_versions: ['1.4.*'], require_release: false,
                        release: { name: 'screening-agent', version: '1.5.0', build: null, trust: 'verified', approved: false, last_seen_at: null },
                    },
                    { id: 'agent-2', name: 'Fraud', implementation_name: null, approved_versions: [], require_release: false, release: null },
                ],
                agent_findings: [
                    { code: 'agent.unapproved_release', severity: 'high', agent_id: 'agent-1', agent_name: 'Screening', message: 'Screening ran release screening-agent@1.5.0 (verified), which is not approved.' },
                ],
            },
        });
        expect(html()).toContain('Member agents and their releases');
        expect(html()).toContain('Screening — screening-agent@1.5.0 · verified · not approved');
        expect(html()).toContain('Fraud — no release declared');
        expect(html()).toContain('Unapproved release: Screening ran release');
    });

    it('a section that names no agents prints no agent releases', async () => {
        const { COMPOSITION_SECTION } = await import('../../components/ai-systems/__tests__/fixtures/compositionReportSection');
        printAssuranceReport({ ...reportDoc(), composition: COMPOSITION_SECTION });
        expect(html()).not.toContain('Member agents and their releases');
    });
});

describe('excluded from judgement in print', () => {
    // Report spec 1.8 — the printed report carries the same exclusions
    // section as the panel: every window with who / why / runs excluded /
    // record, the epochs, and the coverage statement of the excluded period.
    it('prints the excluded-from-judgement section and the coverage statement', () => {
        printAssuranceReport({
            ...reportDoc(),
            non_drifting: {
                events: [
                    { metric_key: 'action_count', severity: 'high', status: 'resolved', resolution_kind: 'accepted_change' },
                ],
            },
            baselines: { metrics: [{ metric_key: 'action_count', basis: 'runs', median: 3, state: 'learning', sample_count: 12 }] },
            judgement_exclusions: {
                incident_windows: [
                    {
                        id: 'iw-1', ai_system_id: 'sys-1', ai_system_name: 'Loan <pre>', tenant_wide: false,
                        starts_at: '2026-09-27T21:00:00Z', ends_at: '2026-09-28T06:40:00Z',
                        cause_category: 'provider_outage', reason: 'credits <ran> out',
                        declared_by: 'alice', record_id: 'rec-9', runs_excluded: 14,
                    },
                ],
                baseline_epochs: [
                    {
                        id: 'ep-1', ai_system_id: 'sys-1', metric_key: 'action_count', basis: 'runs',
                        caller_system_id: 'all', starts_at: '2026-09-26T06:06:00Z', kind: 'accepted_change',
                        declared_by: 'bob', reason: 'retune', record_id: null,
                    },
                ],
                excluded_hours: 9.67,
                excluded_runs: 14,
                excluded_approval_requests: 250,
            },
            coverage: {
                excluded_period: {
                    incident_windows: 1, excluded_hours: 9.67, excluded_runs: 14,
                    statement: 'that period is unmeasured, not passed.',
                },
            },
        });
        const out = html();
        expect(out).toContain('<h2>Excluded from judgement</h2>');
        expect(out).toContain('that period is unmeasured, not passed.');
        expect(out).toContain('Provider outage · Loan &lt;pre&gt;');
        expect(out).toContain('credits &lt;ran&gt; out');
        expect(out).toContain('by alice');
        expect(out).toContain('<td>14</td>');
        expect(out).toContain('sealed record rec-9');
        expect(out).toContain('250 approval request(s) raised inside the windows: recorded, not judged by the oversight rate.');
        expect(out).toContain('accepted change by bob');
        // The baseline row carries its epoch; the closed finding its kind.
        expect(out).toMatch(/learning<\/span> 12 runs<br>re-learning since .+ — accepted change by bob/);
        expect(out).toContain('resolved — accepted change');
    });

    it('a report without the exclusions section prints none', () => {
        printAssuranceReport(reportDoc());
        expect(html()).not.toContain('Excluded from judgement');
    });

    // The bug class: the printable formats a value differently from the
    // screen it prints. Baselines once printed as raw floats
    // ("0.022198625 ± 0.002228000000000001") while the tab read "$0.0222 ± $0.0022".
    it('writes a baseline the way the Assurance tab does', () => {
        const metrics = [
            { metric_key: 'cost_per_run', state: 'ready', sample_count: 2394, median: 0.022198625, mad: 0.002228000000000001, p90: 0.0262 },
            { metric_key: 'duration_ms', state: 'ready', sample_count: 2394, median: 9904.5, mad: 3498.500000000001, p90: 13602 },
            { metric_key: 'model_mix', state: 'ready', sample_count: 2394, median: null, mad: null, p90: null, distribution: { 'gpt-5.2': 0.6667, 'gpt-5.5': 0.3333 } },
            { metric_key: 'tool_error_rate', state: 'learning', sample_count: 3, median: null, mad: null, p90: null, distribution: null },
        ];
        printAssuranceReport({ ...reportDoc(), baselines: { ready: 3, learning: 1, metrics } });
        const out = html();
        for (const m of metrics) {
            const expected = m.distribution ? distributionSummary(m.distribution) : baselineValue(m);
            expect(out).toContain(`<td>${expected} <span class="pill`);
        }
        expect(out).toContain('$0.0222 ± $0.0022, p90 $0.0262');
        expect(out).toContain('9904.5 ± 3498.5, p90 13602');
        // No number on the page carries more than four decimals.
        const baselinesHtml = out.slice(out.indexOf('<h2>Learned baselines</h2>'), out.indexOf('<h2>Exceptions in the period</h2>'));
        expect(baselinesHtml).not.toMatch(/\d\.\d{5,}/);
    });
});

describe('printAssuranceReport: the identity assurance section', () => {
    const SECTION = {
        effective: { mode: 'enforce', min_assurance: 'bound_key', allow_user_keys: false, allowed_issuers: null, max_token_lifetime_s: 3600, max_key_ttl_days: 90 },
        sources: { min_assurance: { kind: 'lifecycle', group_id: 'sys-1', group_name: 'Loan Pre-screening', stage: 'active', lowered_by_tenant_setting: true } },
        calls_by_level: { key: 0, bound_key: 90, workload: 10, workload_pop: 0, outside_ladder: 2 },
        network_attributed_share: 0.9,
        exceptions: [
            {
                id: 'gx-1', ai_system_id: 'sys-1', requirement: 'workload_identity_enforced', granted_level: 'bound_key',
                justification: 'The appliance gets <workload> identity in March.', granted_by: 'ops', granted_at: '2026-11-01T00:00:00Z',
                expires_at: '2027-01-01T00:00:00Z', active: true, revoked_at: null, revoked_by: null,
            },
        ],
        network_bound_keys_in_production: { min_ipv4_prefix_length: 28, min_ipv6_prefix_length: 64, enabled_at: '2026-11-01T00:00:00Z', enabled_by: 'admin' },
    };

    it('prints the level and its source, calls by level, the share, the exceptions, the setting and the statement', () => {
        printAssuranceReport({ ...reportDoc(), identity_assurance: SECTION });
        const out = html();
        expect(out).toContain('<h2>Identity assurance</h2>');
        expect(out).toContain('Bound key');
        expect(out).toContain('network-bound keys accepted (tenant setting)');
        expect(out).toMatch(/Bound key \(network-attributed\)<\/td><td>90</);
        expect(out).toContain('90% of the calls on the ladder were network-attributed (bound_key).');
        expect(out).toContain('granted by ops');
        expect(out).toContain('On, turned on by admin');
        expect(out).toContain('/28');
        expect(out).toContain(
            'Traffic at bound_key is attributed by network and key, not by workload: any process inside the allowed ranges holding a copy of the key is counted as this AI System.',
        );
    });

    it('escapes what the section carries', () => {
        printAssuranceReport({ ...reportDoc(), identity_assurance: SECTION });
        expect(html()).toContain('&lt;workload&gt;');
        expect(html()).not.toContain('<workload>');
    });

    it('says when no exception or setting applied', () => {
        printAssuranceReport({ ...reportDoc(), identity_assurance: { calls_by_level: { workload: 4 }, network_attributed_share: 0 } });
        expect(html()).toContain('No gate exception was in force during the period.');
        expect(html()).toContain('Off during the period.');
    });

    it('a report without the section prints none', () => {
        printAssuranceReport(reportDoc());
        expect(html()).not.toContain('Identity assurance');
    });
});


describe('the identity assurance section, printed', () => {
    const hostile = '<script>alert(1)</script>';
    const section = identityAssuranceSectionOf({
        identity_assurance: {
            effective: DEVELOPMENT_DEFAULT,
            statement: 's',
            findings: {
                by_finding: { 'identity.concurrent_networks': { raised: 1, open: 1, resolved: {} } },
                open: [{ inbox_item_id: 'i', finding: 'identity.concurrent_networks', credential_ref: `api_key:${hostile}`, severity: 'critical', last_seen_at: null, guarded_key: true }],
            },
            networks: { calls_by_class: { cloud: 2 }, distinct_source_networks: 1, top_cloud_labels: [{ label: `"onmouseover="x`, calls: 2 }], runs_source_network_count: { p50: null, max: null }, classification: null, classification_error: 'down' },
            network_findings_guardrail: { applies: true, statement: 'Network findings run for every network-bound key of this system in production and cannot be switched off.' },
            external_findings: { by_source: { [`external:${hostile}`]: { raised: 1, open: 0, affects_health: true, max_severity: 'critical', capped: 0 } }, statement: 'Reported by external sources and not verified by Brutor; they never change enforcement.' },
        },
    });

    it('escapes every value: partners\u2019 names, labels and references never become markup', () => {
        const html = identityAssuranceHtml(section!);
        expect(html).not.toContain('<script>');
        expect(html).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
        expect(html).not.toContain('"onmouseover="');
        expect(html).toContain('&quot;onmouseover=&quot;x');
        expect(html).toContain('Concurrent networks');
        expect(html).toContain('always on');
        expect(html).toContain('cannot be switched off');
        expect(html).toContain('not known (down)');
        expect(html).toContain('affects health');
        expect(html).toContain('not verified by Brutor');
    });

    it('esc escapes what could open markup or end an attribute', () => {
        expect(esc(`<a href='x' title="y">&`)).toBe('&lt;a href=&#39;x&#39; title=&quot;y&quot;&gt;&amp;');
    });
});

// ------------------------------------------------- delegate outcome basis

describe('printAssuranceReport: delegate outcome basis and edge figures', () => {
    const report = (over: Record<string, unknown> = {}) => ({
        spec: 'brutor.ai-system-assurance-report',
        spec_version: '1.14',
        generated_at: '2026-11-23T10:00:00Z',
        tenant_id: 'acme',
        system: { id: 'sys-1', name: 'Fraud Screener' },
        period: { hours: 168 },
        not_covered: [],
        ...over,
    });
    const BLOCK = {
        title: 'Delegate outcomes missing a required basis',
        statement: 'Brutor records and judges what the delegate asserts; it does not check the system of record.',
        segments_judged: 412,
        requiring_basis: 400,
        by_conformance: { none: 12, ok: 390, capped: 4, missing: 5, invalid: 1 },
        deviations: 6,
        key_unavailable: 0,
        by_outcome: [{ outcome_id: 'screening_completed.clear', ok: 300, capped: 3, missing: 4, invalid: 1 }],
        health_dimension: { enabled: true, measured_segments: 400, deviation_share: 0.015, score: 0.5 },
        inbox_findings: { open: 2, raised_in_period: 3 },
    };

    it('prints the section with its figures and the scope sentence', () => {
        printAssuranceReport(report({ delegate_outcome_basis: BLOCK }));
        expect(html()).toContain('Delegate outcomes missing a required basis');
        expect(html()).toContain('390 Basis ok');
        expect(html()).toContain('screening_completed.clear');
        expect(html()).toContain('does not check the system of record');
    });

    it('prints no section when the report has none', () => {
        printAssuranceReport(report());
        expect(html()).not.toContain('Delegate outcomes missing a required basis');
    });

    it('escapes every document text', () => {
        printAssuranceReport(
            report({
                delegate_outcome_basis: {
                    ...BLOCK,
                    title: '<script>alert(1)</script>',
                    statement: '<img src=x onerror=alert(2)>',
                    by_outcome: [{ outcome_id: '<b>x</b>', ok: 1, capped: 0, missing: 0, invalid: 0 }],
                },
            }),
        );
        expect(html()).not.toContain('<script>alert(1)');
        expect(html()).not.toContain('<img src=x');
        expect(html()).not.toContain('<b>x</b>');
        expect(html()).toContain('&lt;script&gt;');
    });
});
