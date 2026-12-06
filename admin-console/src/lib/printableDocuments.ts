/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Print-friendly renderings of the two canonical assurance documents: the AI System Contract and the Assurance Report / Certificate.
 *
 * "PDF export" is deliberately the browser's print-to-PDF over a clean,
 * self-contained HTML rendering rather than a server-side PDF pipeline:
 * the JSON download remains the **canonical, verifiable** artifact (it is
 * what the schema validates and what the signature covers); the PDF is the
 * human-readable presentation of exactly the same document. Rendering it
 * client-side from the fetched document keeps the two views incapable of
 * disagreeing.
 */

import { pageNonce } from './pageNonce';
import {
    acceptedCallersText,
    closureDependencyContract,
    findingLabel,
    separabilityDeclarationText,
    sortFindings,
} from './composition';
import {
    readCompositionSection,
    reportAgentReleaseText,
    reportCallerText,
    reportEdgeContract,
    reportEdgeStatus,
    reportEdgeTarget,
    reportEdgeTerms,
    reportRoleText,
    reportTierText,
    supplierInformationOk,
    supplierInformationText,
} from './compositionReport';
import { CONSUMPTIONS_STATEMENT, CONSUMPTIONS_TITLE, consumptionLines, readConsumptions } from './consumptions';
import {
    REPORT_CALL_CLASSES,
    callsByLevelRows,
    identityFindingLabel,
    identityAssuranceSectionOf,
    identityAssuranceText,
    reportClassificationText,
    reportFindingRows,
    type IdentityAssuranceSection,
} from './identityPolicy';
import { factText, readExtensionSections, readLevelCaps } from './extensionSections';
import {
    type ClosureDependency,
    DEPENDENCY_HEALTH_LABELS,
    type DependencyHealthEntry,
    SIGNAL_BASIS_LABELS,
    type ServiceFacts,
    type SignalBasis,
    driftMetricLabel,
    envelopeTermStatusLabel,
} from './aiSystemTypes';
import {
    assumptionRows,
    boundaryText,
    failingText,
    fallbackCheckText,
    signalBasisSentence,
} from './dependencyHealth';
import { agentFindingLabel, declarationOf, declarationTerms } from './agentRelease';
import { getString } from './narrow';
import { BASIS_CONFORMANCES, BASIS_CONFORMANCE_LABELS, edgeBasisText, readDelegateOutcomeBasis, readEdgeBasis } from './runOutcomes';
import {
    epochInForce,
    epochText,
    excludedHoldsText,
    incidentCauseLabel,
    readExcludedPeriod,
    readJudgementExclusions,
    sealText,
    windowDeclaredText,
    windowRangeText,
    windowScopeText,
} from './driftResolution';
import { RESOLUTION_KIND_LABELS, type ResolutionKind } from './driftResolutionTypes';
import { baselineValue, distributionSummary } from './baselineFormat';

const STYLE = `
  @page { margin: 20mm 16mm; }
  * { box-sizing: border-box; }
  body { font-family: 'Inter', -apple-system, 'Helvetica Neue', sans-serif;
         color: #0F172A; line-height: 1.5; font-size: 10.5pt; margin: 0; }
  h1 { font-size: 17pt; margin: 0 0 2px; }
  h2 { font-size: 12pt; color: #0e8ab8; margin: 18px 0 6px;
       border-bottom: 1px solid #e2e8f0; padding-bottom: 3px; }
  .sub { color: #64748b; font-size: 9pt; margin-bottom: 14px; }
  table { border-collapse: collapse; width: 100%; font-size: 9.5pt; }
  th, td { text-align: left; padding: 4px 8px; border-bottom: 1px solid #f1f5f9;
           vertical-align: top; }
  th { color: #64748b; font-weight: 600; white-space: nowrap; }
  .mono { font-family: 'JetBrains Mono', ui-monospace, Menlo, monospace;
          font-size: 8.5pt; word-break: break-all; }
  .pill { display: inline-block; padding: 1px 8px; border-radius: 9px;
          font-size: 8.5pt; font-weight: 600; }
  .ok   { background: #dcfce7; color: #166534; }
  .warn { background: #fef3c7; color: #92400e; }
  .bad  { background: #fee2e2; color: #991b1b; }
  .mut  { background: #f1f5f9; color: #475569; }
  ul { margin: 4px 0; padding-left: 18px; }
  li { margin: 2px 0; }
  .footer { margin-top: 22px; padding-top: 8px; border-top: 1px solid #e2e8f0;
            color: #94a3b8; font-size: 8pt; }
`;

/**
 * Every value reaching this file is untyped document JSON, so a nested
 * object would otherwise print as `[object Object]` — a report cell that
 * discloses nothing while looking like it disclosed something. Objects go
 * through JSON instead.
 *
 * `str` is the plain rendering (window titles, values that are escaped
 * later); `esc` is the same rendering HTML-escaped, and is what every value
 * interpolated into markup must go through.
 */
function str(v: unknown): string {
    if (v === null || v === undefined) return '';
    if (typeof v === 'string') return v;
    if (typeof v === 'number' || typeof v === 'boolean' || typeof v === 'bigint') {
        return String(v);
    }
    return JSON.stringify(v) ?? '';
}

function numOrNull(v: unknown): number | null {
    return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

/** Text as HTML: every character that could open markup or end an attribute, escaped. */
export function esc(v: unknown): string {
    return str(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/**
 * The report's identity assurance section as printed: the same sentences as
 * the report view. Every value is escaped: partners' source names, cloud
 * labels and credential references are data, never markup.
 */
export function identityAssuranceHtml(section: IdentityAssuranceSection): string {
    const text = identityAssuranceText(section);
    const parts: string[] = [
        `<h2>Identity assurance</h2>
         <p>Minimum credential level: <strong>${esc(text.level)}</strong>${text.levelSource ? ` (${esc(text.levelSource)})` : ''}.</p>
         <table><tr><th>Level</th><th>Calls</th></tr>${callsByLevelRows(section.calls_by_level)
             .map((row) => `<tr><td>${esc(row.label)}</td><td>${esc(row.calls)}</td></tr>`)
             .join('')}</table>
         <p>${esc(text.share)}</p>
         ${text.exceptions.length ? `<ul>${text.exceptions.map((line) => `<li>${esc(line)}</li>`).join('')}</ul>` : `<p>${esc(text.noExceptions)}</p>`}
         <p>${esc(text.setting)}</p>
         <p><strong>${esc(section.statement)}</strong></p>`,
    ];
    if (section.findings) {
        parts.push(
            `<h3>Identity findings</h3><table><tr><th>Finding</th><th>Raised</th><th>Open</th><th>True positive</th><th>False positive</th><th>Expected</th><th>Fixed</th></tr>${reportFindingRows(section.findings)
                .map(
                    ({ label, counts }) =>
                        `<tr><td>${esc(label)}</td><td>${esc(counts.raised)}</td><td>${esc(counts.open)}</td><td>${esc(counts.resolved.true_positive)}</td><td>${esc(counts.resolved.false_positive)}</td><td>${esc(counts.resolved.expected)}</td><td>${esc(counts.resolved.fixed)}</td></tr>`,
                )
                .join('')}</table>`,
        );
        if (section.findings.open.length) {
            parts.push(
                `<ul>${section.findings.open
                    .map(
                        (item) =>
                            `<li>${esc(item.severity)}: ${esc(identityFindingLabel(item.finding))}${item.credential_ref ? ` ${esc(item.credential_ref)}` : ''}${item.guarded_key ? ' (network finding on a network-bound production key, always on)' : ''}</li>`,
                    )
                    .join('')}</ul>`,
            );
        }
    }
    if (section.network_findings_guardrail?.applies) parts.push(`<p><strong>${esc(section.network_findings_guardrail.statement)}</strong></p>`);
    const networks = section.networks;
    if (networks) {
        parts.push(
            `<h3>Networks</h3><p>Calls by network class: ${REPORT_CALL_CLASSES.map((cls) => `${esc(cls === 'unknown' ? 'no client address' : cls)}: ${esc(networks.calls_by_class[cls])}`).join(' · ')}.</p>
             <p>${esc(networks.distinct_source_networks)} distinct source networks${networks.runs_source_network_count.max !== null ? `; networks per run: median ${esc(networks.runs_source_network_count.p50 ?? 0)}, at most ${esc(networks.runs_source_network_count.max)}` : ''}.</p>
             ${networks.top_cloud_labels.length ? `<p>Cloud labels: ${networks.top_cloud_labels.map((l) => `${esc(l.label)} (${esc(l.calls)})`).join(', ')}.</p>` : ''}
             <p>${esc(reportClassificationText(networks))}</p>`,
        );
    }
    const external = section.external_findings;
    if (external) {
        const sources = Object.entries(external.by_source);
        parts.push(
            `<h3>Partner findings</h3>${sources.length
                ? `<ul>${sources
                      .map(
                          ([source, c]) =>
                              `<li>${esc(source)}: ${esc(c.raised)} raised, ${esc(c.open)} open, ${esc(c.capped)} capped to ${esc(c.max_severity ?? 'its maximum')}; ${c.affects_health ? 'affects health' : 'does not affect health'}.</li>`,
                      )
                      .join('')}</ul>`
                : '<p>No partner reported a finding about this system in the period.</p>'}<p><strong>${esc(external.statement)}</strong></p>`,
        );
    }
    return parts.join('\n');
}

/**
 * The printable page of a document, opened in a new window for the print
 * dialog. It is a document of its own (a `blob:` address of this origin, so
 * under the console's Content-Security-Policy): its one style element carries
 * the page's nonce, and it has no script. Nothing is written into another
 * document as markup, which Trusted Types would refuse.
 */
export function printablePage(title: string, body: string, nonce: string): string {
    return (
        `<!doctype html><html><head><meta charset="utf-8"><title>${esc(title)}</title>` +
        `<style nonce="${esc(nonce)}">${STYLE}</style></head><body>${body}` +
        `<div class="footer">Generated by Brutor · ${esc(new Date().toISOString())} · ` +
        `The canonical, schema-validated artifact is the JSON export; this page renders the same document for reading.</div>` +
        `</body></html>`
    );
}

function open(title: string, body: string): void {
    const address = URL.createObjectURL(new Blob([printablePage(title, body, pageNonce())], { type: 'text/html' }));
    const w = window.open(address, '_blank');
    if (!w) {
        URL.revokeObjectURL(address);
        return;
    }
    w.addEventListener('load', () => {
        URL.revokeObjectURL(address);
        // Give the new document a tick to lay out before the print dialog.
        w.setTimeout(() => w.print(), 250);
    });
}

/**
 * Label/value rows. Values are already-escaped HTML fragments (callers pass
 * `esc(...)` or a pill span), hence `string` rather than `unknown` — an
 * unescaped value must never reach this function.
 */
function rows(pairs: Array<[string, string]>): string {
    return pairs
        .filter(([, v]) => v !== undefined && v !== null && v !== '')
        .map(([k, v]) => `<tr><th>${esc(k)}</th><td>${v}</td></tr>`)
        .join('');
}

type Dict = Record<string, unknown>;

export function printContractDocument(doc: Dict): void {
    const system = (doc.system ?? {}) as Dict;
    const contract = (doc.contract ?? {}) as Dict;
    const closure = (doc.closure ?? {}) as Dict;
    const composition = (closure.composition ?? {}) as Dict;
    const envelope = closure.operating_envelope as Dict | undefined;

    const compositionList = Object.entries(composition)
        .map(([section, items]) => {
            const arr = Array.isArray(items) ? items : [];
            const names = arr
                .map((i) =>
                    typeof i === 'object' && i !== null
                        ? esc((i as Dict).name ?? (i as Dict).id)
                        : esc(i)
                )
                .join(', ');
            return `<tr><th>${esc(section)}</th><td>${names || '<span class="mut pill">none</span>'} (${arr.length})</td></tr>`;
        })
        .join('');

    // Dependency edges as sealed terms (conditional key).
    const dependencyRows = ((closure.dependencies ?? []) as ClosureDependency[])
        .map((d) => {
            const target = d.depends_on_system_id ?? `agent card ${str(d.agent_card_id)}`;
            const terms = [
                `${d.role.replace('_', ' ')}, ${d.criticality}`,
                d.contributes_to_decision ? 'contributes to decisions' : 'separable',
                closureDependencyContract(d),
            ].join(' · ');
            return `<tr><th class="mono">${esc(target)}</th><td>${esc(terms)}${
                d.fallback ? `<br>Fallback: ${esc(d.fallback)}` : ''}${
                d.separability_rationale ? `<br>Separability: ${esc(d.separability_rationale)}` : ''}${
                d.supplier_legal_entity ? `<br>Supplier: ${esc(d.supplier_legal_entity)}` : ''}</td></tr>`;
        })
        .join('');

    // Each member agent's implementation terms (the same
    // words the contract view uses).
    const agentRows = (Array.isArray(composition.agent_identities) ? composition.agent_identities : [])
        .map((a: unknown) => {
            const terms = declarationTerms(declarationOf(a));
            const who = getString(a, 'name') ?? getString(a, 'id') ?? 'agent';
            return `<tr><th>${esc(who)}</th><td>${
                terms.length ? terms.map((t) => esc(t)).join('<br>') : '<span class="mut pill">observe only</span>'
            }</td></tr>`;
        })
        .join('');

    const envelopeRows = envelope
        ? Object.entries(envelope)
              .map(
                  ([term, bound]) =>
                      `<tr><th class="mono">${esc(term)}</th><td>${esc(bound)}</td></tr>`
              )
              .join('')
        : '';

    open(
        `AI System Contract — ${str(system.name)} v${str(contract.version)}`,
        `<h1>AI System Contract</h1>
         <div class="sub">${esc(doc.spec)} · spec ${esc(doc.spec_version)} · generated ${esc(doc.generated_at)}</div>
         <h2>System</h2>
         <table>${rows([
             ['Name', esc(system.name)],
             ['System id', `<span class="mono">${esc(system.id)}</span>`],
             ['Kind', esc(system.system_kind)],
             ['Tenant', esc(doc.tenant_id)],
         ])}</table>
         <h2>Contract</h2>
         <table>${rows([
             ['Version', `v${esc(contract.version)}`],
             ['Status', `<span class="pill ${contract.status === 'active' ? 'ok' : 'mut'}">${esc(contract.status)}</span>`],
             ['Hash', `<span class="mono">${esc(contract.hash)}</span>`],
             ['Hash algorithm', esc(contract.hash_algorithm)],
             ['Created', `${esc(contract.created_at)} by ${esc(contract.created_by)}`],
             ['Approved', contract.approved_by
                 ? `${esc(contract.approved_at)} by ${esc(contract.approved_by)}${contract.self_approved === true ? ' <span class="pill mut">self-approved: no second person</span>' : ''}`
                 : ''],
             ['Promoted', esc(contract.promoted_at)],
         ])}</table>
         <h2>Authorization closure</h2>
         <table>${rows([
             ['Autonomy level', esc(closure.autonomy_level)],
             ['Risk tier', esc(((closure.ai_system ?? {}) as Dict).eu_ai_act_risk_tier)],
             ['Intended use', esc(((closure.ai_system ?? {}) as Dict).intended_use)],
         ])}${compositionList}</table>
         ${agentRows ? `<h2>Agent implementation</h2><table>${agentRows}</table>` : ''}
         ${dependencyRows ? `<h2>Dependencies</h2><table>${dependencyRows}</table>` : ''}
         ${envelope ? `<h2>Operating envelope — what it should achieve</h2><table>${envelopeRows}</table>` : ''}`
    );
}

/** A report row's `resolution_kind` when it is one the UI knows. */
function resolutionOf(v: unknown): ResolutionKind | null {
    return typeof v === 'string' && v in RESOLUTION_KIND_LABELS ? (v as ResolutionKind) : null;
}

export function printAssuranceReport(report: Dict, opts?: { attestation?: Dict }): void {
    const identity = (report.identity ?? {}) as Dict;
    const verdict = (report.verdict ?? {}) as Dict;
    const compliance = (report.contract_compliance ?? {}) as Dict;
    const envelope = compliance.envelope as Dict | undefined;
    const exceptions = (report.exceptions ?? {}) as Dict;
    const changes = (report.changes ?? {}) as Dict;
    const health = (report.health ?? {}) as Dict;
    const notCovered = (report.not_covered ?? []) as string[];
    const summary = report.assurance_summary as Dict | undefined;
    const driftEvents = ((report.non_drifting as Dict | undefined)?.events ?? []) as Dict[];
    const baselines = report.baselines as Dict | undefined;
    const recommendations = (report.recommended_controls ?? []) as Dict[];
    const attestation = opts?.attestation;
    // Shared-service evidence and dependency health.
    const service = (report.service ?? null) as ServiceFacts | null;
    const dependencyHealth = (report.dependency_health ?? []) as DependencyHealthEntry[];
    // Every verdict names its failing dependencies (none: an empty list).
    const failingDependencies = report.verdict ? (verdict.failing_dependencies as string[]) : [];
    const basisSentence = signalBasisSentence(
        report.signal_basis as SignalBasis | undefined,
        service?.served_calls,
    );
    const basisOf = (v: unknown): SignalBasis | undefined =>
        v === 'segments' || v === 'runs' ? v : undefined;
    const dependencyRows = dependencyHealth
        .map((d) => {
            const assumed = d.basis === 'assumed';
            const cls = assumed ? 'mut' : d.status === 'healthy' ? 'ok' : d.status === 'degraded' ? 'bad' : 'mut';
            const status = assumed ? 'assumed, not tested' : `tested · ${DEPENDENCY_HEALTH_LABELS[d.status] ?? d.status}`;
            const lines = [
                failingText(d),
                d.caps_root ? 'caps this system at degraded' : null,
                d.note,
                d.fallback_check ? fallbackCheckText(d.fallback_check) : null,
                d.boundary ? `At the gateway boundary: ${boundaryText(d.boundary)}` : null,
                assumed && assumptionRows(d.assumptions).length
                    ? `Assumptions: ${assumptionRows(d.assumptions).map(([k, v]) => `${k} ${v}`).join('; ')}`
                    : null,
            ].filter(Boolean);
            return `<tr><th>${esc(d.name ?? d.system_id ?? d.edge_id)}</th>
                <td>${esc(d.role.replace('_', ' '))}, ${esc(d.criticality)}</td>
                <td><span class="pill ${cls}">${esc(status)}</span>${lines.map((l) => `<br>${esc(l)}`).join('')}</td></tr>`;
        })
        .join('');

    // "Composition and dependencies": a report without the section
    // prints none.
    // "Commits that relied on a delegate's verdict": a report without the section prints none.
    const consumptions = readConsumptions(report);
    const consumptionsHtml = consumptions
        ? `<h2>${esc(CONSUMPTIONS_TITLE)}</h2>
         <p>${esc(CONSUMPTIONS_STATEMENT)}</p>
         <table><tr><th>Policy</th><th>Outcome</th><th>Period</th></tr>${consumptions
             .map(
                 (e) => `<tr><th>${esc(e.policyId)}${e.mode ? ` <span class="pill mut">${esc(e.mode)}</span>` : ' <span class="pill warn">deleted since</span>'}</th>
                 <td>${esc(e.outcomeId ?? '')}${e.action ? `<br><span class="mono">${esc(e.action)}</span>` : ''}</td>
                 <td>${consumptionLines(e).map((l) => esc(l)).join('<br>')}</td></tr>`,
             )
             .join('')}</table>`
        : '';
    const identityAssurance = identityAssuranceSectionOf(report);
    const identityHtml = identityAssurance ? identityAssuranceHtml(identityAssurance) : '';
    // "Delegate outcomes missing a required basis" (spec 1.14): counts only,
    // every text escaped; a report without the section prints none.
    const delegateBasis = readDelegateOutcomeBasis(report);
    const delegateBasisHtml = delegateBasis
        ? `<h2>${esc(delegateBasis.title)}</h2>
         ${delegateBasis.statement ? `<p>${esc(delegateBasis.statement)}</p>` : ''}
         <table>${rows([
             ['Judged', esc(delegateBasis.segmentsJudged)],
             ['Asking for a basis', esc(delegateBasis.requiringBasis)],
             ['Verdicts', esc(BASIS_CONFORMANCES.filter((c) => delegateBasis.byConformance[c] > 0).map((c) => `${delegateBasis.byConformance[c]} ${BASIS_CONFORMANCE_LABELS[c]}`).join(' · ') || 'none')],
             ['Deviations', esc(delegateBasis.deviations)],
             ['Gateway key faults', esc(delegateBasis.keyUnavailable)],
             ['Counted in health', delegateBasis.health.enabled ? `yes${delegateBasis.health.score === null ? ', not scored' : ', ' + esc(Math.round(delegateBasis.health.score * 100)) + '%'}` : 'no'],
             ['Findings', `${esc(delegateBasis.inbox.open)} open · ${esc(delegateBasis.inbox.raisedInPeriod)} raised in the period`],
         ])}</table>
         ${delegateBasis.byOutcome.length
             ? `<ul>${delegateBasis.byOutcome
                   .map((o) => `<li><span class="mono">${esc(o.outcomeId)}</span>: ${esc(`${o.ok} ok · ${o.capped} capped · ${o.missing} missing · ${o.invalid} invalid`)}</li>`)
                   .join('')}</ul>`
             : ''}`
        : '';
    const composition = readCompositionSection(report);
    const compositionHtml = composition
        ? `<h2>${esc(composition.title || 'Composition and dependencies')}</h2>
         <table>${rows([
             ['Role', esc(reportRoleText(composition.role))],
             ['Risk tier', esc(reportTierText(composition))],
             ['Callers', esc(acceptedCallersText(composition.enforce_accepted_callers))],
         ])}</table>
         ${composition.edges.length
             ? `<table><tr><th>Dependency</th><th>Status</th><th>Contract</th><th>Supplier</th></tr>${composition.edges
                   .map((e) => {
                       const ok = supplierInformationOk(e.supplier_information);
                       return `<tr><td><strong>${esc(reportEdgeTarget(e))}</strong><br>${esc(reportEdgeTerms(e))}${
                           readEdgeBasis(e.outcome_basis) ? `<br>${esc(edgeBasisText(readEdgeBasis(e.outcome_basis)))}` : ''}${
                           e.separability?.rationale ? `<br>Separability: ${esc(e.separability.rationale)}` : ''}</td>
                           <td>${esc(reportEdgeStatus(e))}${e.boundary ? `<br>At the boundary: ${esc(boundaryText(e.boundary))}` : ''}</td>
                           <td>${esc(reportEdgeContract(e))}</td>
                           <td>${ok ? '' : '<span class="pill warn">gap</span> '}${esc(supplierInformationText(e.supplier_legal_entity, e.supplier_information))}</td></tr>`;
                   })
                   .join('')}</table>`
             : '<p>No dependencies declared.</p>'}
         ${composition.agents && composition.agents.length
             ? `<p><strong>Member agents and their releases</strong></p><ul>${composition.agents
                   .map((a) => `<li>${esc(a.name ?? a.id)} — ${esc(reportAgentReleaseText(a))}</li>`)
                   .join('')}</ul>${(composition.agent_findings ?? []).length
                   ? `<ul>${(composition.agent_findings ?? [])
                         .map((f) => `<li>${esc(agentFindingLabel(f.code))}: ${esc(f.message ?? f.agent_name ?? f.agent_id)}</li>`)
                         .join('')}</ul>`
                   : ''}`
             : ''}
         ${composition.separability_declarations.length
             ? `<p><strong>Separability declarations</strong></p><ul>${composition.separability_declarations
                   .map((d) => `<li>${esc(separabilityDeclarationText(d))} — ${d.sealed && d.record_id ? `sealed as <span class="mono">${esc(d.record_id)}</span>` : '<span class="pill warn">not sealed</span>'}</li>`)
                   .join('')}</ul>`
             : ''}
         ${composition.callers.length
             ? `<p><strong>Callers</strong></p><ul>${composition.callers
                   .map((c) => `<li>${esc(reportCallerText(c, composition.enforce_accepted_callers))}</li>`)
                   .join('')}</ul>`
             : ''}
         <p><strong>Open composition findings</strong></p>${
             composition.findings.length
                 ? `<ul>${sortFindings(composition.findings)
                       .map((f) => `<li>${esc(findingLabel(f.code))}: ${esc(f.message)}</li>`)
                       .join('')}</ul>`
                 : '<p>None.</p>'}`
        : '';

    const verdictClass =
        verdict.status === 'assured' ? 'ok'
        : verdict.status === 'violations' ? 'bad'
        : verdict.status === 'assured_with_exceptions' ? 'warn'
        : 'mut';

    const termRows = envelope
        ? ((envelope.terms ?? []) as Dict[])
              .map((t) => {
                  const cls =
                      t.status === 'met' ? 'ok'
                      : t.status === 'breached' ? 'bad'
                      : 'mut';
                  return `<tr><th>${esc(t.label)}</th>
                      <td><span class="pill ${cls}">${esc(envelopeTermStatusLabel(String(t.status)))}</span>
                      ${t.detail ? ` ${esc(t.detail)}` : ''}</td></tr>`;
              })
              .join('')
        : '';

    // What was excluded from judgement: a report without the section
    // prints none.
    const exclusions = readJudgementExclusions(report);
    const excludedPeriod = readExcludedPeriod(report);
    const excludedHolds = excludedHoldsText(exclusions?.excluded_approval_requests);
    const exclusionsHtml = exclusions || excludedPeriod
        ? `<h2>Excluded from judgement</h2>
         ${excludedPeriod ? `<p><span class="pill ${excludedPeriod.incident_windows > 0 ? 'warn' : 'mut'}">coverage</span> ${esc(excludedPeriod.statement)}</p>` : ''}
         ${excludedHolds ? `<p><span class="pill mut">oversight</span> ${esc(excludedHolds)}</p>` : ''}
         ${exclusions && exclusions.incident_windows.length
             ? `<table><tr><th>Incident window</th><th>Cause · scope</th><th>Reason</th><th>Declared</th><th>Runs excluded</th><th>Record</th></tr>${exclusions.incident_windows
                   .map((w) => `<tr><td>${esc(windowRangeText(w))}</td>
                       <td>${esc(incidentCauseLabel(w.cause_category))} · ${esc(windowScopeText(w))}</td>
                       <td>${esc(w.reason)}</td>
                       <td>${esc(windowDeclaredText(w))}</td>
                       <td>${esc(w.runs_excluded)}</td>
                       <td>${esc(sealText(w.record_id))}</td></tr>`)
                   .join('')}</table>`
             : ''}
         ${exclusions && exclusions.baseline_epochs.length
             ? `<p><strong>Baseline epochs</strong></p><ul>${exclusions.baseline_epochs
                   .map((e) => `<li>${esc(driftMetricLabel(e.metric_key, basisOf(e.basis)))} — ${esc(epochText(e))}${e.reason ? ` · “${esc(e.reason)}”` : ''} · ${esc(sealText(e.record_id))}</li>`)
                   .join('')}</ul>`
             : ''}`
        : '';

    const baselineRows = baselines
        ? ((baselines.metrics ?? []) as Dict[])
              .map((b) => {
                  const dist = b.distribution as Record<string, number> | null;
                  // The same words as the Assurance tab (lib/baselineFormat).
                  const value = dist
                      ? distributionSummary(dist)
                      : baselineValue({
                            metric_key: str(b.metric_key),
                            median: numOrNull(b.median),
                            mad: numOrNull(b.mad),
                            p90: numOrNull(b.p90),
                        });
                  const cls = b.state === 'ready' ? 'ok' : 'mut';
                  const basis = basisOf(b.basis);
                  const epoch = epochInForce(exclusions?.baseline_epochs ?? [], str(b.metric_key), basis);
                  return `<tr><th>${esc(driftMetricLabel(str(b.metric_key), basis))}</th>
                      <td>${esc(value)} <span class="pill ${cls}">${esc(b.state)}</span> ${esc(b.sample_count)} ${basis === 'segments' ? SIGNAL_BASIS_LABELS.segments : 'runs'}${epoch ? `<br>${esc(epochText(epoch))}` : ''}</td></tr>`;
              })
              .join('')
        : '';

    const DIMENSION_LABELS: Record<string, string> = {
        operational_evidence: 'Operational evidence',
        behavioural_stability: 'Behavioural stability',
        contract_assurance: 'Contract assurance',
        execution_evidence: 'Execution evidence',
        independent_evidence: 'Independent evidence',
    };
    const dims = (summary?.dimensions ?? {}) as Record<string, { status: string; detail: string }>;
    const dimensionRows = Object.entries(dims)
        .map(([key, d]) => {
            const cls = d.status === 'ok' ? 'ok' : d.status === 'partial' ? 'warn' : 'bad';
            return `<tr><th>${esc(DIMENSION_LABELS[key] ?? key)}</th>
                <td><span class="pill ${cls}">${esc(d.status)}</span> ${esc(d.detail)}</td></tr>`;
        })
        .join('');
    const level = summary?.level as Dict | undefined;
    const status = summary?.status as Dict | undefined;
    const blockers = (summary?.what_prevents_full_assurance ?? []) as string[];
    const STATUS_PILL: Record<string, string> = {
        assured: 'ok',
        assured_with_exceptions: 'warn',
        conditionally_assured: 'warn',
        violations: 'bad',
        insufficient_evidence: 'mut',
    };

    // Spec 1.13: the level caps and the extension sections, generically.
    const levelCaps = readLevelCaps(level);
    const levelCapsHtml = levelCaps
        ? `<p class="sub">${levelCaps.cappedBy ? `Capped at level ${esc(level?.level)} (the evidence earned ${levelCaps.uncappedLevel}) by ${esc(levelCaps.cappedBy.title)}: ${esc(levelCaps.cappedBy.reason)}` : `The evidence earned level ${levelCaps.uncappedLevel}.`}</p>
           <ul>${levelCaps.caps.map((c) => `<li>${esc(c.title)} limits the level to ${c.maxLevel}${c.applied ? ' (applied)' : ' (not binding)'}: ${esc(c.reason)}</li>`).join('')}</ul>`
        : '';
    // Each section's not-covered lines are already in the report's own list.
    const extensionHtml = readExtensionSections(report)
        .map(
            (s) => `<h2>${esc(s.title)}</h2>
         ${s.summary ? `<p>${esc(s.summary)}</p>` : ''}
         ${s.unavailable ? '<p><em>This section could not be produced for this report.</em></p>'
           : s.facts.length ? `<table>${s.facts.map((f) => `<tr><th>${esc(f.label)}</th><td>${esc(factText(f))}</td></tr>`).join('')}</table>` : ''}`,
        )
        .join('');

    const fmtVal = (v: unknown): string =>
        v === null || v === undefined ? '—' : String(Math.round(Number(v) * 100) / 100);
    const driftRows = driftEvents
        .map((d) => {
            const cls =
                d.severity === 'high' || d.severity === 'critical' ? 'bad'
                : d.severity === 'medium' ? 'warn'
                : 'mut';
            const basis = basisOf(d.basis);
            // How a closed finding was closed.
            const closedAs = resolutionOf(d.resolution_kind);
            const on = basis === 'segments'
                ? ` <span class="pill mut">${SIGNAL_BASIS_LABELS.segments}${d.caller_system_id ? ` · caller ${esc(d.caller_system_id)}` : ''}</span>`
                : '';
            return `<tr><th>${esc(driftMetricLabel(str(d.metric_key), basis))}${on}</th>
                <td>${fmtVal(d.baseline_value)}</td>
                <td>${fmtVal(d.observed_value)} ${d.direction ? `(${esc(d.direction)})` : ''}</td>
                <td><span class="pill ${cls}">${esc(d.severity)}</span></td>
                <td>${esc(d.attributed_cause ?? 'unexplained')}</td>
                <td>${esc(d.status)}${closedAs ? ` — ${esc(RESOLUTION_KIND_LABELS[closedAs].toLowerCase())}` : ''}</td></tr>`;
        })
        .join('');

    const recommendationRows = recommendations
        .map((r) => {
            const cls =
                r.severity === 'high' ? 'bad'
                : r.severity === 'medium' ? 'warn'
                : 'mut';
            return `<tr><th><span class="pill ${cls}">${esc(r.severity)}</span></th>
                <td>${esc(r.control)}${r.subject ? ` <span class="mono">${esc(r.subject)}</span>` : ''} — ${esc(r.reason)}</td></tr>`;
        })
        .join('');

    open(
        `AI System Assurance Report — ${str(identity.name)}`,
        `<h1>AI System Assurance ${attestation ? 'Certificate' : 'Report'}</h1>
         <div class="sub">${esc(report.spec)} · spec ${esc(report.spec_version)} · period ${esc(report.period_hours)}h · generated ${esc(report.generated_at)}</div>
         ${summary ? `<h2>Assurance status</h2>
         ${status ? `<p><span class="pill ${STATUS_PILL[String((status).code)] ?? 'mut'}" style="font-size:11pt; padding:3px 12px;">${esc((status).label).toUpperCase()}</span></p>` : ''}
         ${summary.what_we_know ? `<table>
           <tr><th>What we know</th><td>${esc(summary.what_we_know)}</td></tr>
           ${blockers.length ? `<tr><th>What prevents full assurance</th><td><ul>${blockers.map((b) => `<li>${esc(b)}</li>`).join('')}</ul></td></tr>` : ''}
           ${summary.recommended_action ? `<tr><th>Recommended action</th><td>${esc(summary.recommended_action)}</td></tr>` : ''}
           ${summary.why_it_matters ? `<tr><th>Why this matters</th><td>${esc(summary.why_it_matters)}</td></tr>` : ''}
         </table>` : `<p>${esc(summary.conclusion)}</p>`}
         ${level ? `<p class="sub">${esc((level).scale ?? 'Evidence maturity')}: ${esc(level.label)}</p>` : ''}
         ${levelCapsHtml}
         <table>${dimensionRows}</table>` : ''}
         <h2>Verdict</h2>
         <p><span class="pill ${verdictClass}">${esc(str(verdict.status).replace(/_/g, ' '))}</span>${verdict.basis === 'observed_history' ? ' <span class="pill mut">conditional — measured against observed history</span>' : ''}</p>
         <p>${esc(verdict.conclusion)}</p>
         ${failingDependencies.length ? `<p><span class="pill warn">critical dependencies not healthy</span> ${esc(failingDependencies.join(', '))}</p>` : ''}
         <h2>System</h2>
         <table>${rows([
             ['Name', esc(identity.name)],
             ['Owner', esc(identity.owner)],
             ['Kind', esc(identity.system_kind)],
             ['Lifecycle', esc(identity.lifecycle_stage)],
             ['Risk tier', esc(identity.eu_ai_act_risk_tier)],
             // The state plus WHY — "silent (50%)" alone reads like a
             // monitoring gauge and invites misreading the score as
             // "50% of signals observable".
             ['Health', `${esc(health.health_state)} (${health.health_score != null ? 'evidence score ' + Math.round((health.health_score as number) * 100) + '%' : 'no score'})${Array.isArray(health.reasons) && health.reasons.length ? ' — ' + esc((health.reasons as string[]).join(' ')) : ''}`],
         ])}</table>
         ${basisSentence ? `<p class="sub">${esc(basisSentence)}</p>` : ''}
         ${service ? `<h2>Served as a shared service</h2><table>${rows([
             ['Served calls', esc(service.served_calls)],
             ['Answered', esc(service.answered_calls)],
             ['Outcomes', esc(Object.entries(service.outcome_mix).filter(([, n]) => n > 0).map(([k, n]) => `${n} ${k}`).join(' · ') || 'none')],
             ['Tool errors', `${esc(service.tool_errors)} of ${esc(service.tool_calls)}`],
             ['Cost per answered call', service.cost_per_answered_call === null ? '—' : esc(`$${service.cost_per_answered_call.toFixed(4)}`)],
         ])}</table>` : ''}
         ${dependencyRows ? `<h2>Dependencies</h2><table>${dependencyRows}</table>` : ''}
         ${delegateBasisHtml}
         ${compositionHtml}
         ${consumptionsHtml}
         ${identityHtml}
         ${envelope ? `<h2>Contract compliance</h2><table>${termRows}</table>` : '<h2>Contract compliance</h2><p><span class="pill mut">no operating envelope under signature</span></p>'}
         ${level ? `<h2>Evidence maturity</h2>
         <p>${(level.level as number) >= 0 ? `${esc(level.level)} — ${esc(level.label)}. ` : `${esc(level.label)}. `}${esc(level.means)}${(level).next ? ` Next: ${esc(((level).next as Dict).level)} — ${esc(((level).next as Dict).label)}: ${esc(((level).next as Dict).means)}` : ''}</p>` : ''}
         ${baselineRows ? `<h2>Learned baselines</h2><table>${baselineRows}</table>` : ''}
         ${driftRows ? `<h2>Drift findings — baseline vs observed</h2>
         <table><tr><th>Finding</th><th>Baseline</th><th>Observed</th><th>Severity</th><th>Attributed cause</th><th>Status</th></tr>${driftRows}</table>` : ''}
         <h2>Exceptions in the period</h2>
         <table>${rows([
             ['Guardrail blocks', esc(exceptions.guardrail_blocks)],
             ['Policy denials', esc(exceptions.policy_denials)],
             ['Approval requests', esc(exceptions.approval_requests)],
             ['Automatic responses', esc(exceptions.automatic_responses)],
         ])}</table>
         <h2>Changes in the period</h2>
         <table>${rows([
             ['Contract versions minted', esc(((changes.contract_versions_minted ?? []) as unknown[]).join(', ') || 'none')],
             ['Attributed model changes', esc(changes.attributed_model_changes)],
             ['Attributed dependency changes', esc(changes.attributed_dependency_changes)],
         ])}</table>
         ${recommendationRows ? `<h2>Recommended controls</h2><table>${recommendationRows}</table>` : ''}
         ${exclusionsHtml}
         ${extensionHtml}
         <h2>What this report does not cover</h2>
         <ul>${notCovered.map((g) => `<li>${esc(g)}</li>`).join('')}</ul>
         ${attestation ? `<h2>Attestation</h2><table>${rows([
             ['Signed', attestation.signed ? '<span class="pill ok">signed</span>' : `<span class="pill mut">unsigned</span> ${esc(attestation.unsigned_reason)}`],
             ['Report SHA-256', `<span class="mono">${esc(attestation.report_sha256)}</span>`],
             ['Signature', attestation.signature ? `<span class="mono">${esc(attestation.signature)}</span>` : ''],
             ['Public key', attestation.public_key ? `<span class="mono">${esc(attestation.public_key)}</span>` : ''],
         ])}</table>` : ''}`
    );
}
