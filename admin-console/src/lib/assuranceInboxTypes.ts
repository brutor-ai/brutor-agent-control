/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Assurance Inbox — wire types for
 * /v1/admin/assurance-inbox/*.
 */

import { agentImplementationLink } from './agentRelease';
import {
  IDENTITY_FINDING_MEANING,
  NETWORK_FINDINGS,
  isIdentityFinding,
  type NetworkFinding,
  type SightedClient,
  type SightedNetwork,
} from './identityPolicy';
import { getArray, getBoolean, getNumber, getRecord, getString } from './narrow';
import { runPoliciesRoute, runTimelineRoute } from './aiSystemRoutes';

/** What reading the Inbox and its counts asks for. */
export const ASSURANCE_INBOX_READ = 'assurance_inbox:read';

export type InboxState = 'open' | 'acknowledged' | 'resolved';
export type InboxSeverity = 'info' | 'warning' | 'critical';
export type InboxDisposition =
  | 'true_positive'
  | 'false_positive'
  | 'expected'
  | 'fixed';
export type InboxCategory =
  | 'guardrail_block'
  | 'policy_denial'
  | 'contract_violation'
  | 'drift'
  | 'health_transition'
  | 'liveness'
  | 'run_failure'
  | 'budget_stop'
  | 'approval_timeout'
  | 'check_breach'
  | 'notification_failure'
  | 'check_stalled'
  | 'scope_violation'
  // The evidence programme's own findings.
  | 'evidence_unwitnessed'
  | 'capture_gap'
  | 'judge_uncalibrated'
  | 'calibration_stalled'
  | 'incident_deadline'
  // Composition checks (declarations vs grants vs traffic).
  | 'composition'
  // Identity: a gate exception about to end, or ended.
  | 'identity'
  // The daily cost roll-up of the audit log: a day not closed in time, a
  // closed day that gained rows late, the prune held back.
  | 'cost_rollup'
  // A delegate returned outcomes to a caller without a valid basis.
  | 'delegate_basis_nonconforming'
  // Agent implementation checks (unapproved release, name
  // mismatch, release missing, undeclared change).
  | 'agent'
  // A finding a partner posted (`source` names it); not verified by Brutor.
  | 'external_finding'
  // An integration credential: expiring, expired, suspended, rate limited.
  | 'integration'
  // Run policies: an audit-mode policy that would have refused steps, or a
  // run at or near its history limit or whose history lost rows.
  | 'run_policy'
  // A knowledge source whose permissions are read incompletely: a read the
  // source refused for a missing OAuth scope or permission.
  | 'source_access'
  // A model's provider refused its credential when the health check asked (401, 403).
  | 'provider_credential';

export const INBOX_CATEGORIES: InboxCategory[] = [
  'guardrail_block',
  'policy_denial',
  'contract_violation',
  'drift',
  'health_transition',
  'liveness',
  'run_failure',
  'budget_stop',
  'approval_timeout',
  'check_breach',
  'notification_failure',
  'check_stalled',
  'scope_violation',
  'evidence_unwitnessed',
  'capture_gap',
  'judge_uncalibrated',
  'calibration_stalled',
  'incident_deadline',
  'composition',
  'identity',
  'external_finding',
  'integration',
  'delegate_basis_nonconforming',
  'run_policy',
  'cost_rollup',
  'source_access',
  'provider_credential',
  'agent',
];

/** The words for each category — the inbox chips, its filter and the
 *  notification subscription picker. Typed on the union, so a category the
 *  UI does not name fails the build instead of rendering its slug. */
export const INBOX_CATEGORY_LABELS: Record<InboxCategory, string> = {
  guardrail_block: 'Guardrail',
  policy_denial: 'Policy denial',
  contract_violation: 'Contract',
  drift: 'Drift',
  health_transition: 'Health',
  liveness: 'Liveness',
  run_failure: 'Run failure',
  budget_stop: 'Budget stop',
  approval_timeout: 'Approval timeout',
  check_breach: 'Check breach',
  notification_failure: 'Notification failure',
  check_stalled: 'Check stalled',
  scope_violation: 'Data scope violation',
  // Evidence
  evidence_unwitnessed: 'Evidence unwitnessed',
  capture_gap: 'Capture gap',
  judge_uncalibrated: 'Judge uncalibrated',
  calibration_stalled: 'Calibration stalled',
  incident_deadline: 'Incident deadline',
  composition: 'Composition',
  identity: 'Identity',
  cost_rollup: 'Cost roll-up',
  delegate_basis_nonconforming: 'Delegate basis nonconforming',
  agent: 'Agent',
  external_finding: 'External finding',
  integration: 'Integration',
  run_policy: 'Run policy',
  source_access: 'Source access',
  provider_credential: 'Provider credential',
};

/** Runs one item links to: enough to reach the evidence, few enough to read. */
const RUN_LINKS_MAX = 5;

/** Where a run policy finding is worked: the system's Run policies sub-tab (the
 *  policy selected when the item names one) and each named run on its timeline. */
export function runPolicyInboxLinks(category: string, aiSystemId: string | null | undefined, evidence: Record<string, unknown>): Array<{ label: string; tab: string }> {
  if (category !== 'run_policy' || !aiSystemId) return [];
  const policyId = getString(evidence, 'policy_id');
  const links = [
    {
      label: policyId ? `View run policy ${policyId}` : 'View run policies',
      tab: runPoliciesRoute(aiSystemId, policyId),
    },
  ];
  const named = [getString(evidence, 'root_task_id'), ...(getArray(evidence, 'runs') ?? []).map((r) => (typeof r === 'string' ? r : null))];
  const runs = [...new Set(named.filter((r): r is string => !!r))].slice(0, RUN_LINKS_MAX);
  for (const run of runs) {
    links.push({ label: runs.length === 1 ? "View the run's timeline" : `View run ${run}`, tab: runTimelineRoute(aiSystemId, run) });
  }
  return links;
}

/** What the two partner categories hold, in the list (the category chip). */
export const EXTERNAL_FINDING_CATEGORY_MEANING =
  'A finding a partner integration posted about a credential or an AI System. Reported by the partner, not verified by Brutor; it never changes enforcement.';
export const INTEGRATION_CATEGORY_MEANING =
  'An integration credential that is about to expire, has expired, was suspended by the abuse controls, or a source that was rate limited.';

/** An item's `source`: null for a finding of Brutor's own, `external:<name>` for a partner's. */
export const EXTERNAL_SOURCE_PREFIX = 'external:';

/** The partner an item's source names, or null for a native item. */
export function externalSourceName(source: string | null | undefined): string | null {
  return source && source.startsWith(EXTERNAL_SOURCE_PREFIX) ? source.slice(EXTERNAL_SOURCE_PREFIX.length) : null;
}

/** What an external item says of itself, beside its partner's title. */
export function externalReportedText(source: string): string {
  return `Reported by external source ${source}, not verified by Brutor.`;
}

/** What an exempt item says: it is shown and notified, and never counts toward health or review debt. */
export const HEALTH_EXEMPT_TEXT = 'does not affect health: source policy';

/** The Source filter of the Inbox: every item, Brutor's own, every partner's, or one partner's (`external:<name>`). */
export type InboxSourceFilter = '' | 'native' | 'external' | `external:${string}`;

/** The filter's value as the list route takes it (`source`), or undefined for every item. */
export function sourceQuery(filter: InboxSourceFilter): string | undefined {
  return filter === '' ? undefined : filter;
}

export function inboxCategoryLabel(category: string, title?: string | null): string {
  return (INBOX_CATEGORY_LABELS as Record<string, string>)[category] ?? title ?? category;
}

/** The findings of the `cost_rollup` category, by their `evidence.finding`. */
export const COST_ROLLUP_FINDINGS = ['cost_rollup_lagging', 'cost_rollup_reclosed', 'cost_rollup_blocks_prune'] as const;
export type CostRollupFinding = (typeof COST_ROLLUP_FINDINGS)[number];

/**
 * What a cost roll-up finding means, from its evidence, or null for
 * another finding. The governed cost views read a closed UTC day from its
 * roll-up and an open day live from the audit log, so a lagging day still
 * counts; a late row re-closes its day; and the audit retention prune
 * deletes no day that is not rolled up.
 */
export function costRollupFindingMeaning(evidence: Record<string, unknown>): string | null {
  const finding = getString(evidence, 'finding');
  const day = getString(evidence, 'day') ?? 'a day';
  switch (finding) {
    case 'cost_rollup_lagging':
      return `The cost roll-up of ${day} is not closed more than 48 hours after the day ended: the audit writer has not confirmed every row of the day yet. Cost views read the day live from the audit log until it closes.`;
    case 'cost_rollup_reclosed': {
      const added = getNumber(evidence, 'rows_added');
      const rows = added === undefined ? 'Audit rows' : `${added} audit row${added === 1 ? '' : 's'}`;
      return `${rows} landed for ${day} after the day was closed; the day was rolled up again, so the cost views and the FOCUS export include them.`;
    }
    case 'cost_rollup_blocks_prune':
      return `Audit retention is holding back: the rows of ${day} are past retention but not rolled up into the daily cost roll-up yet, and a day is pruned only once it is.`;
    default:
      return null;
  }
}

/** An agent finding is worked on the agent identity's
 *  Implementation section (approve the version, fix the declared name);
 *  the system it was raised on is one click further. */
export function agentInboxLinks(
  category: string,
  evidence: Record<string, unknown>,
  aiSystemId: string | null,
): Array<{ label: string; tab: string }> {
  if (category !== 'agent') return [];
  const links: Array<{ label: string; tab: string }> = [];
  const agentId = typeof evidence.agent_id === 'string' ? evidence.agent_id : null;
  if (agentId) {
    links.push({ label: 'View agent implementation', tab: agentImplementationLink(agentId) });
  }
  if (aiSystemId) {
    links.push({ label: 'View composition', tab: `ai-systems:${aiSystemId}:composition` });
  }
  return links;
}

/** The guide an identity finding points to: moving an AI System to workload identity. */
export const WORKLOAD_IDENTITY_GUIDE_URL = 'https://docs.brutor.ai/build-demo-system-agent/identity/production/';

/** What the identity category holds, in the list (the category chip). */
export const IDENTITY_CATEGORY_MEANING =
  'Identity findings: a call served below the identity policy, an API key used for a system in production, ' +
  'a credential used from a new network, from two networks at once or by a new client, ' +
  "an AI System's gate exception ending, and a system in service whose required credential level cannot be presented.";

/** What a gate exception finding says: the exception is ending or has ended. */
export const EXCEPTION_INBOX_MEANING =
  "The gate exception that lowers this AI System's production floor to bound_key is about to end, or has ended. " +
  'Once it ends, the system requires workload identity again and its bound keys are refused.';

/** The fingerprint of the finding "a system in service requires a level that cannot be presented". */
export const LEVEL_NOT_PRESENTABLE_FINGERPRINT_PREFIX = 'identity:level_not_presentable:';

/** What that finding says. */
export const LEVEL_NOT_PRESENTABLE_MEANING =
  'This AI System is in service, but the credential level it requires cannot be presented now: this installation ' +
  'offers no credential form at that level, or some of its agents are not configured to present one. Every call ' +
  'below the level is refused. The system is not demoted; the finding clears itself once the level can be presented again.';

/** Whether a finding is "a system in service requires a level that cannot be presented". */
export function isLevelNotPresentable(fingerprint: string | null | undefined): boolean {
  return (fingerprint ?? '').startsWith(LEVEL_NOT_PRESENTABLE_FINGERPRINT_PREFIX);
}

/** How the console labels a network finding on a guarded key. */
export const GUARDED_NETWORK_FINDING_LABEL = 'network finding on a network-bound production key (always on)';

/** A network finding's evidence, as the item detail shows it. */
export interface NetworkFindingEvidence {
  finding: NetworkFinding;
  guarded: boolean;
  networks: Array<Pick<SightedNetwork, 'source_network' | 'network_class' | 'network_label' | 'first_seen' | 'last_seen' | 'expected'>>;
  clients: Array<Pick<SightedClient, 'client_label' | 'first_seen' | 'last_seen'>>;
}

const optionalText = (entry: unknown, key: string): string | null => getString(entry, key) ?? null;

/** The network finding an identity item's evidence holds, or null when it holds another identity finding.
 *  Networks and clients a person's erasure replaced ("erased") read as none. */
export function networkFindingOf(evidence: Record<string, unknown>): NetworkFindingEvidence | null {
  const name = getString(evidence, 'finding')?.replace(/^identity\./, '');
  const finding = (NETWORK_FINDINGS as readonly string[]).includes(name ?? '') ? (name as NetworkFinding) : null;
  if (!finding) return null;
  return {
    finding,
    guarded: getBoolean(evidence, 'guarded_key') ?? false,
    networks: (getArray(evidence, 'networks') ?? []).flatMap((entry) => {
      const network = getString(entry, 'source_network');
      return network === undefined
        ? []
        : [{
            source_network: network,
            network_class: getString(entry, 'network_class') ?? 'unknown',
            network_label: optionalText(entry, 'network_label'),
            first_seen: optionalText(entry, 'first_seen'),
            last_seen: optionalText(entry, 'last_seen'),
            expected: getBoolean(entry, 'expected') ?? false,
          }];
    }),
    clients: (getArray(evidence, 'client_labels') ?? []).flatMap((entry) => {
      const label = getString(entry, 'client_label');
      return label === undefined ? [] : [{ client_label: label, first_seen: optionalText(entry, 'first_seen'), last_seen: optionalText(entry, 'last_seen') }];
    }),
  };
}

/** What one identity finding says: a network finding, a level nobody can
 *  present, or the gate exception reminder. */
export function identityInboxMeaning(evidence: Record<string, unknown>, fingerprint?: string | null): string {
  const finding = getString(evidence, 'finding')?.replace(/^identity\./, '');
  if (isIdentityFinding(finding)) return IDENTITY_FINDING_MEANING[finding];
  return isLevelNotPresentable(fingerprint) ? LEVEL_NOT_PRESENTABLE_MEANING : EXCEPTION_INBOX_MEANING;
}

/** An identity finding is worked on the system's Governance → Identity:
 *  where its keys were used from (a network finding), what it needs to
 *  present its level (the agents, their issuers, the policy), or its
 *  exceptions (a reminder; the other way out is the workload identity
 *  guide). */
export function identityInboxLinks(
  category: string,
  aiSystemId: string | null,
  evidence: Record<string, unknown> = {},
  fingerprint?: string | null,
): Array<{ label: string; tab: string }> {
  if (category !== 'identity' || !aiSystemId) return [];
  const tab = `groups:${aiSystemId}:governance:identity`;
  if (networkFindingOf(evidence)) return [{ label: 'Where the credential was used from', tab }];
  if (isIdentityFinding(getString(evidence, 'finding')?.replace(/^identity\./, ''))) return [{ label: 'Open Governance → Identity', tab }];
  if (isLevelNotPresentable(fingerprint)) return [{ label: 'Open Governance → Identity', tab }];
  return [{ label: 'Grant a new exception', tab }];
}

export const INBOX_DISPOSITIONS: InboxDisposition[] = [
  'true_positive',
  'false_positive',
  'expected',
  'fixed',
];

export interface AssuranceInboxItem {
  id: string;
  tenant_id: string;
  ai_system_id: string | null;
  /** A built-in category, or one an extension registers. */
  category: string;
  /** The title a registered category is shown under; null for a built-in one. */
  category_title?: string | null;
  severity: InboxSeverity;
  fingerprint: string;
  title: string;
  /** Pointers into native views (run_id, drift_event_id, …) — never content. */
  evidence: Record<string, unknown>;
  occurrence_count: number;
  first_seen_at: string | null;
  last_seen_at: string | null;
  state: InboxState;
  acknowledged_at: string | null;
  acknowledged_by: string | null;
  assignee_admin: string | null;
  disposition: InboxDisposition | null;
  resolution_note: string | null;
  resolved_at: string | null;
  resolved_by: string | null;
  /** null for a finding of Brutor's own; `external:<name>` for a partner's. */
  source?: string | null;
  /** The item never counts toward health or review debt (a partner item under its source's policy). */
  health_exempt?: boolean;
}

export interface AssuranceInboxEvent {
  id: string;
  item_id: string;
  at: string | null;
  admin: string | null;
  event:
    | 'created'
    | 'reoccurred'
    | 'acknowledged'
    | 'assigned'
    | 'resolved'
    | 'reopened';
  detail: Record<string, unknown> | null;
}

export interface AssuranceInboxItemDetail extends AssuranceInboxItem {
  events: AssuranceInboxEvent[];
}

export interface AssuranceInboxListResponse {
  items: AssuranceInboxItem[];
  total: number;
  limit: number;
  offset: number;
}

/** One category of `GET /v1/admin/assurance-inbox/categories`. */
export interface AssuranceInboxCategory {
  name: string;
  /** null for a built-in category (the console labels it). */
  title: string | null;
  severities: InboxSeverity[];
  builtin: boolean;
}

export interface AssuranceInboxCategoriesResponse {
  categories: AssuranceInboxCategory[];
}

export interface AssuranceInboxCounts {
  open: number;
  acknowledged: number;
  resolved: number;
  /** Unresolved (open + acknowledged) by severity — the sidebar badges. */
  open_critical: number;
  open_warning?: number;
  open_info?: number;
}

/** What a delegate basis finding says, in words: counts and ids only (the
 *  evidence carries no record id, and none is read here). Null on evidence
 *  that is not one. */
export function delegateBasisEvidence(evidence: unknown): { lines: string[] } | null {
  const day = getString(evidence, 'day');
  const caller = getString(evidence, 'caller_system_id');
  if (!day || !caller) return null;
  const lines = [`Caller: ${caller}`, `Day: ${day}`];
  const missing = getNumber(evidence, 'missing');
  const invalid = getNumber(evidence, 'invalid');
  if (missing !== undefined || invalid !== undefined) lines.push(`Missing: ${missing ?? 0} · Invalid: ${invalid ?? 0}`);
  const problems = getRecord(evidence, 'by_problem');
  const byProblem = Object.entries(problems ?? {}).flatMap(([k, v]) => (typeof v === 'number' ? [`${k} ${v}`] : []));
  if (byProblem.length) lines.push(`By problem: ${byProblem.join(', ')}`);
  const outcomes = (getArray(evidence, 'outcome_ids') ?? []).filter((v): v is string => typeof v === 'string');
  if (outcomes.length) lines.push(`Outcomes: ${outcomes.join(', ')}`);
  const runs = (getArray(evidence, 'run_ids') ?? []).filter((v): v is string => typeof v === 'string');
  if (runs.length) lines.push(`Runs: ${runs.join(', ')}`);
  return { lines };
}
