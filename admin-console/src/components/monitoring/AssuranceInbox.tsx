/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Assurance Inbox — Mission Control's triage queue of
 * findings awaiting human review. One list, deduped server-side; every
 * resolution records a disposition + note that become Assurance Report
 * evidence, so the resolve form treats them as required.
 *
 * Severity `info` (warn-mode guardrail hits, approval timeouts) is
 * default-filtered OUT so pilots build history without drowning the
 * queue; the filter chip shows what's hidden.
 *
 * A partner's finding (`source` `external:<name>`) carries the partner's
 * title and evidence: they are rendered as text only (React text nodes and
 * a `<pre>` of the JSON), never as HTML, Markdown or links, and the item
 * says it was reported by the source and not verified by Brutor. An item
 * its source's policy keeps out of health says so. The Source filter shows
 * Brutor's own items, every partner's, or one partner's.
 *
 * The actions an item offers about a credential (revoke, rotate, bind a key
 * to networks, Expected, raise the policy to enforce, the integration
 * credential's rotate, renew, reinstate and revoke) are derived from its
 * evidence (`lib/identityFindingActions.ts`), and each asks for
 * confirmation, stating what it does, before anything is called.
 */

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  ExternalLink,
  Globe,
  KeyRound,
  CheckCircle,
  ChevronRight,
  Clock,
  Fingerprint,
  Inbox,
  RefreshCw,
  RotateCcw,
  Shield,
  User,
  X,
} from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import { useAuth } from '../../hooks/useAuth';
import { INTEGRATION_CREDENTIALS_READ } from '../../lib/integrations';
import { errorMessage, getArray, getString, isRecord } from '../../lib/narrow';
import ConfirmationDialog from '../common/ConfirmationDialog';
import RotateKeyModal from '../groups/subtabs/RotateKeyModal';
import { AllowedCidrsField } from '../groups/subtabs/CreateGroupKeyModal';
import { keyMintRefusal, networkClassText, parseAllowedCidrsInput, validateAllowedCidrs } from '../../lib/identityPolicy';
import {
  inboxItemActions,
  requestEnforceMode,
  type BindNetworksAction,
  type FindingAction,
  type KeyAction,
} from '../../lib/identityFindingActions';
import {
  AssuranceInboxCategory,
  AssuranceInboxCounts,
  AssuranceInboxItem,
  AssuranceInboxItemDetail,
  EXTERNAL_FINDING_CATEGORY_MEANING,
  HEALTH_EXEMPT_TEXT,
  INBOX_CATEGORIES,
  INTEGRATION_CATEGORY_MEANING,
  InboxCategory,
  InboxSourceFilter,
  externalReportedText,
  externalSourceName,
  sourceQuery,
  INBOX_DISPOSITIONS,
  GUARDED_NETWORK_FINDING_LABEL,
  IDENTITY_CATEGORY_MEANING,
  WORKLOAD_IDENTITY_GUIDE_URL,
  agentInboxLinks,
  delegateBasisEvidence,
  identityInboxLinks,
  runPolicyInboxLinks,
  identityInboxMeaning,
  networkFindingOf,
  inboxCategoryLabel,
  InboxDisposition,
  InboxSeverity,
  InboxState,
} from '../../lib/assuranceInboxTypes';
import { EVIDENCE_INBOX_KINDS, evidenceInboxLinks, isEvidenceInboxKind } from './evidenceInboxKinds';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';
import { RoleButton } from '../common/RoleButton';

/** A network finding's networks (or clients) as a table, and "always on"
 *  for a network-bound production key. Nothing for another identity item. */
/** A delegate basis finding in words: who, when, how many, which outcomes and runs. */
function DelegateBasisEvidence({ evidence }: { evidence: unknown }) {
  const summary = delegateBasisEvidence(evidence);
  if (!summary) return null;
  return (
    <div className="text-xs text-secondary mb-1" data-testid="inbox-delegate-basis-evidence">
      <ul className="space-y-0.5">
        {summary.lines.map((l) => (
          <li key={l}>{l}</li>
        ))}
      </ul>
      <p className="mt-1 text-muted">Brutor records and judges what the delegate asserts; it does not check the system of record.</p>
    </div>
  );
}

function NetworkFindingDetail({ evidence }: { evidence: Record<string, unknown> }) {
  const finding = networkFindingOf(evidence);
  if (!finding) return null;
  const rows =
    finding.finding === 'first_seen_client'
      ? finding.clients.map((c) => ({ key: c.client_label, name: c.client_label, cls: null, label: null, expected: false, first: c.first_seen, last: c.last_seen }))
      : finding.networks.map((n) => ({
          key: n.source_network,
          name: n.source_network,
          cls: networkClassText(n.network_class),
          label: n.network_label,
          expected: n.expected,
          first: n.first_seen,
          last: n.last_seen,
        }));
  return (
    <div className="mb-2 space-y-1">
      {finding.guarded && (
        <p className="text-xs font-medium text-amber-800" data-testid="inbox-network-finding-guarded">
          {GUARDED_NETWORK_FINDING_LABEL}
        </p>
      )}
      {rows.length > 0 && (
        <div className={TABLE_CONTAINER}>
          <table className="w-full text-xs" data-testid="inbox-network-finding-networks">
            <thead className={TABLE_THEAD}>
              <tr>
                <th className={TABLE_TH}>{finding.finding === 'first_seen_client' ? 'Client' : 'Network'}</th>
                {finding.finding !== 'first_seen_client' && <th className={TABLE_TH}>Class</th>}
                {finding.finding !== 'first_seen_client' && <th className={TABLE_TH}>Label</th>}
                <th className={TABLE_TH}>First seen</th>
                <th className={TABLE_TH}>Last seen</th>
              </tr>
            </thead>
            <tbody className={TABLE_TBODY}>
              {rows.map((r) => (
                <tr key={r.key}>
                  <td className="px-4 py-2 font-mono">{r.name}</td>
                  {r.cls !== null && (
                    <td className="px-4 py-2">
                      {r.cls}
                      {r.expected && <span className="ml-1 text-muted">(expected)</span>}
                    </td>
                  )}
                  {r.cls !== null && <td className="px-4 py-2 font-mono">{r.label ?? '—'}</td>}
                  <td className="px-4 py-2">{r.first ? new Date(r.first).toLocaleString() : '—'}</td>
                  <td className="px-4 py-2">{r.last ? new Date(r.last).toLocaleString() : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

/** Category chip; the evidence kinds carry their icon. */
const CATEGORY_ICONS: Record<string, React.FC<{ className?: string }>> = {
  identity: Fingerprint,
  external_finding: Globe,
  integration: KeyRound,
  source_access: KeyRound,
  provider_credential: KeyRound,
};

const CATEGORY_MEANING: Record<string, string> = {
  identity: IDENTITY_CATEGORY_MEANING,
  external_finding: EXTERNAL_FINDING_CATEGORY_MEANING,
  integration: INTEGRATION_CATEGORY_MEANING,
};

function CategoryChip({ category, title }: { category: string; title?: string | null }) {
  const Icon = isEvidenceInboxKind(category) ? EVIDENCE_INBOX_KINDS[category].icon : CATEGORY_ICONS[category] ?? null;
  return (
    <span
      className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs bg-surface-raised text-secondary shrink-0"
      title={isEvidenceInboxKind(category) ? EVIDENCE_INBOX_KINDS[category].meaning : CATEGORY_MEANING[category]}
      data-testid={`inbox-category-${category}`}
    >
      {Icon && <Icon className="w-3 h-3" />}
      {inboxCategoryLabel(category, title)}
    </span>
  );
}

/** The partner an external item came from, as a chip; nothing for a native item. */
function SourceChip({ source }: { source: string | null | undefined }) {
  const name = externalSourceName(source);
  if (!name) return null;
  return (
    <span
      className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-xs border border-default text-secondary shrink-0"
      title={externalReportedText(name)}
      data-testid="inbox-source-chip"
    >
      <Globe className="w-3 h-3" />
      {name}
    </span>
  );
}

/** "does not affect health: source policy", for an exempt item. */
function ExemptMark({ exempt }: { exempt: boolean | undefined }) {
  if (!exempt) return null;
  return (
    <span className="text-xs text-muted italic shrink-0" data-testid="inbox-health-exempt">
      {HEALTH_EXEMPT_TEXT}
    </span>
  );
}

/** A key's allowed networks, pre-filled from a finding: what is typed, and the Control Plane's refusal. */
interface BindEdit {
  action: BindNetworksAction;
  text: string;
  error: string | null;
  saving: boolean;
}


const DISPOSITION_LABELS: Record<InboxDisposition, string> = {
  true_positive: 'True positive — the finding was real',
  false_positive: 'False positive — detector was wrong',
  expected: 'Expected — known/intentional behavior',
  fixed: 'Fixed — underlying cause addressed',
};

const severityBadge = (severity: InboxSeverity) =>
  severity === 'critical'
    ? 'bg-red-100 text-red-800'
    : severity === 'warning'
      ? 'bg-yellow-100 text-yellow-800'
      : 'bg-surface-raised text-secondary';

const stateBadge = (state: InboxState) =>
  state === 'open'
    ? 'bg-blue-100 text-blue-800'
    : state === 'acknowledged'
      ? 'bg-purple-100 text-purple-800'
      : 'bg-green-100 text-green-800';

const fmtTime = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '—');

interface AssuranceInboxProps {
  /** Pre-filter to one AI System (the RG card deep-link). */
  aiSystemId?: string;
  /** Navigate to a native evidence view (run detail, drift, …). */
  setActiveTab?: (tab: string) => void;
  /**
   * The only categories listed (the Identity tab's findings: identity and
   * external). The category filter offers these; every one is listed when
   * none is chosen.
   */
  categories?: readonly InboxCategory[];
  /** Which tabs a link may open (an embedded list cannot open every screen); every tab by default. */
  canOpenTab?: (tab: string) => boolean;
}

/** Newest first, as the list route answers. */
const byLastSeen = (a: AssuranceInboxItem, b: AssuranceInboxItem): number =>
  (b.last_seen_at ?? '').localeCompare(a.last_seen_at ?? '');

export const AssuranceInbox: React.FC<AssuranceInboxProps> = ({
  aiSystemId,
  setActiveTab,
  categories,
  canOpenTab,
}) => {
  const opens = useCallback(
    (tab: string): boolean => setActiveTab !== undefined && (canOpenTab ? canOpenTab(tab) : true),
    [setActiveTab, canOpenTab],
  );
  const { gatewayClient } = useGateway();
  const { hasPermission } = useAuth();
  const canReadSources = hasPermission(INTEGRATION_CREDENTIALS_READ);
  const [items, setItems] = useState<AssuranceInboxItem[]>([]);
  const [counts, setCounts] = useState<AssuranceInboxCounts | null>(null);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [stateFilter, setStateFilter] = useState<InboxState | 'unresolved'>(
    'unresolved'
  );
  const [severityFilter, setSeverityFilter] = useState<InboxSeverity | 'actionable'>(
    'actionable'
  );
  const [categoryFilter, setCategoryFilter] = useState<string>('');
  const [sourceFilter, setSourceFilter] = useState<InboxSourceFilter>('');
  // The partners the Source filter offers: those of the integration sources, and any an item shown names.
  const [knownSources, setKnownSources] = useState<string[]>([]);

  // An action waiting for its confirmation; a key being rotated; a key's networks being bound.
  const [confirming, setConfirming] = useState<{ action: FindingAction; run: () => Promise<unknown> } | null>(null);
  const [rotating, setRotating] = useState<KeyAction | null>(null);
  const [binding, setBinding] = useState<BindEdit | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  // The categories an extension registers, read once; a failed read leaves
  // the built-in categories in the filter.
  const [extensionCategories, setExtensionCategories] = useState<AssuranceInboxCategory[]>([]);

  const [selected, setSelected] = useState<AssuranceInboxItemDetail | null>(null);
  const [resolving, setResolving] = useState(false);
  const [disposition, setDisposition] = useState<InboxDisposition>('true_positive');
  const [note, setNote] = useState('');
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Assign: the user name typed, and the tenant's administrators offered
  // (null until read; a failed read leaves typing a name).
  const [assignTo, setAssignTo] = useState('');
  const [assignees, setAssignees] = useState<string[] | null>(null);
  const [assigneesFailure, setAssigneesFailure] = useState<string | null>(null);
  const [sourcesFailure, setSourcesFailure] = useState<string | null>(null);
  const [categoriesFailure, setCategoriesFailure] = useState<string | null>(null);

  // Bulk acknowledge: the open findings picked in the list, and what the
  // last request did (or why it was refused).
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [bulkResult, setBulkResult] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!gatewayClient) return;
    setLoading(true);
    setError(null);
    try {
      const params: Parameters<typeof gatewayClient.listAssuranceInbox>[0] = {
        limit: 100,
      };
      if (aiSystemId) params.ai_system_id = aiSystemId;
      if (stateFilter !== 'unresolved') params.state = stateFilter;
      if (severityFilter !== 'actionable') params.severity = severityFilter;
      const source = sourceQuery(sourceFilter);
      if (source) params.source = source;
      // The list route takes one category: a list limited to several asks once per category.
      const asked = categoryFilter ? [categoryFilter] : categories ? [...categories] : [undefined];
      const [lists, badge] = await Promise.all([
        Promise.all(asked.map((category) => gatewayClient.listAssuranceInbox(category ? { ...params, category } : params))),
        gatewayClient.getAssuranceInboxCounts(),
      ]);
      const list = {
        items: lists.flatMap((l) => l.items).sort(byLastSeen),
        total: lists.reduce((n, l) => n + l.total, 0),
      };
      let rows = list.items;
      // Client-side projections of the two composite filters.
      if (stateFilter === 'unresolved') {
        rows = rows.filter((i) => i.state !== 'resolved');
      }
      if (severityFilter === 'actionable') {
        rows = rows.filter((i) => i.severity !== 'info');
      }
      setItems(rows);
      const seen = rows.map((r) => externalSourceName(r.source)).filter((name): name is string => name !== null);
      if (seen.length) setKnownSources((prev) => [...new Set([...prev, ...seen])].sort());
      // A pick stays only while its finding is shown and still open.
      setPicked((prev) => new Set(rows.filter((r) => r.state === 'open' && prev.has(r.id)).map((r) => r.id)));
      setTotal(list.total);
      setCounts(badge);
    } catch (e) {
      setError(errorMessage(e, 'Failed to load the assurance inbox'));
    } finally {
      setLoading(false);
    }
  }, [gatewayClient, aiSystemId, stateFilter, severityFilter, categoryFilter, sourceFilter, categories]);

  useEffect(() => {
    void load();
  }, [load]);

  // The integration sources, for the Source filter; without the permission to read them, the
  // filter offers the partners of the items shown.
  useEffect(() => {
    if (!gatewayClient || !canReadSources) return;
    gatewayClient.listIntegrationSources().then(
      (answer) => {
        setKnownSources((prev) => [...new Set([...prev, ...answer.map((s) => s.source_name)])].sort());
        setSourcesFailure(null);
      },
      (e: unknown) => setSourcesFailure(errorMessage(e, 'The integration sources could not be listed')),
    );
  }, [gatewayClient, canReadSources]);

  useEffect(() => {
    if (!gatewayClient) return;
    let live = true;
    void (async () => {
      try {
        const read = await gatewayClient.getAssuranceInboxCategories();
        if (live) setExtensionCategories(read.categories.filter((c) => !c.builtin));
        setCategoriesFailure(null);
      } catch (e) {
        // The built-in categories remain, and the page says the others could not be read.
        if (live) setCategoriesFailure(errorMessage(e, 'The categories of the extensions could not be listed'));
      }
    })();
    return () => {
      live = false;
    };
  }, [gatewayClient]);

  const loadAssignees = useCallback(async () => {
    if (!gatewayClient || assignees !== null) return;
    try {
      const answer: unknown = await gatewayClient.fetchTenantAdminUsers();
      const admins = isRecord(answer) ? getArray(answer, 'admins') ?? [] : [];
      setAssignees(admins.flatMap((a) => getString(a, 'username') ?? []));
      setAssigneesFailure(null);
    } catch (e) {
      setAssigneesFailure(errorMessage(e, 'The administrators could not be listed'));
    }
  }, [gatewayClient, assignees]);

  const openDetail = useCallback(async (item: AssuranceInboxItem) => {
    if (!gatewayClient) return;
    setActionError(null);
    setResolving(false);
    setNote('');
    setAssignTo('');
    if (item.state !== 'resolved') void loadAssignees();
    try {
      setSelected(await gatewayClient.getAssuranceInboxItem(item.id));
    } catch (e) {
      setActionError(errorMessage(e, 'Failed to load item'));
    }
  }, [gatewayClient, loadAssignees]);

  const refreshSelected = useCallback(
    async (itemId: string) => {
      if (!gatewayClient) return;
      setSelected(await gatewayClient.getAssuranceInboxItem(itemId));
      await load();
    },
    [gatewayClient, load]
  );

  const act = useCallback(
    async (fn: () => Promise<unknown>, itemId: string) => {
      setBusy(true);
      setActionError(null);
      try {
        await fn();
        await refreshSelected(itemId);
      } catch (e) {
        setActionError(errorMessage(e, 'Action failed'));
      } finally {
        setBusy(false);
      }
    },
    [refreshSelected]
  );

  /** The actions the selected item offers about its credential. */
  const credentialActions = useMemo(
    () =>
      selected
        ? inboxItemActions(selected).filter((a) => !('tab' in a) || opens(a.tab))
        : [],
    [selected, opens]
  );

  /** Run an action: those that change something ask first, with what they do. */
  const startAction = useCallback(
    (action: FindingAction) => {
      if (!gatewayClient || !selected) return;
      setActionNotice(null);
      const itemId = selected.id;
      switch (action.kind) {
        case 'revoke_key':
          setConfirming({
            action,
            run: () =>
              act(async () => {
                await gatewayClient.revokeAPIKey(action.api_key_id);
                setActionNotice(`The API key ${action.api_key_name ?? action.api_key_id} was revoked. Resolve the finding when its cause is dealt with.`);
              }, itemId),
          });
          return;
        case 'rotate_key':
          // The rotation dialog is its confirmation: it says what happens and asks for the overlap.
          setRotating(action);
          return;
        case 'bind_key_networks':
          setBinding({ action, text: action.networks.join('\n'), error: null, saving: false });
          return;
        case 'expected':
          setDisposition('expected');
          setNote(action.note);
          setResolving(true);
          return;
        case 'raise_policy_to_enforce':
          setConfirming({
            action,
            run: () => {
              if (action.ai_system_id) requestEnforceMode(action.ai_system_id);
              setSelected(null);
              setActiveTab?.(action.tab);
              return Promise.resolve();
            },
          });
          return;
        case 'workload_identity_guide':
          return;
        default:
          // A link to the credential's own screen, where its action is confirmed.
          if ('tab' in action) setActiveTab?.(action.tab);
      }
    },
    [gatewayClient, selected, act, setActiveTab]
  );

  const saveBinding = useCallback(
    async (edit: BindEdit) => {
      if (!gatewayClient || !selected) return;
      setBinding({ ...edit, saving: true, error: null });
      try {
        await gatewayClient.updateGroupAPIKeyNetworks(edit.action.api_key_id, parseAllowedCidrsInput(edit.text));
        setBinding(null);
        setActionNotice(`The API key ${edit.action.api_key_name ?? edit.action.api_key_id} may now be used only from these networks.`);
        await refreshSelected(selected.id);
      } catch (e) {
        setBinding({ ...edit, saving: false, error: keyMintRefusal(e)?.text ?? errorMessage(e, 'The networks were not saved') });
      }
    },
    [gatewayClient, selected, refreshSelected]
  );

  const openShown = items.filter((i) => i.state === 'open');
  const togglePick = (id: string) =>
    setPicked((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const acknowledgePicked = useCallback(async () => {
    if (!gatewayClient || picked.size === 0) return;
    setBusy(true);
    setBulkResult(null);
    try {
      const ids = items.filter((i) => picked.has(i.id)).map((i) => i.id);
      const answer = await gatewayClient.bulkAcknowledgeAssuranceInbox(ids);
      const n = answer.acknowledged_now;
      setBulkResult(`${n} ${n === 1 ? 'finding' : 'findings'} acknowledged`);
      setPicked(new Set());
      await load();
    } catch (e) {
      setBulkResult(errorMessage(e, 'The findings were not acknowledged'));
    } finally {
      setBusy(false);
    }
  }, [gatewayClient, picked, items, load]);

  const evidenceLinks = useMemo(() => {
    if (!selected) return [];
    const ev = selected.evidence || {};
    const links: Array<{ label: string; tab: string }> = [];
    if (ev.drift_event_id && selected.ai_system_id) {
      links.push({
        label: 'View drift finding',
        tab: `ai-systems:${selected.ai_system_id}:signals`,
      });
    }
    if (selected.category === 'health_transition' && selected.ai_system_id) {
      links.push({
        label: 'View system health',
        tab: `ai-systems:${selected.ai_system_id}:signals`,
      });
    }
    // A composition finding is worked where it is drawn.
    if (selected.category === 'composition' && selected.ai_system_id) {
      links.push({
        label: 'View composition',
        tab: `ai-systems:${selected.ai_system_id}:composition`,
      });
    }
    if (ev.run_id) {
      links.push({ label: 'View runs', tab: 'ai-systems' });
    }
    // Agent findings link to the identity's Implementation.
    links.push(...agentInboxLinks(selected.category, ev, selected.ai_system_id));
    // Run policy findings link to the policies and the run's timeline.
    links.push(...runPolicyInboxLinks(selected.category, selected.ai_system_id, ev));
    // Identity findings link to where the key was used from, to what the
    // system needs to present its level, or to its exceptions.
    links.push(...identityInboxLinks(selected.category, selected.ai_system_id, ev, selected.fingerprint));
    // Evidence findings link to where they are worked.
    links.push(...evidenceInboxLinks(selected.category, ev));
    if (ev.proxy_log_id) {
      // The id must match a case in App.tsx's tab switch. One that does
      // not ('proxy-logs', say) renders a clickable link that does nothing —
      // an unhandled tab id is a silent no-op, not an error.
      links.push({ label: 'View proxy logs', tab: 'monitoring-proxy-logs' });
    }
    return links;
  }, [selected]);

  return (
    <div data-testid="assurance-inbox" className="bg-surface rounded-lg border">
      {/* Header */}
      <div className="px-4 py-3 border-b flex items-center justify-between">
        <div className="flex items-center space-x-2">
          <Inbox className="w-5 h-5 text-primary-600" />
          <h3 className="font-semibold text-default">Assurance Inbox</h3>
          {counts && (
            <span
              data-testid="inbox-open-critical"
              className={`px-2 py-0.5 rounded-full text-xs font-medium ${
                counts.open_critical > 0
                  ? 'bg-red-100 text-red-800'
                  : 'bg-surface-raised text-secondary'
              }`}
              title="Open critical items"
            >
              {counts.open_critical} critical
            </span>
          )}
          {counts && (
            <span className="text-xs text-muted">
              {counts.open} open · {counts.acknowledged} acknowledged
            </span>
          )}
        </div>
        <button
          onClick={() => void load()}
          className="p-1.5 text-muted hover:text-default rounded"
          title="Refresh"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      {/* Filters */}
      <div className="px-4 py-2 border-b flex items-center gap-2 flex-wrap text-sm">
        <select
          aria-label="State filter"
          value={stateFilter}
          onChange={(e) => setStateFilter(e.target.value as InboxState | 'unresolved')}
          className="px-2 py-1 border border-strong rounded-md text-sm"
        >
          <option value="unresolved">Open + acknowledged</option>
          <option value="open">Open</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="resolved">Resolved</option>
        </select>
        <select
          aria-label="Severity filter"
          value={severityFilter}
          onChange={(e) =>
            setSeverityFilter(e.target.value as InboxSeverity | 'actionable')
          }
          className="px-2 py-1 border border-strong rounded-md text-sm"
        >
          <option value="actionable">Warning + critical</option>
          <option value="critical">Critical</option>
          <option value="warning">Warning</option>
          <option value="info">Info (incl. warn-mode hits)</option>
        </select>
        <select
          aria-label="Category filter"
          value={categoryFilter}
          onChange={(e) => setCategoryFilter(e.target.value)}
          className="px-2 py-1 border border-strong rounded-md text-sm"
        >
          <option value="">All categories</option>
          {(categories ?? INBOX_CATEGORIES).map((c) => (
            <option key={c} value={c}>
              {inboxCategoryLabel(c)}
            </option>
          ))}
          {extensionCategories.map((c) => (
            <option key={c.name} value={c.name}>
              {inboxCategoryLabel(c.name, c.title)}
            </option>
          ))}
        </select>
        <select
          aria-label="Source filter"
          value={sourceFilter}
          onChange={(e) => setSourceFilter(e.target.value as InboxSourceFilter)}
          className="px-2 py-1 border border-strong rounded-md text-sm"
        >
          <option value="">All sources</option>
          <option value="native">Native (Brutor)</option>
          <option value="external">External (every partner)</option>
          {knownSources.map((name) => (
            <option key={name} value={`external:${name}`}>
              External: {name}
            </option>
          ))}
        </select>
        <span className="text-xs text-muted ml-auto">
          {items.length} shown{total > items.length ? ` of ${total}` : ''}
        </span>
      </div>

      {/* Bulk acknowledge */}
      {(openShown.length > 0 || bulkResult) && (
        <div className="px-4 py-2 border-b flex items-center gap-3 text-sm">
          {openShown.length > 0 && (
            <label className="flex items-center gap-2 text-secondary">
              <input
                type="checkbox"
                aria-label="Select every open finding shown"
                checked={openShown.every((i) => picked.has(i.id))}
                onChange={(e) => setPicked(e.target.checked ? new Set(openShown.map((i) => i.id)) : new Set())}
              />
              <span className="text-xs">All open</span>
            </label>
          )}
          {picked.size > 0 && (
            <RoleButton needs="assurance_inbox:manage"
              disabled={busy}
              onClick={() => void acknowledgePicked()}
              className="px-3 py-1 border border-strong text-secondary rounded-md text-sm hover:bg-surface-alt disabled:opacity-50"
            >
              Acknowledge selected ({picked.size})
            </RoleButton>
          )}
          {bulkResult && (
            <span className="text-xs text-secondary" data-testid="inbox-bulk-result">{bulkResult}</span>
          )}
        </div>
      )}

      {sourcesFailure && (
        <p className="px-4 py-1 text-xs text-amber-700" data-testid="inbox-sources-failure">
          The Source filter offers only the partners of the findings shown: {sourcesFailure}.
        </p>
      )}
      {categoriesFailure && (
        <p className="px-4 py-1 text-xs text-amber-700" data-testid="inbox-categories-failure">
          Only the built-in categories are offered: {categoriesFailure}.
        </p>
      )}

      {/* Body */}
      {error ? (
        <div className="p-4 text-sm text-red-700 bg-red-50">{error}</div>
      ) : loading && items.length === 0 ? (
        <div className="p-8 text-center text-muted text-sm">Loading…</div>
      ) : items.length === 0 ? (
        <div className="p-8 text-center" data-testid="inbox-empty">
          <CheckCircle className="w-8 h-8 text-green-500 mx-auto mb-2" />
          <p className="text-sm text-secondary">
            Nothing awaiting review with the current filters.
          </p>
        </div>
      ) : (
        <div className="divide-y divide-default max-h-[28rem] overflow-y-auto">
          {items.map((item) => (
            <div key={item.id} className="flex items-center hover:bg-surface-alt">
            <span className="pl-4 w-8 shrink-0">
              {item.state === 'open' && (
                <input
                  type="checkbox"
                  aria-label={`Select ${item.title}`}
                  checked={picked.has(item.id)}
                  onChange={() => togglePick(item.id)}
                />
              )}
            </span>
            <button
              onClick={() => void openDetail(item)}
              className="flex-1 min-w-0 text-left px-3 py-2.5 flex items-center gap-3"
              data-testid="inbox-row"
            >
              <span
                className={`px-2 py-0.5 rounded text-xs font-medium shrink-0 ${severityBadge(item.severity)}`}
              >
                {item.severity}
              </span>
              <CategoryChip category={item.category} title={item.category_title} />
              <SourceChip source={item.source} />
              <span className="text-sm text-default truncate flex-1 min-h-0 min-w-0">{item.title}</span>
              <ExemptMark exempt={item.health_exempt} />
              {item.occurrence_count > 1 && (
                <span className="text-xs text-muted shrink-0" title="Occurrences">
                  ×{item.occurrence_count}
                </span>
              )}
              <span
                className={`px-2 py-0.5 rounded text-xs shrink-0 ${stateBadge(item.state)}`}
              >
                {item.state}
              </span>
              <span className="text-xs text-muted shrink-0 hidden md:inline">
                {fmtTime(item.last_seen_at)}
              </span>
              <ChevronRight className="w-4 h-4 text-muted shrink-0" />
            </button>
            </div>
          ))}
        </div>
      )}

      {/* Detail drawer */}
      {selected && (
        <div className="modal-overlay">
          <div className="modal-content max-w-2xl" data-testid="inbox-detail">
            <div className="px-6 py-4 border-b flex items-start justify-between">
              <div>
                <div className="flex items-center gap-2 mb-1">
                  <span
                    className={`px-2 py-0.5 rounded text-xs font-medium ${severityBadge(selected.severity)}`}
                  >
                    {selected.severity}
                  </span>
                  <CategoryChip category={selected.category} title={selected.category_title} />
                  <SourceChip source={selected.source} />
                  <span
                    className={`px-2 py-0.5 rounded text-xs ${stateBadge(selected.state)}`}
                  >
                    {selected.state}
                  </span>
                </div>
                <h3 className="font-semibold text-default" data-testid="inbox-detail-title">{selected.title}</h3>
                {externalSourceName(selected.source) && (
                  <p className="text-xs text-amber-800 mt-1" data-testid="inbox-external-reported">
                    {externalReportedText(externalSourceName(selected.source) ?? '')}
                  </p>
                )}
                {selected.health_exempt && (
                  <p className="text-xs text-muted mt-1" data-testid="inbox-detail-health-exempt">
                    {HEALTH_EXEMPT_TEXT[0].toUpperCase() + HEALTH_EXEMPT_TEXT.slice(1)}: shown and notified, never counted in health or review debt.
                  </p>
                )}
                <p className="text-xs text-muted mt-1">
                  First seen {fmtTime(selected.first_seen_at)} · last{' '}
                  {fmtTime(selected.last_seen_at)} · ×{selected.occurrence_count}
                  {selected.ai_system_id && <> · system {selected.ai_system_id}</>}
                </p>
                <p className="text-xs text-secondary mt-1 flex items-center gap-1" data-testid="inbox-assignee">
                  <User className="w-3.5 h-3.5" />
                  {selected.assignee_admin ? `Assigned to ${selected.assignee_admin}` : 'Unassigned'}
                </p>
              </div>
              <button
                onClick={() => setSelected(null)}
                className="p-1 text-muted hover:text-default rounded"
                aria-label="Close"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            <div className="px-6 py-4 space-y-4">
              {actionError && (
                <div className="p-2 text-sm text-red-700 bg-red-50 rounded">
                  {actionError}
                </div>
              )}
              {actionNotice && (
                <p className="text-sm text-green-700" data-testid="inbox-action-notice">
                  {actionNotice}
                </p>
              )}

              {/* What the finding lets an administrator do about the credential */}
              {credentialActions.length > 0 && (
                <div data-testid="inbox-credential-actions">
                  <h4 className="text-sm font-medium text-default mb-1">Actions</h4>
                  <div className="flex gap-2 flex-wrap">
                    {credentialActions.map((a) =>
                      a.kind === 'workload_identity_guide' ? (
                        <a
                          key={a.kind}
                          href={a.href}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="px-3 py-1 border border-strong text-secondary rounded-md text-sm hover:bg-surface-alt inline-flex items-center gap-1"
                        >
                          {a.label} <ExternalLink className="w-3 h-3" />
                        </a>
                      ) : (
                        <button
                          key={`${a.kind}-${a.label}`}
                          type="button"
                          disabled={busy}
                          onClick={() => startAction(a)}
                          className={`px-3 py-1 border rounded-md text-sm disabled:opacity-50 ${
                            a.kind === 'revoke_key' || a.kind === 'integration_revoke'
                              ? 'border-red-300 text-red-700 hover:bg-red-50'
                              : 'border-strong text-secondary hover:bg-surface-alt'
                          }`}
                          data-testid={`inbox-action-${a.kind}`}
                        >
                          {a.label}
                        </button>
                      )
                    )}
                  </div>
                </div>
              )}

              {/* Evidence */}
              <div>
                <h4 className="text-sm font-medium text-default mb-1 flex items-center gap-1">
                  <Shield className="w-4 h-4" /> Evidence
                </h4>
                {isEvidenceInboxKind(selected.category) && (
                  <p className="text-xs text-secondary mb-1" data-testid="inbox-kind-meaning">
                    {EVIDENCE_INBOX_KINDS[selected.category].meaning}
                  </p>
                )}
                {selected.category === 'identity' && (
                  <p className="text-xs text-secondary mb-1" data-testid="inbox-identity-meaning">
                    {identityInboxMeaning(selected.evidence || {}, selected.fingerprint)}{' '}
                    <a href={WORKLOAD_IDENTITY_GUIDE_URL} target="_blank" rel="noopener noreferrer" className="text-primary-600 underline">
                      Move the system to workload identity
                    </a>
                  </p>
                )}
                {selected.category === 'identity' && <NetworkFindingDetail evidence={selected.evidence || {}} />}
                {selected.category === 'delegate_basis_nonconforming' && (
                  <DelegateBasisEvidence evidence={selected.evidence} />
                )}
                {selected.category === 'source_access' && (
                  <p className="text-xs text-secondary mb-1" data-testid="inbox-source-access-meaning">
                    {getString(selected.evidence || {}, 'summary') ?? ''}{' '}
                    The people these reads would name are left out of the source&apos;s documents until a
                    permission pass completes with the access; the item resolves itself then.
                  </p>
                )}
                {selected.category === 'provider_credential' && (
                  <p className="text-xs text-secondary mb-1" data-testid="inbox-provider-credential-meaning">
                    {getString(selected.evidence || {}, 'summary') ?? ''}
                  </p>
                )}
                <pre className="text-xs bg-surface-alt rounded p-2 overflow-x-auto">
                  {JSON.stringify(selected.evidence, null, 2)}
                </pre>
                {evidenceLinks.some((l) => opens(l.tab)) && (
                  <div className="mt-2 flex gap-2 flex-wrap">
                    {evidenceLinks.filter((l) => opens(l.tab)).map((l) => (
                      <button
                        key={l.tab + l.label}
                        onClick={() => setActiveTab?.(l.tab)}
                        className="text-xs text-primary-600 hover:text-primary-800 underline"
                      >
                        {l.label}
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {/* Trail */}
              <div>
                <h4 className="text-sm font-medium text-default mb-1 flex items-center gap-1">
                  <Clock className="w-4 h-4" /> History
                </h4>
                <ul className="text-xs text-secondary space-y-1">
                  {selected.events.map((e) => (
                    <li key={e.id} className="flex items-center gap-2">
                      <span className="text-muted w-36 shrink-0">{fmtTime(e.at)}</span>
                      <span className="font-medium">{e.event}</span>
                      {e.admin && (
                        <span className="flex items-center gap-1">
                          <User className="w-3 h-3" />
                          {e.admin}
                        </span>
                      )}
                      {e.detail && (
                        <span className="text-muted truncate">
                          {JSON.stringify(e.detail)}
                        </span>
                      )}
                    </li>
                  ))}
                </ul>
              </div>

              {selected.state === 'resolved' && (
                <div className="p-3 bg-green-50 rounded text-sm" data-testid="resolution">
                  <span className="font-medium text-green-800">
                    {selected.disposition}
                  </span>
                  <span className="text-green-700"> — {selected.resolution_note}</span>
                  <span className="text-muted">
                    {' '}
                    ({selected.resolved_by}, {fmtTime(selected.resolved_at)})
                  </span>
                </div>
              )}

              {/* Assign */}
              {selected.state !== 'resolved' && (
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <label htmlFor="inbox-assign-to" className="text-sm font-medium text-default shrink-0">
                      Assign to
                    </label>
                    <input
                      id="inbox-assign-to"
                      list="inbox-assignees"
                      value={assignTo}
                      onChange={(e) => setAssignTo(e.target.value)}
                      placeholder="User name"
                      className="flex-1 px-2 py-1 border border-strong rounded-md text-sm"
                    />
                    <datalist id="inbox-assignees">
                      {(assignees ?? []).map((name) => (
                        <option key={name} value={name} />
                      ))}
                    </datalist>
                    <RoleButton needs="assurance_inbox:manage"
                      disabled={busy || !assignTo.trim()}
                      onClick={() =>
                        gatewayClient &&
                        void act(
                          () => gatewayClient.assignAssuranceInboxItem(selected.id, assignTo.trim()),
                          selected.id
                        )
                      }
                      className="px-3 py-1 border border-strong text-secondary rounded-md text-sm hover:bg-surface-alt disabled:opacity-50"
                    >
                      Assign
                    </RoleButton>
                  </div>
                  {assigneesFailure && (
                    <p className="text-xs text-muted" data-testid="inbox-assignee-list-failure">
                      The tenant&apos;s administrators could not be listed ({assigneesFailure}): type a user name.
                    </p>
                  )}
                </div>
              )}

              {/* Resolve form */}
              {resolving && selected.state !== 'resolved' && (
                <div className="p-3 border rounded-md space-y-2" data-testid="resolve-form">
                  {disposition === 'expected' && credentialActions.find((a) => a.kind === 'expected')?.confirm && (
                    <p className="text-xs text-secondary" data-testid="resolve-expected-meaning">
                      {credentialActions.find((a) => a.kind === 'expected')?.confirm}
                    </p>
                  )}
                  <label className="block text-sm font-medium text-default">
                    Disposition
                  </label>
                  <select
                    aria-label="Disposition"
                    value={disposition}
                    onChange={(e) => setDisposition(e.target.value as InboxDisposition)}
                    className="w-full px-2 py-1.5 border border-strong rounded-md text-sm"
                  >
                    {INBOX_DISPOSITIONS.map((d) => (
                      <option key={d} value={d}>
                        {DISPOSITION_LABELS[d]}
                      </option>
                    ))}
                  </select>
                  <label className="block text-sm font-medium text-default">
                    Resolution note{' '}
                    <span className="text-muted font-normal">
                      (required — dispositions are report evidence)
                    </span>
                  </label>
                  <textarea
                    aria-label="Resolution note"
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                    rows={2}
                    className="w-full px-2 py-1.5 border border-strong rounded-md text-sm"
                    placeholder="What did you conclude, and why?"
                  />
                  <div className="flex gap-2">
                    <RoleButton needs="assurance_inbox:manage"
                      disabled={busy || !note.trim()}
                      onClick={() =>
                        gatewayClient &&
                        void act(
                          () =>
                            gatewayClient.resolveAssuranceInboxItem(
                              selected.id,
                              disposition,
                              note.trim()
                            ),
                          selected.id
                        )
                      }
                      className="px-3 py-1.5 bg-primary-500 text-white rounded-md text-sm disabled:opacity-50"
                    >
                      Record disposition
                    </RoleButton>
                    <button
                      onClick={() => setResolving(false)}
                      className="px-3 py-1.5 border border-strong text-secondary rounded-md text-sm"
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              )}
            </div>

            {/* Actions */}
            <div className="px-6 py-3 border-t flex items-center gap-2">
              {selected.state === 'open' && (
                <RoleButton needs="assurance_inbox:manage"
                  disabled={busy}
                  onClick={() =>
                    gatewayClient &&
                    void act(
                      () => gatewayClient.acknowledgeAssuranceInboxItem(selected.id),
                      selected.id
                    )
                  }
                  className="px-3 py-1.5 border border-strong text-secondary rounded-md text-sm hover:bg-surface-alt disabled:opacity-50"
                >
                  Acknowledge
                </RoleButton>
              )}
              {selected.state !== 'resolved' && !resolving && (
                <RoleButton needs="assurance_inbox:manage"
                  disabled={busy}
                  onClick={() => setResolving(true)}
                  className="px-3 py-1.5 bg-primary-500 text-white rounded-md text-sm hover:bg-primary-600 disabled:opacity-50"
                >
                  Resolve…
                </RoleButton>
              )}
              {selected.state === 'resolved' && (
                <RoleButton needs="assurance_inbox:manage"
                  disabled={busy}
                  onClick={() => {
                    const reason = window.prompt('Reason for reopening?');
                    if (reason && reason.trim() && gatewayClient) {
                      void act(
                        () =>
                          gatewayClient.reopenAssuranceInboxItem(
                            selected.id,
                            reason.trim()
                          ),
                        selected.id
                      );
                    }
                  }}
                  className="px-3 py-1.5 border border-strong text-secondary rounded-md text-sm hover:bg-surface-alt disabled:opacity-50 flex items-center gap-1"
                >
                  <RotateCcw className="w-3.5 h-3.5" /> Reopen
                </RoleButton>
              )}
              {selected.severity === 'critical' && selected.state !== 'resolved' && !selected.health_exempt && (
                <span className="ml-auto text-xs text-red-700 flex items-center gap-1">
                  <AlertTriangle className="w-3.5 h-3.5" />
                  Counts toward review debt until resolved
                </span>
              )}
            </div>
          </div>
        </div>
      )}

      {confirming && (
        <ConfirmationDialog
          title={confirming.action.label}
          message={confirming.action.confirm ?? ''}
          variant={confirming.action.kind === 'revoke_key' ? 'danger' : 'warning'}
          confirmLabel={confirming.action.label}
          onConfirm={() => {
            const { run } = confirming;
            setConfirming(null);
            void run();
          }}
          onCancel={() => setConfirming(null)}
        />
      )}

      {rotating && (
        <RotateKeyModal
          apiKey={{ id: rotating.api_key_id, name: rotating.api_key_name ?? rotating.api_key_id }}
          onClose={() => setRotating(null)}
          onRotated={() => setActionNotice(`The API key ${rotating.api_key_name ?? rotating.api_key_id} was rotated. Resolve the finding when every client has moved to the new key.`)}
        />
      )}

      {binding && (() => {
        const cidrs = parseAllowedCidrsInput(binding.text);
        const problems = cidrs ? validateAllowedCidrs(cidrs) : [];
        return (
          <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-[70]" role="dialog" aria-label="Bind key to networks">
            <div className="bg-surface rounded-lg shadow-xl max-w-lg w-full mx-4 p-6 space-y-4">
              <h3 className="text-lg font-semibold text-default">
                Bind {binding.action.api_key_name ?? binding.action.api_key_id} to networks
              </h3>
              <p className="text-sm text-secondary">
                The networks this finding names are filled in. Saving replaces the networks the key may be used from: every
                other address is refused. A network-bound key of an AI System in production must be at least as narrow as the
                tenant requires (the Control Plane refuses a wider one, and says so).
              </p>
              {binding.error && (
                <p className="text-sm text-red-700" data-testid="inbox-bind-error">{binding.error}</p>
              )}
              <AllowedCidrsField
                id="inbox-bind-cidrs"
                value={binding.text}
                onChange={(text) => setBinding({ ...binding, text, error: null })}
                problems={problems}
              />
              <div className="flex justify-end gap-2">
                <button type="button" onClick={() => setBinding(null)} className="px-4 py-2 border border-strong text-secondary rounded-lg text-sm">
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={binding.saving || problems.length > 0 || !cidrs || cidrs.length === 0}
                  onClick={() => void saveBinding(binding)}
                  className="px-4 py-2 bg-primary-600 text-white rounded-lg hover:bg-primary-700 text-sm disabled:opacity-50"
                >
                  Save networks
                </button>
              </div>
            </div>
          </div>
        );
      })()}
    </div>
  );
};

export default AssuranceInbox;
