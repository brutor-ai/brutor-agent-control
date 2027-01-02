/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Agent Card editor with left-navbar tabs, matching the shape that
 * lands in `agent_cards` (DB model). Sections map one-for-one to the
 * denormalised v1.0 columns:
 *
 *   General          — name, version, description, source_url, enabled
 *   Interfaces       — supportedInterfaces[]  (card_json)
 *   Capabilities     — agent_card_capabilities (one-to-many)
 *   Extensions       — capabilities.extensions[]  (card_json)
 *   Signing          — trust_tier, signatures[] + v0.3 legacy fields
 *   Access Control   — resource-group bindings (resource_group_agent_cards)
 *   Advanced         — raw card_json editor (expert)
 *
 * Sign / revoke live on the `Signing` tab and are fire-and-forget —
 * they hit the admin API directly and re-load the card state after.
 */

import React, { useEffect, useMemo, useState } from 'react';
import {
    AlertCircle,
    Check,
    Copy,
    FileCode2,
    FileSignature,
    Layers,
    Loader,
    Network,
    Plug,
    Settings,
    Shield,
    ShieldCheck,
    Gauge,
    Users,
    X,
    XCircle,
    FileClock,
    Coins,
} from 'lucide-react';
import AuditInfoTab from '../common/AuditInfoTab';
import AddressReach from '../common/AddressReach';

import { useGateway } from '../../hooks/useGateway';
import FactSourceTrustToggle from '../common/FactSourceTrustToggle';
// Tenant-wide per-card Limits/Policies reuse the classic RG A2A forms (DRY).
import A2ALimitsForm from '../groups/subtabs/A2ALimitsForm';
import A2AGovernanceForm from '../groups/subtabs/A2AGovernanceForm';
import type {
    AgentCardCapabilityHandlerType,
    AgentCardCapabilityResponse,
    AgentCardDetailResponse,
    AgentCardTrustTier,
    RiskClass,
} from '../../lib/a2aTypes';
import { RISK_CLASSES } from '../../lib/a2aTypes';
import {
    emptySkillDraft,
    publishedSkills,
    skillDrafts,
    skillSettingsOf,
    withV1Members,
    type SkillDraft,
} from '../../lib/agentCardSkills';
import type { A2AGovernance, GroupHierarchyTree } from '../../lib/groupTypes';
import type { GuardrailConfigResponse } from '../../lib/guardrailTypes';
import HierarchicalGroupSelector from '../common/HierarchicalGroupSelector';
import { TABLE_THEAD, TABLE_TH_TYPE, TABLE_TBODY } from '../ui/tableStyles';
import { errorMessage, getArray, getString } from '../../lib/narrow';
import { serverRefusal } from '../../lib/serverRefusal';
import {
    readSigningKeys,
    signingKeysRowOfRefusal,
    validateSigningKeySet,
    type OutcomeSigningJwks,
} from '../../lib/outcomeSigningKeys';
import { OutcomeSigningKeysEditor, type SigningKeysRefusal } from './OutcomeSigningKeysEditor';
import { servingAgentOptions, servingAgentRefusal, type ServingAgentOption } from '../../lib/servingAgent';
import { asyncHandler } from '../../lib/asyncSafe';
import ReadFailureNotice from '../common/ReadFailureNotice';
import type { ReadFailure } from '../../hooks/useRead';
import { governanceApprovalTimeoutProblem } from '../../lib/approvalTimeout';
import { withoutRefused } from '../../lib/refusedSettings';
import { TASK_PRICING_INVALID, pricingRefusalOf, type PricingRefusal } from '../../lib/declaredPrices';
import { buildTaskTable, hasProblems, taskTableModel, withItems, type TaskTableModel } from '../../lib/priceTableModel';
import TaskPricingEditor from './TaskPricingEditor';
import { RoleButton } from '../common/RoleButton';

// ─── Types + constants ──────────────────────────────────────────────────────

type TabId =
    | 'general'
    | 'audit'
    | 'interfaces'
    | 'capabilities'
    | 'extensions'
    | 'signing'
    | 'access'
    | 'limits'
    | 'policies'
    | 'pricing'
    | 'guardrails'
    | 'advanced';

const TABS: { id: TabId; label: string; icon: React.ReactNode }[] = [
    { id: 'general', label: 'General', icon: <Settings className="w-4 h-4" /> },
    { id: 'audit', label: 'Audit Info', icon: <FileClock className="w-4 h-4" /> },
    { id: 'access', label: 'Access Control', icon: <Users className="w-4 h-4" /> },
    { id: 'interfaces', label: 'Interfaces', icon: <Network className="w-4 h-4" /> },
    { id: 'capabilities', label: 'Capabilities', icon: <Layers className="w-4 h-4" /> },
    { id: 'extensions', label: 'Extensions', icon: <Plug className="w-4 h-4" /> },
    { id: 'signing', label: 'Signing', icon: <ShieldCheck className="w-4 h-4" /> },
    { id: 'limits', label: 'Limits', icon: <Gauge className="w-4 h-4" /> },
    { id: 'policies', label: 'Policies', icon: <Shield className="w-4 h-4" /> },
    { id: 'pricing', label: 'Task pricing', icon: <Coins className="w-4 h-4" /> },
    // Read-only inheritance hint surfacing the policies
    // that will fire on this card's inbound + outbound A2A traffic.
    { id: 'guardrails', label: 'Guardrails', icon: <Shield className="w-4 h-4" /> },
    { id: 'advanced', label: 'Advanced', icon: <FileCode2 className="w-4 h-4" /> },
];

/** Handler-type dropdown values — kept in lockstep with the Rust
 *  `HANDLER_TYPE_*` constants. No handler: the capability is declared, and
 *  the gateway refuses an inbound call to it (it never acknowledges a call
 *  it did not carry out). */
const HANDLER_TYPES: Array<{ value: AgentCardCapabilityHandlerType | ''; label: string }> = [
    { value: '', label: 'No handler — inbound calls are refused' },
    { value: 'skill', label: 'skill — dispatch to a skill' },
];

/** A card skill and the gateway's settings of it (`lib/agentCardSkills`). */
type CapabilityDraft = SkillDraft;

interface InterfaceDraft {
    url: string;
    protocolBinding: string;
    protocolVersion: string;
}

interface ExtensionDraft {
    uri: string;
    description: string;
    required: boolean;
}

// ─── Component ──────────────────────────────────────────────────────────────

interface Props {
    initial: AgentCardDetailResponse | null;
    groupTree?: GroupHierarchyTree[];
    groupsLoading?: boolean;
    /** The read of the resource groups failed: the Access tab says so where it would say there are none. */
    groupsFailure?: ReadFailure | null;
    onRetryGroups?: () => void;
    onClose: () => void;
    onSaved: () => void;
}

export const AgentCardEditDialog: React.FC<Props> = ({
    initial,
    groupTree,
    groupsLoading,
    groupsFailure,
    onRetryGroups,
    onClose,
    onSaved,
}) => {
    const { gatewayClient } = useGateway();
    const [activeTab, setActiveTab] = useState<TabId>('general');
    const [saving, setSaving] = useState(false);
    const [signing, setSigning] = useState(false);
    const [revoking, setRevoking] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [actionMessage, setActionMessage] = useState<string | null>(null);
    const isEdit = !!initial;

    // General fields
    const [name, setName] = useState(initial?.name || '');
    const [version, setVersion] = useState(initial?.version || '1.0.0');
    const [description, setDescription] = useState(initial?.description || '');
    const [sourceUrl, setSourceUrl] = useState(initial?.source_url || '');
    const [enabled, setEnabled] = useState<boolean>(initial?.enabled ?? true);
    // Where the agent is hosted: the gateway's setting, never in the card.
    const [region, setRegion] = useState(initial?.region || '');
    // The keys the agent signs its outcome basis with; sent with the save when they changed.
    const storedSigningKeys = useMemo(() => readSigningKeys(initial), [initial]);
    const [signingKeys, setSigningKeys] = useState<OutcomeSigningJwks | null>(storedSigningKeys);
    const [signingRefusal, setSigningRefusal] = useState<SigningKeysRefusal | null>(null);
    const changeSigningKeys = (next: OutcomeSigningJwks | null) => {
        setSigningKeys(next);
        setSigningRefusal(null);
    };
    // The card's own rule for an unsigned card: 'inherit' follows the tenant's.
    const [requireSigned, setRequireSigned] = useState<RequireSignedChoice>(
        initial?.require_signed_cards == null ? 'inherit' : initial.require_signed_cards ? 'require' : 'allow',
    );
    // Tenant-wide default Limits / Policies (min-wins with each Resource Group).
    const [tenantLimits, setTenantLimits] = useState<Record<string, any>>(
        (initial?.tenant_limits as Record<string, any>) || {},
    );
    const [tenantGovernance, setTenantGovernance] = useState<A2AGovernance>(initial?.tenant_governance ?? {});

    // Card JSON backing store — the dialog's "source of truth" for the
    // v1.0 fields we don't denormalise into dedicated inputs.
    const [cardJson, setCardJson] = useState<Record<string, unknown>>(
        initial?.card_json || { name: '', version: '1.0.0' },
    );
    const [rawJsonDraft, setRawJsonDraft] = useState(
        JSON.stringify(initial?.card_json || {}, null, 2),
    );
    const [rawJsonError, setRawJsonError] = useState<string | null>(null);

    // Capabilities (denormalised)
    const [capabilities, setCapabilities] = useState<CapabilityDraft[]>(() =>
        skillDrafts(initial),
    );

    // v1.0 interfaces + extensions lifted from card_json
    const [interfaces, setInterfaces] = useState<InterfaceDraft[]>(() =>
        extractInterfaces(initial?.card_json),
    );
    const [extensions, setExtensions] = useState<ExtensionDraft[]>(() =>
        extractExtensions(initial?.card_json),
    );

    // The agent identity that serves this card's agent ('' for none), and
    // the tenant's identities to pick it from.
    const storedServingAgent = initial?.serving_agent_id ?? '';
    const [servingAgentId, setServingAgentId] = useState(storedServingAgent);
    const [servingAgents, setServingAgents] = useState<ServingAgentOption[] | null>(null);
    const [servingAgentsError, setServingAgentsError] = useState<string | null>(null);
    useEffect(() => {
        let cancelled = false;
        void Promise.resolve()
            .then(() => gatewayClient.listAgentIdentities())
            .then(
                (answer) => {
                    if (cancelled) return;
                    setServingAgents(servingAgentOptions(answer.agents ?? []));
                    setServingAgentsError(null);
                },
                (err: unknown) => {
                    if (!cancelled) setServingAgentsError(errorMessage(err, 'The agent identities could not be read'));
                },
            );
        return () => {
            cancelled = true;
        };
    }, [gatewayClient]);

    // Access-control — resource groups
    const [selectedGroupIds, setSelectedGroupIds] = useState<string[]>(
        initial?.group_ids || [],
    );

    // Declared task prices, as edited on the Task pricing tab: sent only
    // when touched (the stored table is the Control Plane's normalised
    // form, not what an operator sends).
    const [taskPricing, setTaskPricing] = useState<TaskTableModel>(() =>
        taskTableModel(initial?.task_pricing ?? null, cardSkillIds(initial?.card_json)),
    );
    const [taskPricingTouched, setTaskPricingTouched] = useState(false);
    const [taskPricingRefusal, setTaskPricingRefusal] = useState<PricingRefusal | null>(null);

    // Keep name/version in sync with card_json. Admins expect the
    // top-level inputs to drive what's stored on disk; otherwise two
    // sources of truth silently drift apart.
    useEffect(() => {
        setCardJson(prev => ({
            ...(prev || {}),
            name: name || (prev as any)?.name || '',
            version: version || (prev as any)?.version || '1.0.0',
            description: description || (prev as any)?.description || undefined,
        }));
    }, [name, version, description]);

    // Merge interfaces/extensions/capabilities back into card_json on
    // every relevant edit — the wire card emitted to the server must
    // include what the admin edited on dedicated tabs, not just what
    // they pasted on the Raw JSON tab.
    const composedCardJson = useMemo(
        () => composeCardJson(cardJson, interfaces, extensions, capabilities),
        [cardJson, interfaces, extensions, capabilities],
    );

    useEffect(() => {
        // Keep the raw editor hydrated with the composed view so users
        // opening Advanced after editing other tabs see the real payload.
        setRawJsonDraft(JSON.stringify(composedCardJson, null, 2));
    }, [composedCardJson]);

    // The rows follow the card's skills as edited: a skill the card gains
    // gets a row (on the default); one it loses keeps its row, as not
    // discovered.
    const skillIdsKey = cardSkillIds(composedCardJson).join('\n');
    const shownTaskPricing = useMemo(
        () => ({ ...taskPricing, skills: withItems(taskPricing.skills, skillIdsKey === '' ? [] : skillIdsKey.split('\n')) }),
        [taskPricing, skillIdsKey],
    );
    const builtTaskPricing = useMemo(() => buildTaskTable(shownTaskPricing), [shownTaskPricing]);
    const taskPricingValid = !hasProblems(builtTaskPricing);

    // An approval timeout the Control Plane refuses is not sent: Save stays off while there is one.
    const timeoutProblem = governanceApprovalTimeoutProblem(tenantGovernance);

    // ── Save ────────────────────────────────────────────────────────────────
    const save = async () => {
        if (!gatewayClient) return;
        if (timeoutProblem !== null) {
            setError(timeoutProblem);
            setActiveTab('policies');
            return;
        }
        if (!name.trim()) {
            setError('Name is required.');
            setActiveTab('general');
            return;
        }

        // If the admin made changes on the Advanced tab, honour those
        // verbatim — otherwise use the composed view so tab edits win.
        let payloadCard = composedCardJson;
        if (rawJsonDraft && rawJsonDraft.trim().length > 0) {
            try {
                const parsed = JSON.parse(rawJsonDraft);
                if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                    payloadCard = parsed;
                } else {
                    setError('Raw JSON must be a JSON object.');
                    setActiveTab('advanced');
                    return;
                }
            } catch (e) {
                setError(`Raw JSON is invalid: ${errorMessage(e, 'parse error')}`);
                setActiveTab('advanced');
                return;
            }
        }

        if (taskPricingTouched && !taskPricingValid) {
            setActiveTab('pricing');
            return;
        }
        // Keys the Control Plane would refuse are not sent.
        const keysProblem = validateSigningKeySet(signingKeys);
        if (keysProblem) {
            setSigningRefusal({ row: signingKeysRowOfRefusal(keysProblem.field), message: keysProblem.message });
            setActiveTab('general');
            return;
        }

        setSaving(true);
        setError(null);
        setTaskPricingRefusal(null);
        setSigningRefusal(null);
        try {
            let cardId: string;
            if (isEdit && initial) {
                // The prices first: a refused table saves nothing of the card.
                if (taskPricingTouched) {
                    await gatewayClient.setA2AAgentCardTaskPricing(initial.id, builtTaskPricing.table);
                }
                if (JSON.stringify(signingKeys) !== JSON.stringify(storedSigningKeys)) {
                    try {
                        await gatewayClient.setA2AAgentCardOutcomeSigningKeys(initial.id, signingKeys);
                    } catch (e) {
                        const refusal = serverRefusal(e);
                        if (refusal?.code !== 'outcome_signing_jwks_invalid') throw e;
                        const field = getString(refusal.context, 'field') ?? '';
                        setSigningRefusal({ row: signingKeysRowOfRefusal(field), message: refusal.message ?? errorMessage(e, 'The keys were refused.') });
                        setActiveTab('general');
                        return;
                    }
                }
                const card = {
                    name,
                    version,
                    description: description || null,
                    card_json: payloadCard,
                    enabled,
                    tenant_limits: withoutRefused('a2a_limits', tenantLimits),
                    tenant_governance: tenantGovernance,
                    ...requireSignedUpdate(requireSigned),
                    // The gateway's settings, beside the card: the whole map.
                    skill_settings: skillSettingsOf(capabilities),
                    region: region.trim() || null,
                };
                // The serving agent is sent only when it changed: null unbinds it.
                if (servingAgentId !== storedServingAgent) {
                    await gatewayClient.updateA2AAgentCard(initial.id, card, { serving_agent_id: servingAgentId || null });
                } else {
                    await gatewayClient.updateA2AAgentCard(initial.id, card);
                }
                cardId = initial.id;
            } else {
                const created = await gatewayClient.createA2AAgentCard({
                    name,
                    version,
                    description: description || null,
                    source_url: sourceUrl || null,
                    card_json: payloadCard,
                    // The create names it: a card made with Enabled off
                    // is stored disabled by the one request.
                    enabled,
                    ...(taskPricingTouched && builtTaskPricing.table ? { task_pricing: builtTaskPricing.table } : {}),
                    ...(signingKeys ? { outcome_signing_jwks: signingKeys } : {}),
                    ...(servingAgentId ? { serving_agent_id: servingAgentId } : {}),
                    require_signed_cards: requireSigned === 'inherit' ? null : requireSigned === 'require',
                    skill_settings: skillSettingsOf(capabilities),
                    region: region.trim() || null,
                });
                cardId = created.id;
            }
            // Always rewrite the full set of group bindings — unsetting
            // works as "pass an empty array".
            if (groupTree && groupTree.length > 0) {
                await gatewayClient.setA2AAgentCardGroups(cardId, selectedGroupIds);
            }
            onSaved();
        } catch (e) {
            const refused = pricingRefusalOf(e, TASK_PRICING_INVALID);
            if (refused) {
                setTaskPricingRefusal(refused);
                setActiveTab('pricing');
            }
            const refusedServingAgent = servingAgentRefusal(e);
            if (refusedServingAgent) {
                setError(refusedServingAgent);
                setActiveTab('general');
                return;
            }
            // A refusal of the keys at creation is shown with the keys.
            const refusal = serverRefusal(e);
            if (!isEdit && refusal?.code === 'outcome_signing_jwks_invalid') {
                const field = getString(refusal.context, 'field') ?? '';
                setSigningRefusal({ row: signingKeysRowOfRefusal(field), message: refusal.message ?? errorMessage(e, 'The keys were refused.') });
                setActiveTab('general');
            } else {
                setError(errorMessage(e, 'Save failed.'));
            }
        } finally {
            setSaving(false);
        }
    };

    // ── Sign / revoke (only available on existing cards) ────────────────────
    const handleSign = async () => {
        if (!gatewayClient || !initial) return;
        setSigning(true);
        setError(null);
        setActionMessage(null);
        try {
            await gatewayClient.signA2AAgentCard(initial.id, {});
            setActionMessage('Card signed with the tenant\'s card signing keys.');
            // Reload callers' view; the parent fetches fresh state on onSaved.
            onSaved();
        } catch (e) {
            setError(errorMessage(e, 'Sign failed.'));
        } finally {
            setSigning(false);
        }
    };

    const handleVerifyPartner = async () => {
        if (!gatewayClient || !initial) return;
        setSigning(true);
        setError(null);
        setActionMessage(null);
        try {
            const after = await gatewayClient.verifyA2APartnerCard(initial.id);
            setActionMessage(
                after.trust_tier === 'partner_signed'
                    ? `The partner's signature verified with key ${after.signature_kid ?? ''}.`
                    : 'The partner\'s signature did not verify: the card is unsigned.',
            );
            onSaved();
        } catch (e) {
            setError(errorMessage(e, 'Verification failed.'));
        } finally {
            setSigning(false);
        }
    };

    const handleRevoke = async () => {
        if (!gatewayClient || !initial) return;
        const reason = window.prompt(
            'Enter a revocation reason (audited, cannot be undone):',
            '',
        );
        if (!reason || !reason.trim()) return;
        setRevoking(true);
        setError(null);
        setActionMessage(null);
        try {
            await gatewayClient.revokeA2AAgentCard(initial.id, {
                reason: reason.trim(),
            });
            setActionMessage('Card revoked.');
            onSaved();
        } catch (e) {
            setError(errorMessage(e, 'Revoke failed.'));
        } finally {
            setRevoking(false);
        }
    };

    // ── Render ──────────────────────────────────────────────────────────────
    const renderTab = () => {
        switch (activeTab) {
            case 'audit':
                return (
                    <AuditInfoTab
                        // The card's version is edited on General, where it
                        // sits next to the name because it is published in
                        // the card JSON clients read. Offering a second
                        // input for the same field here would let an
                        // operator change it in one place and save from the
                        // other.
                        versionHidden
                        versionDerivedFrom="General tab"
                        meta={{
                            created_by: initial?.created_by,
                            created_at: initial?.created_at,
                            updated_by: initial?.updated_by,
                            updated_at: initial?.updated_at,
                        }}
                        isNew={!initial}
                    />
                );
            case 'general':
                return (
                    <div className="space-y-4">
                    <GeneralTab
                        name={name}
                        setName={setName}
                        version={version}
                        setVersion={setVersion}
                        description={description}
                        setDescription={setDescription}
                        sourceUrl={sourceUrl}
                        setSourceUrl={setSourceUrl}
                        region={region}
                        setRegion={setRegion}
                        enabled={enabled}
                        setEnabled={setEnabled}
                        initial={initial}
                        signingKeys={signingKeys}
                        setSigningKeys={changeSigningKeys}
                        signingRefusal={signingRefusal}
                        servingAgent={
                            <ServingAgentField
                                value={servingAgentId}
                                stored={storedServingAgent}
                                options={servingAgents}
                                loadError={servingAgentsError}
                                onChange={setServingAgentId}
                            />
                        }
                    />
                    {initial && (
                        <FactSourceTrustToggle
                            kind="a2a"
                            trusted={initial.trusted_fact_source ?? false}
                            onSave={(value) => gatewayClient.setAgentCardFactTrust(initial.id, value)}
                        />
                    )}
                    </div>
                );
            case 'interfaces':
                return (
                    <InterfacesTab interfaces={interfaces} setInterfaces={setInterfaces} />
                );
            case 'capabilities':
                return (
                    <CapabilitiesTab
                        capabilities={capabilities}
                        setCapabilities={setCapabilities}
                    />
                );
            case 'extensions':
                return (
                    <ExtensionsTab extensions={extensions} setExtensions={setExtensions} />
                );
            case 'signing':
                return (
                    <SigningTab
                        initial={initial}
                        onSign={asyncHandler(handleSign, 'sign')}
                        onRevoke={asyncHandler(handleRevoke, 'revoke')}
                        onVerifyPartner={asyncHandler(handleVerifyPartner, 'verify partner')}
                        signing={signing}
                        revoking={revoking}
                        requireSigned={requireSigned}
                        setRequireSigned={setRequireSigned}
                    />
                );
            case 'access':
                return (
                    <AccessControlTab
                        groupTree={groupTree || []}
                        groupsLoading={!!groupsLoading}
                        groupsFailure={groupsFailure}
                        onRetryGroups={onRetryGroups}
                        selectedGroupIds={selectedGroupIds}
                        setSelectedGroupIds={setSelectedGroupIds}
                    />
                );
            case 'limits':
                return (
                    <div className="space-y-4">
                        <p className="text-sm text-secondary" data-testid="card-limits-help">
                            The limits of this card. The gateway enforces them on every call that
                            addresses the card, together with the limits of the caller&apos;s groups:
                            a call has to fit all of them.
                        </p>
                        <A2ALimitsForm value={tenantLimits} onChange={setTenantLimits} />
                    </div>
                );
            case 'policies':
                return (
                    <div className="space-y-4">
                        <p className="text-sm text-secondary" data-testid="card-policies-help">
                            The policy of this card. The gateway applies it to every call that
                            addresses the card, together with the policy of the caller&apos;s group and
                            of every group above it. Each is judged on its own and the strictest
                            verdict wins.
                        </p>
                        <A2AGovernanceForm value={tenantGovernance} onChange={setTenantGovernance} />
                    </div>
                );
            case 'pricing':
                return (
                    <TaskPricingEditor
                        model={shownTaskPricing}
                        built={builtTaskPricing}
                        onModelChange={(next) => {
                            setTaskPricing(next);
                            setTaskPricingTouched(true);
                            setTaskPricingRefusal(null);
                        }}
                        unknownSkills={initial?.task_pricing_unknown_skills ?? []}
                        refusal={taskPricingRefusal}
                        storedRate={initial?.task_pricing?.declared?.rate ?? null}
                        storedCurrency={initial?.task_pricing?.declared?.currency ?? initial?.task_pricing?.currency}
                    />
                );
            case 'guardrails':
                return <InheritedGuardrailsTab selectedGroupIds={selectedGroupIds} />;
            case 'advanced':
                return (
                    <AdvancedTab
                        rawJson={rawJsonDraft}
                        setRawJson={setRawJsonDraft}
                        parseError={rawJsonError}
                        setParseError={setRawJsonError}
                    />
                );
            default:
                return null;
        }
    };

    return (
        <div className="fixed inset-0 bg-black/50 z-50 flex items-center justify-center p-4">
            <div className="bg-surface rounded-xl shadow-2xl w-full max-w-5xl max-h-[90vh] flex flex-col">
                {/* Header */}
                <div className="flex items-center justify-between px-6 py-4 border-b border-default">
                    <div>
                        <h2 className="text-lg font-semibold text-default">
                            {isEdit && initial
                                ? `Edit Agent Card: ${initial.name}`
                                : 'New Agent Card'}
                        </h2>
                        <p className="text-xs text-muted mt-0.5">
                            Configure how Brutor publishes this agent card and dispatches
                            invocations to its capabilities.
                        </p>
                    </div>
                    <button
                        onClick={onClose}
                        className="p-1 text-muted hover:text-secondary rounded"
                        aria-label="Close"
                    >
                        <X className="w-5 h-5" />
                    </button>
                </div>

                {/* Body */}
                <div className="flex flex-1 min-h-0 min-w-0">
                    <nav className="w-52 border-r border-default py-3 overflow-y-auto flex-shrink-0">
                        {TABS.map(tab => (
                            <button
                                key={tab.id}
                                onClick={() => setActiveTab(tab.id)}
                                className={`w-full flex items-center gap-2 px-4 py-2 text-sm transition-colors ${
                                    activeTab === tab.id
                                        ? 'bg-primary-50 text-primary-700 font-medium border-r-2 border-primary-500'
                                        : 'text-secondary hover:bg-surface-alt hover:text-default'
                                }`}
                            >
                                {tab.icon}
                                {tab.label}
                            </button>
                        ))}
                    </nav>
                    <div className="scroll-region p-6">{renderTab()}</div>
                </div>

                {/* Footer */}
                <div className="flex items-center justify-between px-6 py-4 border-t border-default">
                    <div className="flex-1 mr-4 min-h-0 min-w-0">
                        {error && (
                            <div className="flex items-start gap-2 text-sm text-red-700">
                                <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
                                <p>{error}</p>
                            </div>
                        )}
                        {!error && actionMessage && (
                            <p className="text-sm text-green-700">{actionMessage}</p>
                        )}
                    </div>
                    <div className="flex items-center gap-3">
                        <button
                            onClick={onClose}
                            className="px-4 py-2 text-sm text-secondary hover:text-default hover:bg-surface-raised rounded-lg transition-colors"
                        >
                            Cancel
                        </button>
                        <RoleButton needs="a2a:card:update"
                            onClick={asyncHandler(save, 'click')}
                            disabled={saving || timeoutProblem !== null || (taskPricingTouched && !taskPricingValid)}
                            title={timeoutProblem ?? (taskPricingTouched && !taskPricingValid ? 'A price on the Task pricing tab is not valid' : undefined)}
                            className="inline-flex items-center gap-1.5 px-4 py-2 bg-primary-500 hover:bg-primary-600 text-white rounded-lg text-sm disabled:opacity-50"
                        >
                            {saving && <Loader className="w-3.5 h-3.5 animate-spin" />}
                            {isEdit ? 'Save Changes' : 'Create Card'}
                        </RoleButton>
                    </div>
                </div>
            </div>
        </div>
    );
};

/** The ids of the skills a card publishes (`skills[*].id` of its JSON). */
function cardSkillIds(cardJson: unknown): string[] {
    return (getArray(cardJson, 'skills') ?? []).flatMap((skill) => {
        const id = getString(skill, 'id');
        return id ? [id] : [];
    });
}

// ─── Tabs ───────────────────────────────────────────────────────────────────

/**
 * The agent identity that serves the card's agent. A delegation to the card
 * is bound to that identity's principal, so the gateway holds the delegate
 * to the delegation depth it was called at.
 */
const ServingAgentField: React.FC<{
    value: string;
    /** The identity the card names now ('' for none). */
    stored: string;
    /** The identities that may serve; null until read. */
    options: ServingAgentOption[] | null;
    loadError: string | null;
    onChange: (id: string) => void;
}> = ({ value, stored, options, loadError, onChange }) => {
    // A stored identity the list does not offer (deleted or revoked since) stays visible.
    const offered = options ?? [];
    const missing = [stored, value].filter((id, i, all) => id && all.indexOf(id) === i && !offered.some((o) => o.id === id));
    return (
        <FormRow label="Serving agent identity">
            <select
                value={value}
                onChange={(e) => onChange(e.target.value)}
                className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-sm"
                data-testid="serving-agent-picker"
            >
                <option value="">None</option>
                {offered.map((o) => (
                    <option key={o.id} value={o.id}>
                        {o.label}
                    </option>
                ))}
                {missing.map((id) => (
                    <option key={id} value={id}>
                        {options ? `${id} (not a live identity)` : id}
                    </option>
                ))}
            </select>
            <p className="mt-1 text-xs text-muted" data-testid="serving-agent-help">
                The agent identity that answers for this card&apos;s agent. A delegation to this card is bound to it, so the
                gateway holds the delegate to the delegation depth it was called at, and a depth limit stays in force down the
                chain.
            </p>
            {!value && (
                <p className="mt-1 text-xs text-amber-700" data-testid="serving-agent-none">
                    With none, a delegation to this card is refused wherever a delegation depth limit applies.
                </p>
            )}
            {loadError && (
                <p className="mt-1 text-xs text-red-700" data-testid="serving-agent-unreadable">
                    {loadError}: the identities cannot be offered, and the one named is kept.
                </p>
            )}
        </FormRow>
    );
};

const GeneralTab: React.FC<{
    name: string;
    setName: (v: string) => void;
    version: string;
    setVersion: (v: string) => void;
    description: string;
    setDescription: (v: string) => void;
    sourceUrl: string;
    setSourceUrl: (v: string) => void;
    region: string;
    setRegion: (v: string) => void;
    enabled: boolean;
    setEnabled: (v: boolean) => void;
    initial: AgentCardDetailResponse | null;
    signingKeys: OutcomeSigningJwks | null;
    setSigningKeys: (v: OutcomeSigningJwks | null) => void;
    signingRefusal: SigningKeysRefusal | null;
    /** The serving agent identity field. */
    servingAgent: React.ReactNode;
}> = ({
    name,
    setName,
    version,
    setVersion,
    description,
    setDescription,
    sourceUrl,
    setSourceUrl,
    region,
    setRegion,
    enabled,
    setEnabled,
    initial,
    signingKeys,
    setSigningKeys,
    signingRefusal,
    servingAgent,
}) => (
    <div className="space-y-4">
        {servingAgent}
        <FormRow label="Name" required>
            <input
                type="text"
                value={name}
                onChange={e => setName(e.target.value)}
                className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-sm"
                placeholder="billing-agent"
            />
        </FormRow>
        <FormRow label="Version" required>
            {/* Authored here rather than on Audit Info: this version is
                published in the agent card clients fetch, so it belongs
                next to the name it is published with. */}
            <input
                type="text"
                value={version}
                onChange={e => setVersion(e.target.value)}
                maxLength={64}
                className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-sm"
                placeholder="1.0.0"
            />
        </FormRow>
        <FormRow label="Description">
            <textarea
                value={description}
                onChange={e => setDescription(e.target.value)}
                rows={3}
                className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-sm"
                placeholder="Short description surfaced on the discovery endpoint"
            />
        </FormRow>
        <FormRow label="Source URL">
            {/* Set at creation: the update of a card names no source URL. */}
            <input
                type="text"
                value={sourceUrl}
                onChange={e => setSourceUrl(e.target.value)}
                readOnly={initial !== null}
                className={`w-full px-3 py-2 border border-strong rounded-md text-sm font-mono ${initial !== null ? 'bg-surface-alt text-muted' : 'bg-surface'}`}
                placeholder={initial !== null ? '' : 'https://source.example.com/agent-card.json'}
            />
            {initial !== null && (
                <p className="text-xs text-muted mt-1" data-testid="source-url-help">
                    Set when the card is created. An update does not change it.
                </p>
            )}
        </FormRow>
        <FormRow label="Region">
            <input
                type="text"
                value={region}
                onChange={e => setRegion(e.target.value)}
                maxLength={32}
                aria-label="Region"
                className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-sm font-mono"
                placeholder="eu-west-1, us-east-1, global"
            />
            <p className="text-xs text-muted mt-1" data-testid="region-help">
                Where the agent is hosted. The gateway judges an outbound call to it against the
                tenant&apos;s data-residency profile with this region. Kept by the gateway, never
                published in the card. Empty: unspecified.
            </p>
        </FormRow>
        <div className="flex items-start justify-between gap-4 p-3 bg-surface-alt rounded-lg">
            <div className="flex-1 min-w-0 min-h-0">
                <span className="text-sm font-medium text-secondary">Enabled</span>
                <p className="text-xs text-muted">
                    Disable to remove the card from discovery and block inbound /
                    outbound invocations without deleting it.
                </p>
            </div>
            <Toggle checked={enabled} onChange={setEnabled} label="Enabled" />
        </div>
        <OutcomeSigningKeysEditor value={signingKeys} onChange={setSigningKeys} refusal={signingRefusal} />
        {initial && (
            <div className="mt-6 pt-4 border-t border-default space-y-2">
                <h4 className="text-xs font-semibold uppercase text-muted tracking-wider">
                    Metadata
                </h4>
                {/* Created / updated / created-by are on Audit Info,
                    which every resource form shares. Tenant is not shown:
                    an admin only ever sees one tenant's cards. */}
                <KeyValue
                    label="Card ID"
                    value={<CopyableId id={initial.id} label="Card ID" />}
                />
            </div>
        )}
    </div>
);

const InterfacesTab: React.FC<{
    interfaces: InterfaceDraft[];
    setInterfaces: (next: InterfaceDraft[]) => void;
}> = ({ interfaces, setInterfaces }) => {
    const update = (idx: number, patch: Partial<InterfaceDraft>) => {
        setInterfaces(interfaces.map((i, j) => (j === idx ? { ...i, ...patch } : i)));
    };
    const add = () =>
        setInterfaces([
            ...interfaces,
            { url: '', protocolBinding: 'JSONRPC', protocolVersion: '1.0' },
        ]);
    const remove = (idx: number) =>
        setInterfaces(interfaces.filter((_, j) => j !== idx));

    return (
        <div className="space-y-4">
            <p className="text-xs text-muted">
                A2A v1.0 <code>supportedInterfaces[]</code>. Order is the preferred
                order — the proxy picks the first binding it understands. Bindings:{' '}
                <code>JSONRPC</code>, <code>HTTP+JSON</code>, <code>GRPC</code>.
            </p>
            {interfaces.length === 0 && (
                <div className="p-4 border border-dashed border-default rounded text-xs text-muted">
                    No interfaces declared yet. Add at least one so external callers
                    can reach the agent.
                </div>
            )}
            {interfaces.map((iface, idx) => (
                <div
                    key={idx}
                    className="p-3 border border-default rounded-lg bg-surface-alt space-y-2"
                >
                    <div className="flex items-center justify-between">
                        <span className="text-xs font-medium text-secondary">
                            Interface {idx + 1}
                        </span>
                        <button
                            onClick={() => remove(idx)}
                            className="text-xs text-red-600 hover:text-red-800"
                        >
                            Remove
                        </button>
                    </div>
                    <input
                        type="text"
                        value={iface.url}
                        onChange={e => update(idx, { url: e.target.value })}
                        className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-sm font-mono"
                        placeholder="URL (https://agent.example.com/rpc)"
                    />
                    <div className="grid grid-cols-2 gap-2">
                        <select
                            value={iface.protocolBinding}
                            onChange={e =>
                                update(idx, { protocolBinding: e.target.value })
                            }
                            className="px-3 py-2 border border-strong rounded-md bg-surface text-sm"
                        >
                            <option value="JSONRPC">JSONRPC</option>
                            <option value="HTTP+JSON">HTTP+JSON</option>
                            <option value="GRPC">GRPC</option>
                        </select>
                        <select
                            value={iface.protocolVersion}
                            onChange={e =>
                                update(idx, { protocolVersion: e.target.value })
                            }
                            className="px-3 py-2 border border-strong rounded-md bg-surface text-sm"
                        >
                            <option value="1.0">1.0 (A2A v1.0)</option>
                            <option value="0.3">0.3 (A2A v0.3 legacy)</option>
                        </select>
                    </div>
                </div>
            ))}
            <AddressReach urls={interfaces.map((iface) => iface.url)} />
            <button
                onClick={add}
                className="text-sm text-primary-600 hover:text-primary-800"
            >
                + Add interface
            </button>
        </div>
    );
};

const CapabilitiesTab: React.FC<{
    capabilities: CapabilityDraft[];
    setCapabilities: (next: CapabilityDraft[]) => void;
}> = ({ capabilities, setCapabilities }) => {
    const update = (idx: number, patch: Partial<CapabilityDraft>) => {
        setCapabilities(
            capabilities.map((c, j) => (j === idx ? { ...c, ...patch } : c)),
        );
    };
    const add = () => setCapabilities([...capabilities, emptySkillDraft()]);
    const remove = (idx: number) =>
        setCapabilities(capabilities.filter((_, j) => j !== idx));

    return (
        <div className="space-y-4">
            <p className="text-xs text-muted" data-testid="capability-settings-help">
                Each entry is a skill of the card: its id, name and description are published in
                the card. The handler, timeout, rate limit, data classification, risk classes and
                Enabled are the gateway&apos;s settings of the skill, kept beside the card by skill
                id and never published. A skill bound to no handler is published and the gateway
                refuses an inbound call to it; it never answers a call it did not carry out.
            </p>
            <p className="text-xs text-muted" data-testid="capability-risk-help">
                Risk classes: what a call of the skill may do. Not declared: the gateway treats
                the risk as unknown, and a grant that denies risky calls refuses it.
            </p>
            <p className="text-xs text-muted" data-testid="capability-rate-help">
                Rate limit: the most calls of the capability in one hour. The gateway refuses a
                call above it. Empty: no rate limit of its own.
            </p>
            {capabilities.length === 0 && (
                <div className="p-4 border border-dashed border-default rounded text-xs text-muted">
                    No capabilities declared. Add one to enable inbound dispatch.
                </div>
            )}
            {capabilities.map((cap, idx) => (
                <div
                    key={idx}
                    className="p-3 border border-default rounded-lg bg-surface-alt space-y-2"
                >
                    <div className="flex items-center justify-between">
                        <span className="text-xs font-medium text-secondary">
                            Capability {idx + 1}
                        </span>
                        <button
                            onClick={() => remove(idx)}
                            className="text-xs text-red-600 hover:text-red-800"
                        >
                            Remove
                        </button>
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                        <input
                            type="text"
                            value={cap.id}
                            onChange={e => update(idx, { id: e.target.value })}
                            aria-label="Skill id"
                            className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-sm font-mono"
                            placeholder="Skill id (e.g. billing.refund)"
                        />
                        <input
                            type="text"
                            value={cap.name}
                            onChange={e => update(idx, { name: e.target.value })}
                            aria-label="Skill name"
                            className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-sm font-mono"
                            placeholder="Name (e.g. Issue a refund)"
                        />
                    </div>
                    <input
                        type="text"
                        value={cap.description}
                        onChange={e => update(idx, { description: e.target.value })}
                        className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-sm"
                        placeholder="Description"
                    />
                    <div className="grid grid-cols-2 gap-2">
                        <select
                            value={cap.handler_type}
                            onChange={e =>
                                update(idx, {
                                    handler_type: e.target.value as
                                        | AgentCardCapabilityHandlerType
                                        | '',
                                })
                            }
                            className="px-3 py-2 border border-strong rounded-md bg-surface text-sm"
                        >
                            {HANDLER_TYPES.map(t => (
                                <option key={t.value} value={t.value}>
                                    {t.label}
                                </option>
                            ))}
                        </select>
                        <input
                            type="text"
                            value={cap.handler_ref}
                            onChange={e =>
                                update(idx, { handler_ref: e.target.value })
                            }
                            className="px-3 py-2 border border-strong rounded-md bg-surface text-sm font-mono"
                            placeholder="Handler ref (skill name or ULID)"
                            aria-label="Handler ref"
                            disabled={cap.handler_type === ''}
                        />
                    </div>
                    <div className="grid grid-cols-2 gap-2">
                        <input
                            type="number"
                            min={0}
                            value={cap.timeout_secs}
                            onChange={e =>
                                update(idx, {
                                    timeout_secs:
                                        e.target.value === ''
                                            ? ''
                                            : Math.max(0, parseInt(e.target.value, 10)),
                                })
                            }
                            className="px-3 py-2 border border-strong rounded-md bg-surface text-sm"
                            placeholder="Timeout (sec)"
                        />
                        <input
                            type="number"
                            min={0}
                            value={cap.rate_limit_per_hour}
                            onChange={e =>
                                update(idx, {
                                    rate_limit_per_hour:
                                        e.target.value === ''
                                            ? ''
                                            : Math.max(0, parseInt(e.target.value, 10)),
                                })
                            }
                            className="px-3 py-2 border border-strong rounded-md bg-surface text-sm"
                            placeholder="Rate limit (req/hr)"
                        />
                    </div>
                    <TagEditor
                        value={cap.data_classification}
                        onChange={next => update(idx, { data_classification: next })}
                        placeholder="Data classification tag (e.g. pii, phi)"
                    />
                    <RiskClassesEditor
                        capability={cap}
                        onChange={next => update(idx, { risk_classes: next })}
                    />
                    <label className="inline-flex items-center gap-2 text-xs text-secondary">
                        <input
                            type="checkbox"
                            checked={cap.enabled}
                            onChange={e => update(idx, { enabled: e.target.checked })}
                        />
                        Enabled (off: published, never called)
                    </label>
                </div>
            ))}
            <button
                onClick={add}
                className="text-sm text-primary-600 hover:text-primary-800"
            >
                + Add capability
            </button>
        </div>
    );
};

const ExtensionsTab: React.FC<{
    extensions: ExtensionDraft[];
    setExtensions: (next: ExtensionDraft[]) => void;
}> = ({ extensions, setExtensions }) => {
    const update = (idx: number, patch: Partial<ExtensionDraft>) =>
        setExtensions(extensions.map((e, j) => (j === idx ? { ...e, ...patch } : e)));
    const add = () =>
        setExtensions([
            ...extensions,
            { uri: '', description: '', required: false },
        ]);
    const remove = (idx: number) =>
        setExtensions(extensions.filter((_, j) => j !== idx));

    return (
        <div className="space-y-4">
            <p className="text-xs text-muted">
                A2A v1.0 <code>capabilities.extensions[]</code>. Each entry declares a
                capability extension the agent implements. Mark as <em>required</em>{' '}
                to force compliant clients to refuse if they don't understand the URI.
            </p>
            {extensions.map((ext, idx) => (
                <div
                    key={idx}
                    className="p-3 border border-default rounded-lg bg-surface-alt space-y-2"
                >
                    <div className="flex items-center justify-between">
                        <span className="text-xs font-medium text-secondary">
                            Extension {idx + 1}
                        </span>
                        <button
                            onClick={() => remove(idx)}
                            className="text-xs text-red-600 hover:text-red-800"
                        >
                            Remove
                        </button>
                    </div>
                    <input
                        type="text"
                        value={ext.uri}
                        onChange={e => update(idx, { uri: e.target.value })}
                        className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-sm font-mono"
                        placeholder="URI (https://example.com/a2a/extensions/foo/v1)"
                    />
                    <input
                        type="text"
                        value={ext.description}
                        onChange={e => update(idx, { description: e.target.value })}
                        className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-sm"
                        placeholder="Description"
                    />
                    <label className="flex items-center gap-2 text-sm text-secondary">
                        <input
                            type="checkbox"
                            checked={ext.required}
                            onChange={e =>
                                update(idx, { required: e.target.checked })
                            }
                            className="w-4 h-4"
                        />
                        Required — clients that don't understand this extension MUST
                        refuse the interaction.
                    </label>
                </div>
            ))}
            <button
                onClick={add}
                className="text-sm text-primary-600 hover:text-primary-800"
            >
                + Add extension
            </button>
        </div>
    );
};

const SigningTab: React.FC<{
    initial: AgentCardDetailResponse | null;
    onSign: () => void;
    onRevoke: () => void;
    onVerifyPartner: () => void;
    signing: boolean;
    revoking: boolean;
    requireSigned: RequireSignedChoice;
    setRequireSigned: (next: RequireSignedChoice) => void;
}> = ({ initial, onSign, onRevoke, onVerifyPartner, signing, revoking, requireSigned, setRequireSigned }) => {
    const rule = (
        <label className="block text-sm text-secondary" data-testid="require-signed-rule">
            <span className="block font-medium mb-1">Unsigned card</span>
            <select
                value={requireSigned}
                onChange={e => setRequireSigned(e.target.value as RequireSignedChoice)}
                className="px-3 py-2 border border-strong rounded-md bg-surface text-sm"
            >
                <option value="inherit">Follow the tenant&apos;s rule (A2A settings)</option>
                <option value="require">Require a verified signature for this card</option>
                <option value="allow">Allow this card unsigned</option>
            </select>
            <span className="block text-xs text-muted mt-1">
                With a signature required, the gateway neither publishes nor routes to the card
                until it carries a verified signature.
            </span>
        </label>
    );
    if (!initial) {
        return (
            <div className="space-y-4">
                {rule}
                <p className="text-sm text-muted">
                    Signing is available after the card is created.
                </p>
            </div>
        );
    }
    const tier = initial.trust_tier;
    const revoked = tier === 'revoked' || !!initial.revoked_at;
    return (
        <div className="space-y-5">
            <p className="text-xs text-muted" data-testid="trust-tier-help">
                A revoked card takes no call. An unsigned card is published and routed to unless
                its own rule or the tenant&apos;s requires a verified signature; then it is
                neither until it is signed.
            </p>
            {rule}
            <div className="flex items-center gap-3">
                <TrustTierBadge tier={tier} />
                {initial.signature_valid === false && (
                    <span className="flex items-center gap-1 text-sm text-red-600">
                        <AlertCircle className="w-4 h-4" />
                        Signature invalid
                    </span>
                )}
            </div>
            <dl className="grid grid-cols-1 gap-2 text-sm">
                {initial.signed_by && (
                    <KeyValue label="Signed by" value={initial.signed_by} />
                )}
                {initial.signed_at && (
                    <KeyValue label="Signed at" value={formatDate(initial.signed_at)} />
                )}
                {initial.signature_kid && (
                    <KeyValue
                        label="Key id"
                        value={<code className="break-all">{initial.signature_kid}</code>}
                    />
                )}
                {initial.partner_jwks_url && (
                    <KeyValue
                        label="Partner key set"
                        value={<code className="break-all">{initial.partner_jwks_url}</code>}
                    />
                )}
                {initial.published_as_received && (
                    <KeyValue
                        label="Published"
                        value={
                            <span data-testid="published-as-received">
                                Exactly as received from the partner, byte for byte: never translated, so the
                                partner&apos;s signatures cover what is served. Editing the card body publishes it
                                unsigned in its A2A v1.0 form.
                            </span>
                        }
                    />
                )}
                {initial.revoked_at && (
                    <KeyValue
                        label="Revoked at"
                        value={
                            <span className="text-red-600">
                                {formatDate(initial.revoked_at)}
                            </span>
                        }
                    />
                )}
                {initial.revoked_reason && (
                    <KeyValue label="Revoked reason" value={initial.revoked_reason} />
                )}
            </dl>
            <div className="flex items-center gap-3 pt-4 border-t border-default">
                <button
                    onClick={onSign}
                    disabled={signing || revoked}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-sm font-medium text-primary-700 bg-primary-50 border border-primary-200 rounded-lg hover:bg-primary-100 disabled:opacity-50"
                >
                    {signing ? (
                        <Loader className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                        <FileSignature className="w-4 h-4" />
                    )}
                    {tier === 'unsigned' ? 'Sign' : 'Re-sign'}
                </button>
                <button
                    onClick={onRevoke}
                    disabled={revoking || revoked}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-sm font-medium text-red-700 bg-red-50 border border-red-200 rounded-lg hover:bg-red-100 disabled:opacity-50"
                >
                    {revoking ? (
                        <Loader className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                        <XCircle className="w-4 h-4" />
                    )}
                    Revoke
                </button>
                {/* A partner signed only the card as received: any other is
                    published in its A2A v1.0 form, which nothing vouches for. */}
                {initial.published_as_received && tier !== 'tenant_signed' && (
                    <button
                        onClick={onVerifyPartner}
                        disabled={signing || revoked}
                        className="inline-flex items-center gap-1.5 px-3 py-2 text-sm font-medium text-secondary border border-strong rounded-lg hover:bg-surface-alt disabled:opacity-50"
                    >
                        Verify partner signature again
                    </button>
                )}
            </div>
            <p className="text-xs text-muted">
                Signing publishes the card as an A2A JWS signed with this tenant&apos;s card keys
                (<code>tenant_signed</code>); every key rotation re-signs it. Partners verify it
                with the key set served at{' '}
                <code>/.well-known/a2a-jwks/&lt;tenant_id&gt;</code>. A partner card is{' '}
                <code>partner_signed</code> only when its signature verified with the
                partner&apos;s key set. Editing the card&apos;s body removes its signature.
                Revocation is terminal — create a new card to replace a revoked one.
            </p>
        </div>
    );
};

const AccessControlTab: React.FC<{
    groupTree: GroupHierarchyTree[];
    groupsLoading: boolean;
    groupsFailure?: ReadFailure | null;
    onRetryGroups?: () => void;
    selectedGroupIds: string[];
    setSelectedGroupIds: (next: string[]) => void;
}> = ({ groupTree, groupsLoading, groupsFailure, onRetryGroups, selectedGroupIds, setSelectedGroupIds }) => (
    <div className="space-y-4">
        <p className="text-xs text-muted">
            Bind this card to resource groups. Groups inherit bound cards down the
            hierarchy — an agent bound to the root is visible to every descendant
            group. Unbound cards are registry-only; no group can invoke them.
        </p>
        {groupsLoading ? (
            <div className="flex items-center gap-2 text-sm text-muted">
                <Loader className="w-4 h-4 animate-spin" />
                Loading resource groups…
            </div>
        ) : groupsFailure && groupTree.length === 0 ? (
            <ReadFailureNotice compact failure={groupsFailure} onRetry={onRetryGroups} />
        ) : groupTree.length === 0 ? (
            <p className="text-sm text-muted">No resource groups available.</p>
        ) : (
            <HierarchicalGroupSelector
                groupTree={groupTree}
                selectedGroupIds={selectedGroupIds}
                onSelectionChange={setSelectedGroupIds}
            />
        )}
    </div>
);

/**
 * Read-only summary of the guardrail policies that will
 * fire on this Agent Card's inbound + outbound A2A traffic. Inherited
 * from the user/group binding the operator picked on the Access
 * Control tab; edited on the Guardrails tab elsewhere in the admin
 * console (link below the table). Mirrors the "Inherited from
 * provider" hint pattern on the LLModel form so operators see, at
 * the card level, exactly what'll get scanned without having to
 * cross-reference the user/group page.
 */
const InheritedGuardrailsTab: React.FC<{ selectedGroupIds: string[] }> = ({
    selectedGroupIds,
}) => {
    const { gatewayClient } = useGateway();
    const [allConfigs, setAllConfigs] = useState<GuardrailConfigResponse[] | null>(null);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);

    useEffect(() => {
        let cancelled = false;
        const load = async () => {
            try {
                setLoading(true);
                const resp = await gatewayClient.listGuardrailConfigs();
                if (!cancelled) {
                    setAllConfigs(resp.configs);
                    setError(null);
                }
            } catch (e) {
                if (!cancelled) setError(errorMessage(e) || String(e));
            } finally {
                if (!cancelled) setLoading(false);
            }
        };
        void load();
        return () => {
            cancelled = true;
        };
    }, [gatewayClient]);

    // Effective set: tenant defaults + any policy bound to one of the
    // groups the card grants. Mirrors the proxy's GuardrailsCache
    // resolution so what the operator sees here matches what fires
    // at request time.
    const effective = useMemo(() => {
        if (!allConfigs) return [] as GuardrailConfigResponse[];
        const groupSet = new Set(selectedGroupIds);
        return allConfigs.filter(
            c =>
                c.enabled &&
                (c.is_default || (c.group_ids || []).some(g => groupSet.has(g))),
        );
    }, [allConfigs, selectedGroupIds]);

    const inboundCovered = effective.some(c => c.surfaces.a2a_inbound);
    const outboundCovered = effective.some(c => c.surfaces.a2a_outbound);

    return (
        <div className="space-y-4">
            <div className="text-xs text-muted">
                Read-only view of the guardrail policies that fire on this card's A2A
                traffic. Inheritance: <strong>tenant defaults</strong> plus any policy
                bound to a group on the Access Control tab. Edit policies on the
                Guardrails tab in the main admin console.
            </div>

            <div className="grid grid-cols-2 gap-3">
                <SurfaceCoverageCard
                    label="Inbound A2A"
                    description="Incoming tasks.send / message.send payloads"
                    covered={inboundCovered}
                />
                <SurfaceCoverageCard
                    label="Outbound A2A"
                    description="Outgoing delegations to peer agents"
                    covered={outboundCovered}
                />
            </div>

            {error && (
                <p className="text-xs text-red-600">
                    <AlertCircle className="inline w-3.5 h-3.5 mr-1" /> {error}
                </p>
            )}

            {loading ? (
                <div className="flex items-center gap-2 text-xs text-muted">
                    <Loader className="w-3.5 h-3.5 animate-spin" /> Loading policies…
                </div>
            ) : effective.length === 0 ? (
                <div className="rounded border border-dashed border-default px-4 py-6 text-center text-xs text-muted">
                    No guardrail policies will fire on this card. Bind a group on the
                    Access Control tab, or set a tenant-default policy with
                    <code className="bg-surface-raised px-1 rounded mx-1">a2a_inbound</code>
                    /<code className="bg-surface-raised px-1 rounded mx-1">a2a_outbound</code>
                    enabled.
                </div>
            ) : (
                <table className="w-full text-xs border border-default rounded">
                    <thead className={TABLE_THEAD}>
                        <tr>
                            <th className={`text-left px-3 py-2 ${TABLE_TH_TYPE}`}>Policy</th>
                            <th className={`text-left px-3 py-2 ${TABLE_TH_TYPE}`}>Inherited via</th>
                            <th className={`text-center px-3 py-2 ${TABLE_TH_TYPE}`}>A2A in</th>
                            <th className={`text-center px-3 py-2 ${TABLE_TH_TYPE}`}>A2A out</th>
                        </tr>
                    </thead>
                    <tbody className={TABLE_TBODY}>
                        {effective.map(c => (
                            <tr key={c.id} className="border-t border-default">
                                <td className="px-3 py-2 font-mono">{c.name}</td>
                                <td className="px-3 py-2 text-muted">
                                    {c.is_default ? (
                                        <span>tenant default</span>
                                    ) : (
                                        <span>
                                            group:{' '}
                                            {(c.group_ids || [])
                                                .filter(g => selectedGroupIds.includes(g))
                                                .join(', ')}
                                        </span>
                                    )}
                                </td>
                                <td className="px-3 py-2 text-center">
                                    {c.surfaces.a2a_inbound ? (
                                        <Check className="inline w-3.5 h-3.5 text-emerald-600" />
                                    ) : (
                                        <span className="text-disabled">—</span>
                                    )}
                                </td>
                                <td className="px-3 py-2 text-center">
                                    {c.surfaces.a2a_outbound ? (
                                        <Check className="inline w-3.5 h-3.5 text-emerald-600" />
                                    ) : (
                                        <span className="text-disabled">—</span>
                                    )}
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            )}
        </div>
    );
};

const SurfaceCoverageCard: React.FC<{
    label: string;
    description: string;
    covered: boolean;
}> = ({ label, description, covered }) => (
    <div
        className={
            'rounded border p-3 flex items-start gap-3 ' +
            (covered ? 'border-emerald-300 bg-emerald-50' : 'border-default bg-surface-alt')
        }
    >
        <Shield
            className={
                'w-5 h-5 flex-shrink-0 mt-0.5 ' +
                (covered ? 'text-emerald-600' : 'text-disabled')
            }
        />
        <div>
            <div className="text-sm font-semibold text-default">{label}</div>
            <div className="text-xs text-muted">{description}</div>
            <div
                className={
                    'text-xs font-medium mt-1 ' +
                    (covered ? 'text-emerald-700' : 'text-muted')
                }
            >
                {covered ? 'Covered by ≥1 active policy' : 'No active policy'}
            </div>
        </div>
    </div>
);

const AdvancedTab: React.FC<{
    rawJson: string;
    setRawJson: (v: string) => void;
    parseError: string | null;
    setParseError: (v: string | null) => void;
}> = ({ rawJson, setRawJson, parseError, setParseError }) => (
    <div className="space-y-3">
        <p className="text-xs text-muted">
            Raw card JSON. The Interfaces / Capabilities / Extensions tabs compose
            into this document on save; editing here takes priority. Use for
            advanced fields Brutor doesn't model natively.
        </p>
        <textarea
            value={rawJson}
            onChange={e => {
                setRawJson(e.target.value);
                try {
                    JSON.parse(e.target.value);
                    setParseError(null);
                } catch (err) {
                    setParseError(errorMessage(err, 'JSON parse error'));
                }
            }}
            rows={22}
            className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-xs font-mono"
            spellCheck={false}
        />
        {parseError && (
            <p className="text-xs text-red-600">
                <AlertCircle className="inline w-3.5 h-3.5 mr-1" /> {parseError}
            </p>
        )}
    </div>
);

// ─── Sub-components ─────────────────────────────────────────────────────────

const FormRow: React.FC<{
    label: string;
    required?: boolean;
    children: React.ReactNode;
}> = ({ label, required, children }) => (
    <div>
        <label className="block text-sm font-medium text-secondary mb-1">
            {label} {required && <span className="text-red-500">*</span>}
        </label>
        {children}
    </div>
);

const Toggle: React.FC<{ checked: boolean; onChange: (v: boolean) => void; label?: string }> = ({
    checked,
    onChange,
    label,
}) => (
    <button
        type="button"
        role="switch"
        aria-checked={checked}
        aria-label={label}
        onClick={() => onChange(!checked)}
        className={`relative inline-flex h-6 w-11 shrink-0 mt-0.5 items-center rounded-full transition-colors ${
            checked ? 'bg-primary-500' : 'bg-surface-inset'
        }`}
    >
        <span
            className={`inline-block h-4 w-4 transform rounded-full bg-surface transition-transform ${
                checked ? 'translate-x-6' : 'translate-x-1'
            }`}
        />
    </button>
);

const KeyValue: React.FC<{ label: string; value: React.ReactNode }> = ({
    label,
    value,
}) => (
    <div className="flex items-start gap-3 text-sm">
        <dt className="text-muted min-w-[100px]">{label}</dt>
        <dd className="text-default">{value}</dd>
    </div>
);

const CopyableId: React.FC<{ id: string; label: string }> = ({ id, label }) => {
    const [copied, setCopied] = useState(false);
    const onCopy = async () => {
        try {
            await navigator.clipboard.writeText(id);
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
        } catch {
            // no toast plumbed into this file; fail silently — the user can still
            // select the text and copy manually.
        }
    };
    return (
        <button
            type="button"
            onClick={asyncHandler(onCopy, 'click')}
            title={`Click to copy ${label.toLowerCase()}`}
            className="inline-flex items-center gap-1.5 font-mono text-xs text-default hover:bg-surface-alt px-1.5 py-0.5 rounded border border-default transition-colors"
        >
            <span className="select-all">{id}</span>
            {copied ? (
                <Check className="w-3.5 h-3.5 text-green-600 flex-shrink-0" />
            ) : (
                <Copy className="w-3.5 h-3.5 text-muted flex-shrink-0" />
            )}
        </button>
    );
};

const TrustTierBadge: React.FC<{ tier: AgentCardTrustTier }> = ({ tier }) => {
    const style: Record<AgentCardTrustTier, string> = {
        unsigned: 'bg-gray-100 text-gray-700',
        tenant_signed: 'bg-green-100 text-green-700',
        partner_signed: 'bg-blue-100 text-blue-700',
        revoked: 'bg-red-100 text-red-700',
    };
    return (
        <span
            className={`px-2 py-1 text-xs font-medium rounded ${style[tier] || 'bg-gray-100 text-gray-700'}`}
        >
            {tier}
        </span>
    );
};

const TagEditor: React.FC<{
    value: string[];
    onChange: (next: string[]) => void;
    placeholder?: string;
}> = ({ value, onChange, placeholder }) => {
    const [draft, setDraft] = useState('');
    const add = () => {
        const v = draft.trim();
        if (!v) return;
        if (value.includes(v)) {
            setDraft('');
            return;
        }
        onChange([...value, v]);
        setDraft('');
    };
    return (
        <div>
            <div className="flex gap-2">
                <input
                    type="text"
                    value={draft}
                    onChange={e => setDraft(e.target.value)}
                    onKeyDown={e => {
                        if (e.key === 'Enter') {
                            e.preventDefault();
                            add();
                        }
                    }}
                    className="flex-1 px-3 py-2 border border-strong rounded-md bg-surface text-sm min-h-0 min-w-0"
                    placeholder={placeholder || 'Tag'}
                />
                <button
                    onClick={add}
                    className="px-3 py-1.5 border border-strong rounded-md text-sm text-secondary hover:bg-surface-alt"
                >
                    Add
                </button>
            </div>
            {value.length > 0 && (
                <ul className="mt-2 flex flex-wrap gap-1">
                    {value.map((tag, i) => (
                        <li
                            key={`${tag}-${i}`}
                            className="inline-flex items-center gap-1 text-xs bg-surface-alt rounded px-2 py-0.5"
                        >
                            <span>{tag}</span>
                            <button
                                onClick={() =>
                                    onChange(value.filter((_, j) => j !== i))
                                }
                                className="text-muted hover:text-red-600"
                                title="Remove"
                            >
                                ✕
                            </button>
                        </li>
                    ))}
                </ul>
            )}
        </div>
    );
};

// ─── Helpers ────────────────────────────────────────────────────────────────

function extractInterfaces(cardJson: Record<string, unknown> | undefined): InterfaceDraft[] {
    if (!cardJson) return [];
    const v1 = (cardJson as any).supportedInterfaces;
    if (Array.isArray(v1)) {
        return v1
            .filter(x => x && typeof x === 'object')
            .map((x: any) => ({
                url: String(x.url ?? ''),
                protocolBinding: String(x.protocolBinding ?? 'JSONRPC'),
                protocolVersion: String(x.protocolVersion ?? '1.0'),
            }));
    }
    // v0.3 fallback — surface the legacy `url` so admins can see what's
    // stored without switching to the Advanced tab.
    const v03Url = (cardJson as any).url;
    if (typeof v03Url === 'string' && v03Url.length > 0) {
        return [
            {
                url: v03Url,
                protocolBinding:
                    String((cardJson as any).preferredTransport || 'JSONRPC'),
                protocolVersion: String((cardJson as any).protocolVersion || '0.3'),
            },
        ];
    }
    return [];
}

function extractExtensions(cardJson: Record<string, unknown> | undefined): ExtensionDraft[] {
    if (!cardJson) return [];
    const caps = (cardJson as any).capabilities;
    if (!caps || typeof caps !== 'object' || Array.isArray(caps)) return [];
    const arr = (caps).extensions;
    if (!Array.isArray(arr)) return [];
    return arr
        .filter(x => x && typeof x === 'object')
        .map((x: any) => ({
            uri: String(x.uri ?? ''),
            description: String(x.description ?? ''),
            required: !!x.required,
        }));
}

function composeCardJson(
    base: Record<string, unknown>,
    interfaces: InterfaceDraft[],
    extensions: ExtensionDraft[],
    capabilities: CapabilityDraft[],
): Record<string, unknown> {
    const out: Record<string, unknown> = { ...(base || {}) };
    if (interfaces.length > 0) {
        out.supportedInterfaces = interfaces.filter(i => i.url).map(i => ({
            url: i.url,
            protocolBinding: i.protocolBinding,
            protocolVersion: i.protocolVersion,
        }));
        // Remove v0.3 legacy top-level fields now that we have the v1.0
        // form. Keeping both would confuse the v0.3→v1.0 translator.
        delete (out as any).url;
        delete (out as any).additionalInterfaces;
        delete (out as any).preferredTransport;
        delete (out as any).protocolVersion;
    }
    if (extensions.length > 0) {
        const caps = (out.capabilities && typeof out.capabilities === 'object' && !Array.isArray(out.capabilities)
            ? { ...(out.capabilities as Record<string, unknown>) }
            : {}) as Record<string, unknown>;
        caps.extensions = extensions.filter(e => e.uri).map(e => ({
            uri: e.uri,
            description: e.description || undefined,
            required: e.required || undefined,
        }));
        out.capabilities = caps;
    }
    // The skills as the card publishes them: the A2A members only. The
    // gateway's settings of each skill are sent beside the card
    // (`skill_settings`), never in it.
    if (capabilities.length > 0) {
        out.skills = publishedSkills(out, capabilities);
    }
    return withV1Members(out);
}

type RequireSignedChoice = 'inherit' | 'require' | 'allow';

/** The update fields of the card's own rule for an unsigned card. */
function requireSignedUpdate(choice: RequireSignedChoice): {
    require_signed_cards?: boolean;
    clear_require_signed_cards?: boolean;
} {
    if (choice === 'inherit') return { clear_require_signed_cards: true };
    return { require_signed_cards: choice === 'require' };
}

const RiskClassesEditor: React.FC<{
    capability: CapabilityDraft;
    onChange: (next: RiskClass[] | null) => void;
}> = ({ capability, onChange }) => {
    const declared = capability.risk_classes;
    return (
        <fieldset className="text-xs text-secondary space-y-1" data-testid="risk-override">
            <legend className="font-medium">Risk classes</legend>
            <label className="inline-flex items-center gap-1 mr-3">
                <input
                    type="checkbox"
                    checked={declared !== null}
                    onChange={e => onChange(e.target.checked ? [] : null)}
                />
                Declare
            </label>
            {declared !== null &&
                RISK_CLASSES.map(rc => (
                    <label key={rc} className="inline-flex items-center gap-1 mr-3">
                        <input
                            type="checkbox"
                            checked={declared.includes(rc)}
                            onChange={e =>
                                onChange(
                                    e.target.checked
                                        ? [...declared, rc].sort()
                                        : declared.filter(x => x !== rc),
                                )
                            }
                        />
                        <code>{rc}</code>
                    </label>
                ))}
            {declared === null && (
                <span className="text-muted">Not declared: the gateway treats the risk as unknown.</span>
            )}
        </fieldset>
    );
};

function formatDate(raw?: string | null): string {
    if (!raw) return '';
    try {
        return new Date(raw).toLocaleString();
    } catch {
        return raw;
    }
}

export default AgentCardEditDialog;
// Silence unused-import guard for the shared type — keeps typechecker
// honest across edits where the denormalised rows are only referenced
// in tests or downstream imports.
export type { AgentCardCapabilityResponse };
