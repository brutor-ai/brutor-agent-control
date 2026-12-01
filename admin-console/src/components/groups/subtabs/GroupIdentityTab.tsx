/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Governance → Identity: what credential a caller of this group must
 * present.
 *
 * The effective policy is resolved field by field from the development
 * default, the tenant default, every explicit policy down the hierarchy, the
 * production floor of an AI System and the high-risk floor; the stricter
 * value wins. The tab shows each field with where it comes from and the
 * floor the group inherits, so an administrator sees why a field has its
 * value before trying to change it. The group's own policy may tighten the
 * floor, never loosen it: a looser value is named at its field before Save,
 * and the Control Plane's refusal is shown at the fields it names.
 *
 * For an AI System, the credentials that reached it (its whole subtree) in
 * the last 30 days are listed with their level, their networks and the class
 * of the last one, and when they were last seen, with the share of its calls
 * that were network-attributed (`bound_key`), what lowered its production
 * floor, its gate exceptions, where its credentials were used from (Networks)
 * and its open identity and partner findings (Findings, the Inbox's own list
 * and actions).
 *
 * An agent's X.509-SVIDs are listed once per SPIFFE ID with the number of
 * certificates; the credential forms the installation offers and each agent
 * can present are shown with why not.
 *
 * Every group shows how the gateway classifies networks now (the cloud IP
 * ranges and their age, the IP intelligence database), because a policy that
 * refuses API keys from `cloud` or `other` networks fails closed while the
 * ranges are not usable: the editor says so beside the choice.
 */

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertCircle, AlertTriangle, Loader2, Save, Trash2 } from 'lucide-react';

import { useAuth } from '../../../hooks/useAuth';
import { useOidcIssuers } from '../../../hooks/useOidcIssuers';
import { ResourceGroup } from '../../../lib/groupTypes';
import { errorMessage } from '../../../lib/narrow';
import { asyncHandler, runBackground } from '../../../lib/asyncSafe';
import GateExceptionsPanel from '../../ai-systems/GateExceptionsPanel';
import CredentialNetworksPanel from '../../ai-systems/CredentialNetworksPanel';
import { AssuranceInbox } from '../../monitoring/AssuranceInbox';
import { takeEnforceModeRequest } from '../../../lib/identityFindingActions';
import {
    ATTRIBUTION_MEANING,
    FIELD_LABELS,
    LOWERED_BY_LABELS,
    IDENTITY_POLICY_MANAGE,
    IDENTITY_POLICY_READ,
    POLICY_FIELDS,
    classificationText,
    fieldValueText,
    fieldsBelowFloor,
    policyRefusal,
    shareText,
    sourceText,
    validatePolicy,
    type IdentitySummary,
    type IdentityCredentialList,
    type IdentityPolicy,
    type IdentityPolicyResponse,
    type NetworkClassification,
    type PolicyField,
} from '../../../lib/identityPolicy';
import IdentityPolicyFields from '../../identity/IdentityPolicyFields';
import IdentityCredentialsTable from '../../identity/IdentityCredentialsTable';
import CredentialFormsPanel from '../../identity/CredentialFormsPanel';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../../ui/tableStyles';
import { fromDraft, toDraft, type PolicyDraft } from '../../identity/policyDraft';

interface Props {
    group: ResourceGroup;
}

const CREDENTIAL_DAYS = 30;

const AGE_STYLE = { fresh: 'text-secondary', warning: 'text-amber-800', critical: 'text-red-700', refusing: 'text-red-700 font-medium' } as const;

/** "Network classification: AWS ranges of <date>, …; IP intelligence database: …", with the age of the ranges. */
const NetworkClassificationLine: React.FC<{ status: NetworkClassification | null; error: string | null }> = ({ status, error }) => {
    if (error) {
        return (
            <p className="text-xs text-amber-800" data-testid="identity-classification-error">
                Network classification: {error}
            </p>
        );
    }
    if (!status) return null;
    const text = classificationText(status);
    return (
        <div className="text-xs space-y-0.5" data-testid="identity-classification" data-age={text.worst}>
            <p className={AGE_STYLE[text.worst]}>
                {text.worst !== 'fresh' && <AlertTriangle className="inline w-3.5 h-3.5 mr-1 -mt-0.5" />}
                Network classification: {text.ranges} {text.mmdb}
            </p>
            <p className={status.key_rule.ranges_usable ? 'text-muted' : 'text-red-700'} data-testid="identity-classification-key-rule">
                {text.keyRule}
            </p>
        </div>
    );
};

/** The Inbox categories the Findings panel lists. */
const IDENTITY_TAB_CATEGORIES = ['identity', 'external_finding'] as const;

const GroupIdentityTab: React.FC<Props> = ({ group }) => {
    const { gatewayClient, hasPermission } = useAuth();
    const canRead = hasPermission(IDENTITY_POLICY_READ);
    const canManage = hasPermission(IDENTITY_POLICY_MANAGE);

    const [data, setData] = useState<IdentityPolicyResponse | null>(null);
    const [draft, setDraft] = useState<PolicyDraft | null>(null);
    const [credentials, setCredentials] = useState<IdentityCredentialList | null>(null);
    const [credentialsError, setCredentialsError] = useState<string | null>(null);
    const [summary, setSummary] = useState<IdentitySummary | null>(null);
    const [summaryError, setSummaryError] = useState<string | null>(null);
    const { issuers, error: issuersError } = useOidcIssuers(canManage);
    const [classification, setClassification] = useState<NetworkClassification | null>(null);
    const [classificationError, setClassificationError] = useState<string | null>(null);
    const [loading, setLoading] = useState(canRead);
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [notice, setNotice] = useState<string | null>(null);
    /** The Control Plane's refusal, per field it named. */
    const [refused, setRefused] = useState<Partial<Record<PolicyField, string>>>({});

    const ownTab = `groups:${group.id}:governance:identity`;

    const show = useCallback(
        (answer: IdentityPolicyResponse) => {
            setData(answer);
            const start = toDraft(answer.policy ?? answer.inherited_floor);
            // "Raise policy to enforce" from an Inbox finding: the editor opens with enforce selected; nothing is saved.
            if (canManage && takeEnforceModeRequest(answer.group_id) && start.mode !== 'enforce') {
                setDraft({ ...start, mode: 'enforce' });
                setNotice('Enforce mode is selected below. Save the policy to enforce it: calls below it are then refused.');
            } else {
                setDraft(start);
            }
            setRefused({});
        },
        [canManage],
    );

    // A promise chain: every setState happens after an answer, none
    // synchronously in the effect that starts it.
    const load = useCallback(
        () =>
            canRead
                ? gatewayClient.fetchIdentityPolicy(group.id).then(
                      (answer) => {
                          show(answer);
                          setError(null);
                          setLoading(false);
                          if (!answer.is_ai_system) return;
                          gatewayClient.fetchIdentityCredentials(group.id, { days: CREDENTIAL_DAYS }).then(
                              (list) => {
                                  setCredentials(list);
                                  setCredentialsError(null);
                              },
                              (err: unknown) => setCredentialsError(errorMessage(err, 'Failed to load the credentials of this AI System')),
                          );
                          gatewayClient.fetchIdentitySummary(group.id, CREDENTIAL_DAYS).then(
                              (read) => {
                                  setSummary(read);
                                  setSummaryError(null);
                              },
                              (err: unknown) => setSummaryError(errorMessage(err, 'Failed to load the identity summary of this AI System')),
                          );
                      },
                      (err: unknown) => {
                          setData(null);
                          setError(errorMessage(err, 'Failed to load the identity policy'));
                          setLoading(false);
                      },
                  )
                : Promise.resolve(),
        [canRead, gatewayClient, group.id, show],
    );

    useEffect(() => {
        runBackground(load(), 'identity policy');
    }, [load]);

    useEffect(() => {
        if (!canRead) return;
        gatewayClient.fetchNetworkClassification().then(
            (status) => {
                setClassification(status);
                setClassificationError(null);
            },
            (err: unknown) => setClassificationError(errorMessage(err, 'how the gateway classifies networks could not be read')),
        );
    }, [canRead, gatewayClient]);


    const policy = useMemo(() => (draft ? fromDraft(draft) : null), [draft]);
    const problems = useMemo(() => (policy ? validatePolicy(policy) : {}), [policy]);
    const belowFloor = useMemo(() => (policy && data ? fieldsBelowFloor(policy, data.inherited_floor) : []), [policy, data]);

    const fieldError = (field: PolicyField): string | null => {
        if (refused[field]) return refused[field] ?? null;
        if (problems[field]) return problems[field] ?? null;
        if (data && belowFloor.includes(field)) {
            return `This is below the inherited floor (${fieldValueText(field, data.inherited_floor[field])}, ${sourceText(data.sources[field], data)}).`;
        }
        return null;
    };

    const write = async (value: IdentityPolicy | null) => {
        setSaving(true);
        setError(null);
        setNotice(null);
        try {
            show(await gatewayClient.putIdentityPolicy(group.id, value));
            setNotice(value === null ? "This group's policy was removed." : 'Policy saved.');
        } catch (err) {
            setError(errorMessage(err, 'The policy was not saved'));
            const refusal = policyRefusal(err);
            const named: Partial<Record<PolicyField, string>> = {};
            for (const problem of refusal?.problems ?? []) {
                const field = POLICY_FIELDS.find((f) => f === problem.field);
                if (!field) continue;
                named[field] =
                    `Requested ${fieldValueText(field, problem.requested)}; the floor is ${fieldValueText(field, problem.floor)}` +
                    (problem.source ? `, ${sourceText(problem.source, { group_id: group.id })}.` : '.');
            }
            if (refusal?.code === 'identity_policy_unknown_issuer') {
                named.allowed_issuers = `Not an OIDC identity provider of this tenant: ${(refusal.issuers ?? []).join(', ')}`;
            }
            setRefused(named);
        } finally {
            setSaving(false);
        }
    };

    const edit = (change: Partial<PolicyDraft>) => {
        setDraft((current) => (current ? { ...current, ...change } : current));
        setRefused({});
        setNotice(null);
    };

    if (!canRead) {
        return (
            <div className="p-6" data-testid="identity-no-read">
                <p className="text-sm text-secondary">
                    Reading the identity policy needs the <code>{IDENTITY_POLICY_READ}</code> permission.
                </p>
            </div>
        );
    }

    if (loading && !data) {
        return (
            <div className="flex items-center justify-center py-16">
                <Loader2 className="w-6 h-6 animate-spin text-primary-500" />
            </div>
        );
    }

    return (
        <div className="p-6 space-y-6" data-testid="identity-tab">
            {error && (
                <div className="flex items-start gap-2 p-3 border border-default rounded-lg bg-surface-alt text-sm text-red-700" data-testid="identity-error">
                    <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
                    <span>{error}</span>
                </div>
            )}
            {notice && (
                <p className="text-sm text-green-700" data-testid="identity-notice">
                    {notice}
                </p>
            )}

            {data && (
                <>
                    <NetworkClassificationLine status={classification} error={classificationError} />

                    <section className="space-y-2">
                        <h3 className="text-sm font-semibold text-default">Effective policy</h3>
                        {!data.attributed_to_ai_system && (
                            <p className="text-xs text-secondary" data-testid="identity-unattributed">
                                No AI System governs this group: its calls enter no AI System&apos;s evidence. The policy still applies to them.
                            </p>
                        )}
                        <div className={TABLE_CONTAINER}>
                        <table className="w-full text-sm">
                            <thead className={TABLE_THEAD}>
                                <tr>
                                    <th className={TABLE_TH}>Field</th>
                                    <th className={TABLE_TH}>Effective</th>
                                    <th className={TABLE_TH}>From</th>
                                    <th className={TABLE_TH}>Inherited floor</th>
                                </tr>
                            </thead>
                            <tbody className={TABLE_TBODY}>
                                {POLICY_FIELDS.map((field) => (
                                    <tr key={field} data-testid={`effective-${field}`}>
                                        <td className="px-3 py-2 text-secondary">{FIELD_LABELS[field]}</td>
                                        <td className="px-3 py-2 text-default font-medium">{fieldValueText(field, data.effective[field])}</td>
                                        <td className="px-3 py-2 text-secondary">{sourceText(data.sources[field], data)}</td>
                                        <td className="px-3 py-2 text-secondary" data-testid={`floor-${field}`}>
                                            {fieldValueText(field, data.inherited_floor[field])}
                                        </td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                        </div>
                        <p className="text-xs text-muted">
                            Personal API keys may live at most {data.max_user_key_ttl_days} days (the tenant&apos;s ceiling).
                        </p>
                    </section>

                    <section className="text-xs text-secondary space-y-1 border border-default rounded-lg p-3 bg-surface-alt" data-testid="identity-explained">
                        <p>
                            <strong>Lifecycle default.</strong> An AI System that is proposed or approved is in development: unless a
                            stricter policy applies, calls are judged in audit mode at level key. Once it is active, deprecated or retired
                            it is in production: the policy enforces level workload and refuses personal keys, for the system and every
                            group under it, and no explicit or tenant policy lowers that. A high-risk system (risk tier high or unacceptable) enforces and refuses personal keys at every stage, and in
                            production requires workload with proof of possession.
                        </p>
                        <p>
                            <strong>Audit or enforce.</strong> In audit mode a call below the policy is served and recorded as
                            {' '}<code>below_policy</code>. In enforce mode it is refused with 403 <code>CREDENTIAL_ASSURANCE_INSUFFICIENT</code>
                            {' '}and recorded as <code>refused</code>.
                        </p>
                        <p>
                            <strong>Networks API keys are refused from.</strong> Off unless chosen. An API key used from a network of a chosen
                            class is refused with 403 <code>API_KEY_NETWORK_CLASS_REFUSED</code> in enforce mode, and recorded as would be
                            refused in audit mode; a call with no client address, or a rule naming cloud or other while the cloud IP ranges
                            are not usable, is <code>API_KEY_NETWORK_CLASS_UNVERIFIED</code>. A group may add a class to what it inherits, never remove one.
                        </p>
                    </section>

                    {!canManage ? (
                        <p className="text-xs text-muted" data-testid="identity-no-manage">
                            Changing this group&apos;s policy needs the <code>{IDENTITY_POLICY_MANAGE}</code> permission.
                        </p>
                    ) : (
                        draft && (
                            <section className="space-y-4" data-testid="identity-editor">
                                <h3 className="text-sm font-semibold text-default">
                                    This group&apos;s own policy {data.policy ? '' : '(none set: starting from the inherited floor)'}
                                </h3>

                                <IdentityPolicyFields
                                    draft={draft}
                                    onChange={edit}
                                    fieldError={fieldError}
                                    issuers={issuers}
                                    issuersError={issuersError}
                                    idPrefix="identity"
                                    floor={data.inherited_floor.min_assurance}
                                    rangesUsable={classification ? classification.key_rule.ranges_usable : null}
                                />

                                <div className="flex items-center gap-2">
                                    <button
                                        type="button"
                                        disabled={saving || !policy || Object.keys(problems).length > 0}
                                        onClick={asyncHandler(() => policy && write(policy), 'save identity policy')}
                                        className="px-3 py-1.5 text-sm bg-primary-600 hover:bg-primary-700 text-white rounded-lg disabled:opacity-50 flex items-center gap-1.5"
                                    >
                                        {saving ? <Loader2 className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
                                        Save policy
                                    </button>
                                    {data.policy && (
                                        <button
                                            type="button"
                                            disabled={saving}
                                            onClick={asyncHandler(() => write(null), 'remove identity policy')}
                                            className="px-3 py-1.5 text-sm border border-strong rounded-lg text-secondary hover:bg-surface-alt disabled:opacity-50 flex items-center gap-1.5"
                                        >
                                            <Trash2 className="w-4 h-4" />
                                            Remove this group&apos;s policy
                                        </button>
                                    )}
                                </div>
                            </section>
                        )
                    )}

                    {data.is_ai_system && (
                        <section className="space-y-1 text-sm" data-testid="identity-attribution">
                            <h3 className="text-sm font-semibold text-default">Network-attributed traffic</h3>
                            {summaryError && <p className="text-sm text-red-700">{summaryError}</p>}
                            {summary && (
                                <>
                                    <p className="text-secondary" data-testid="identity-network-share">
                                        {summary.network_attributed_share === null
                                            ? `No call on the credential ladder reached this AI System in the last ${summary.window_days} days.`
                                            : `${shareText(summary.network_attributed_share)} of the calls on the credential ladder in the last ${summary.window_days} days were at bound_key: network-attributed.`}
                                    </p>
                                    {summary.network_attributed_share !== null && summary.network_attributed_share > 0 && (
                                        <p className="text-xs text-muted">{ATTRIBUTION_MEANING.network}</p>
                                    )}
                                    {summary.lowered_by.length > 0 && (
                                        <p className="text-amber-800" data-testid="identity-lowered-by">
                                            The production floor is lowered to bound_key by {summary.lowered_by.map((by) => LOWERED_BY_LABELS[by]).join(' and ')}.
                                        </p>
                                    )}
                                </>
                            )}
                        </section>
                    )}

                    {data.is_ai_system && (
                        <GateExceptionsPanel
                            aiSystemId={group.id}
                            riskTier={data.eu_ai_act_risk_tier}
                            frameworks={data.compliance_frameworks}
                            canManage={canManage}
                        />
                    )}

                    {data.is_ai_system && <CredentialFormsPanel aiSystemId={group.id} />}

                    {data.is_ai_system && <CredentialNetworksPanel aiSystemId={group.id} summary={summary} days={CREDENTIAL_DAYS} />}

                    {data.is_ai_system && (
                        <section className="space-y-2" data-testid="identity-findings-panel">
                            <h3 className="text-sm font-semibold text-default">Findings</h3>
                            <p className="text-xs text-muted">
                                The open identity findings of this AI System and those partners posted about it: the Assurance Inbox&apos;s own
                                items, with their actions. Every action asks for confirmation first.
                            </p>
                            <AssuranceInbox
                                aiSystemId={group.id}
                                categories={IDENTITY_TAB_CATEGORIES}
                                // Only this tab can be opened from here: "Raise policy to enforce" reopens the editor below in enforce mode.
                                canOpenTab={(tab) => tab === ownTab}
                                setActiveTab={(tab) => {
                                    if (tab === ownTab) runBackground(load(), 'identity policy');
                                }}
                            />
                        </section>
                    )}

                    {data.is_ai_system && (
                        <section className="space-y-2">
                            <h3 className="text-sm font-semibold text-default">Credentials seen in the last {CREDENTIAL_DAYS} days</h3>
                            {credentialsError && <p className="text-sm text-red-700">{credentialsError}</p>}
                            {credentials && credentials.items.length === 0 && (
                                <p className="text-sm text-muted" data-testid="identity-credentials-empty">
                                    No credential reached this AI System in the last {CREDENTIAL_DAYS} days.
                                </p>
                            )}
                            {credentials && credentials.items.length > 0 && <IdentityCredentialsTable credentials={credentials} days={CREDENTIAL_DAYS} />}
                            {credentials && credentials.total > credentials.items.length && (
                                <p className="text-xs text-muted">
                                    Showing the {credentials.items.length} most recently seen of {credentials.total}.
                                </p>
                            )}
                        </section>
                    )}
                </>
            )}
        </div>
    );
};

export default GroupIdentityTab;
