/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The actions an Assurance Inbox item offers about a credential, derived from
 * its evidence alone (no column of the item names them): the identity
 * findings of the detector, the findings partners post, and the native
 * items about an integration credential (expiry, suspension, rate limits).
 *
 * Every action is an explicit administrator action: the item detail asks
 * for confirmation, stating what the action does, before it calls anything.
 * Nothing here is executed by the detector or by the ingest. The generic
 * Acknowledge / Resolve / Reopen of an item stay as they are.
 *
 * Evidence is partner data for an external finding: every value is read
 * through `narrow.ts`, and a value of the wrong shape offers no action
 * rather than a wrong one.
 */

import { agentImplementationLink } from './agentRelease';
import { WORKLOAD_IDENTITY_GUIDE_URL } from './assuranceInboxTypes';
import { IDENTITY_POLICY_MANAGE, isIdentityFinding, type IdentityFinding } from './identityPolicy';
import { getArray, getString } from './narrow';


/** Who an action needs: revoking, rotating or binding a group's API key updates the group; a policy change needs the identity one. */
export const API_KEYS_MANAGE = 'resourcegroup:update';
export const INTEGRATION_CREDENTIALS_MANAGE = 'integration_credentials:manage';

export type FindingActionKind =
    | 'raise_policy_to_enforce'
    | 'revoke_key'
    | 'rotate_key'
    | 'bind_key_networks'
    | 'expected'
    | 'open_agent_identity'
    | 'workload_identity_guide'
    | 'integration_rotate'
    | 'integration_renew'
    | 'integration_reinstate'
    | 'integration_revoke';

interface ActionBase {
    kind: FindingActionKind;
    label: string;
    /** What the confirmation dialog states before the action runs; null for a link that changes nothing. */
    confirm: string | null;
    /** The permission the action needs, when it changes something. */
    permission: string | null;
}

/** An action on an API key the evidence names. */
export interface KeyAction extends ActionBase {
    kind: 'revoke_key' | 'rotate_key';
    api_key_id: string;
    api_key_name: string | null;
}

/** Open the key's allowed-networks editor pre-filled with the networks the finding names. */
export interface BindNetworksAction extends ActionBase {
    kind: 'bind_key_networks';
    api_key_id: string;
    api_key_name: string | null;
    networks: string[];
}

/** Resolve the item with the disposition `expected` (the networks or clients it names do not fire again on return). */
export interface ExpectedAction extends ActionBase {
    kind: 'expected';
    /** The note the resolve form starts with. */
    note: string;
}

/** Navigate within the console. */
export interface TabAction extends ActionBase {
    kind: 'raise_policy_to_enforce' | 'open_agent_identity' | 'integration_rotate' | 'integration_renew' | 'integration_reinstate' | 'integration_revoke';
    tab: string;
    /** The AI System whose policy editor opens in enforce mode (raise_policy_to_enforce). */
    ai_system_id?: string;
    /** The integration credential the action is about. */
    credential_id?: string;
}

/** Open a docs page. */
export interface LinkAction extends ActionBase {
    kind: 'workload_identity_guide';
    href: string;
}

export type FindingAction = KeyAction | BindNetworksAction | ExpectedAction | TabAction | LinkAction;

export interface InboxItemLike {
    category: string;
    ai_system_id: string | null;
    evidence: Record<string, unknown>;
    state?: string;
}

/** The finding an identity item's evidence names, without `identity.`; null when it names none the console knows. */
export function identityFindingOf(evidence: Record<string, unknown>): IdentityFinding | null {
    const name = getString(evidence, 'finding')?.replace(/^identity\./, '');
    return isIdentityFinding(name) ? name : null;
}

const keyOf = (evidence: Record<string, unknown>): { id: string; name: string | null } | null => {
    const id = getString(evidence, 'api_key_id');
    if (id) return { id, name: getString(evidence, 'api_key_name') ?? null };
    // A partner may name the key only by its reference.
    const ref = getString(evidence, 'credential_ref');
    const match = ref ? /^api_key:(.+)$/.exec(ref) : null;
    return match ? { id: match[1], name: null } : null;
};

const keyName = (key: { id: string; name: string | null }): string => (key.name ? `'${key.name}'` : `the API key ${key.id}`);

const revoke = (key: { id: string; name: string | null }, label = 'Revoke key'): KeyAction => ({
    kind: 'revoke_key',
    label,
    confirm: `Revoke ${keyName(key)}? Every call with it is refused from now on. This cannot be undone: mint or rotate to a new key for the clients that need one.`,
    permission: API_KEYS_MANAGE,
    api_key_id: key.id,
    api_key_name: key.name,
});

const rotate = (key: { id: string; name: string | null }): KeyAction => ({
    kind: 'rotate_key',
    label: 'Rotate key',
    confirm: `Rotate ${keyName(key)}? A new key is minted with its bindings and shown once; the old one keeps working for the overlap you choose, then ends.`,
    permission: API_KEYS_MANAGE,
    api_key_id: key.id,
    api_key_name: key.name,
});

const expected = (what: string): ExpectedAction => ({
    kind: 'expected',
    label: 'Expected',
    confirm: `Resolve this finding as expected? ${what}`,
    permission: null,
    note: 'Expected: a known and intended use of this credential.',
});

const networksOf = (evidence: Record<string, unknown>): string[] =>
    (getArray(evidence, 'networks') ?? []).flatMap((entry) => {
        const network = getString(entry, 'source_network');
        return network === undefined || network === 'erased' ? [] : [network];
    });

/**
 * The actions of an identity finding of the detector (the table of the
 * console: below policy, key in production, the three network findings).
 * Empty for a resolved item, and for an identity item that is no detector
 * finding (a gate exception reminder, a level nobody can present).
 */
export function identityFindingActions(item: InboxItemLike): FindingAction[] {
    if (item.category !== 'identity' || item.state === 'resolved') return [];
    const evidence = item.evidence || {};
    const finding = identityFindingOf(evidence);
    if (!finding) return [];
    const key = getString(evidence, 'credential_class') === 'workload' ? null : keyOf(evidence);
    const agent = getString(evidence, 'agent_identity_id') ?? null;
    const actions: FindingAction[] = [];
    switch (finding) {
        case 'below_policy':
            if (item.ai_system_id) {
                actions.push({
                    kind: 'raise_policy_to_enforce',
                    label: 'Raise policy to enforce',
                    confirm: 'Open this AI System’s identity policy with enforce mode selected? Nothing changes until you save it; once saved, calls below the policy are refused instead of recorded.',
                    permission: IDENTITY_POLICY_MANAGE,
                    tab: `groups:${item.ai_system_id}:governance:identity`,
                    ai_system_id: item.ai_system_id,
                });
            }
            if (key) actions.push(revoke(key, 'Retire credential'));
            else if (agent) {
                actions.push({
                    kind: 'open_agent_identity',
                    label: 'Retire credential',
                    confirm: null,
                    permission: null,
                    tab: agentImplementationLink(agent),
                });
            }
            break;
        case 'key_in_production':
            actions.push({ kind: 'workload_identity_guide', label: 'Move to workload identity', confirm: null, permission: null, href: WORKLOAD_IDENTITY_GUIDE_URL });
            if (key) actions.push(revoke(key));
            break;
        case 'first_seen_network': {
            actions.push(expected('The networks it names are recorded as expected for this credential: they do not raise this finding again when the credential returns to them.'));
            const networks = networksOf(evidence);
            // A plain key only: a guarded key is bound already, and a workload credential has no allowed networks.
            if (key && getString(evidence, 'credential_class') !== 'workload' && evidence.guarded_key !== true && networks.length > 0) {
                actions.push({
                    kind: 'bind_key_networks',
                    label: 'Bind key to networks…',
                    confirm: null,
                    permission: API_KEYS_MANAGE,
                    api_key_id: key.id,
                    api_key_name: key.name,
                    networks,
                });
            }
            if (key) actions.push(revoke(key, 'Revoke'));
            break;
        }
        case 'concurrent_networks':
            // Nothing suppresses this finding: Expected closes this item only.
            actions.push(expected('This item is closed; concurrent use is never suppressed, and the next one raises a new item.'));
            if (key) actions.push(revoke(key, 'Revoke'), rotate(key));
            break;
        case 'first_seen_client':
            actions.push(expected('The clients it names are recorded as expected for this credential: they do not raise this finding again when the credential returns to them.'));
            if (key) actions.push(revoke(key, 'Revoke'));
            break;
    }
    return actions;
}

/** The actions of a partner's finding: revoke or rotate the key it names, when it names one. */
export function externalFindingActions(item: InboxItemLike): FindingAction[] {
    if (item.category !== 'external_finding' || item.state === 'resolved') return [];
    const key = keyOf(item.evidence || {});
    return key ? [revoke(key), rotate(key)] : [];
}

/** The Settings tab of an integration credential, opened on it. */
export const integrationCredentialTab = (credentialId: string): string => `config:integrations:${credentialId}`;

const INTEGRATION_ACTIONS: Record<string, { kind: TabAction['kind']; label: string }> = {
    rotate: { kind: 'integration_rotate', label: 'Rotate' },
    renew: { kind: 'integration_renew', label: 'Renew' },
    reinstate: { kind: 'integration_reinstate', label: 'Reinstate' },
    revoke: { kind: 'integration_revoke', label: 'Revoke' },
};

/**
 * The actions of a native item about an integration credential: each opens
 * Settings → Integrations on the credential, where it is confirmed and done.
 * An expiry reminder names one action (`action`), a suspension two
 * (`actions`); a rate-limit item names credentials (`credential_ids`) and
 * opens the first.
 */
export function integrationItemActions(item: InboxItemLike): FindingAction[] {
    if (item.category !== 'integration' || item.state === 'resolved') return [];
    const evidence = item.evidence || {};
    const credentialId = getString(evidence, 'credential_id') ?? (getArray(evidence, 'credential_ids') ?? []).find((id): id is string => typeof id === 'string');
    if (!credentialId) return [];
    const named = [getString(evidence, 'action'), ...(getArray(evidence, 'actions') ?? [])]
        .filter((name): name is string => typeof name === 'string')
        .map((name) => name.toLowerCase());
    const names = [...new Set(named)].filter((name) => name in INTEGRATION_ACTIONS);
    const tab = integrationCredentialTab(credentialId);
    const actions: FindingAction[] = names.map((name) => ({
        ...INTEGRATION_ACTIONS[name],
        confirm: null,
        permission: INTEGRATION_CREDENTIALS_MANAGE,
        tab,
        credential_id: credentialId,
    }));
    if (actions.length === 0) {
        actions.push({ kind: 'integration_rotate', label: 'Open the credential', confirm: null, permission: null, tab, credential_id: credentialId });
    }
    return actions;
}

/** Every action an item offers about a credential. */
export function inboxItemActions(item: InboxItemLike): FindingAction[] {
    return [...identityFindingActions(item), ...externalFindingActions(item), ...integrationItemActions(item)];
}

// ---------------------------------------------------------------------------
// One-shot intents handed to a screen the action opens
// ---------------------------------------------------------------------------

const enforceIntents = new Set<string>();

/** Ask the Identity tab of `aiSystemId` to open its editor with enforce mode selected (consumed once). */
export function requestEnforceMode(aiSystemId: string): void {
    enforceIntents.add(aiSystemId);
}

/** Whether the Identity tab of `aiSystemId` was asked to open in enforce mode; the request is consumed. */
export function takeEnforceModeRequest(aiSystemId: string): boolean {
    return enforceIntents.delete(aiSystemId);
}
