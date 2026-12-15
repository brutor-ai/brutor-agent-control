/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The actions an Inbox item offers about a credential, derived from its
 * evidence alone: the detector's identity findings, the findings partners
 * post, and the native items about an integration credential. Evidence of
 * the wrong shape (a partner's, say) offers no action rather than a wrong one.
 */

import { describe, expect, it } from 'vitest';

import {
    API_KEYS_MANAGE,
    externalFindingActions,
    identityFindingActions,
    inboxItemActions,
    integrationCredentialTab,
    integrationItemActions,
    requestEnforceMode,
    takeEnforceModeRequest,
    type FindingAction,
} from '../identityFindingActions';
import { IDENTITY_POLICY_MANAGE } from '../identityPolicy';

const KEY = { credential_ref: 'api_key:k-1', credential_class: 'key', api_key_id: 'k-1', agent_identity_id: null, stage: 'active', lowered_floor: false, guarded_key: false };
const WORKLOAD = { credential_ref: 'token:idp:sub', credential_class: 'workload', api_key_id: null, agent_identity_id: 'agent-7', stage: 'active', lowered_floor: false, guarded_key: false };
const NETWORKS = [
    { source_network: '203.0.113.0/24', network_class: 'other', network_label: 'as64500:DE', first_seen: 'a', last_seen: 'b', expected: false },
    { source_network: 'erased', network_class: 'other', network_label: null, first_seen: 'a', last_seen: 'b', expected: false },
];

const identity = (finding: string, evidence: Record<string, unknown>, extra: Partial<{ ai_system_id: string | null; state: string }> = {}) => ({
    category: 'identity',
    ai_system_id: 'sys-1',
    state: 'open',
    evidence: { finding: `identity.${finding}`, ...evidence },
    ...extra,
});

const kinds = (actions: FindingAction[]) => actions.map((a) => `${a.kind}:${a.label}`);

describe('the identity findings', () => {
    it('below policy: raise the policy to enforce, and retire the key', () => {
        const actions = identityFindingActions(identity('below_policy', { ...KEY, proxy_log_ids: [1] }));
        expect(kinds(actions)).toEqual(['raise_policy_to_enforce:Raise policy to enforce', 'revoke_key:Retire credential']);
        const raise = actions[0];
        expect(raise).toMatchObject({ tab: 'groups:sys-1:governance:identity', ai_system_id: 'sys-1', permission: IDENTITY_POLICY_MANAGE });
        expect(raise.confirm).toMatch(/Nothing changes until you save it/);
        expect(actions[1]).toMatchObject({ api_key_id: 'k-1', permission: API_KEYS_MANAGE });
        expect(actions[1].confirm).toMatch(/cannot be undone/);
    });

    it('below policy of a workload credential: retire it at its agent identity', () => {
        expect(identityFindingActions(identity('below_policy', WORKLOAD))).toEqual([
            expect.objectContaining({ kind: 'raise_policy_to_enforce' }),
            expect.objectContaining({ kind: 'open_agent_identity', label: 'Retire credential', tab: 'a2a-identities:agent-7:implementation' }),
        ]);
    });

    it('below policy without an AI System: no policy to raise', () => {
        expect(kinds(identityFindingActions(identity('below_policy', KEY, { ai_system_id: null })))).toEqual(['revoke_key:Retire credential']);
    });

    it('key in production: the workload identity guide, and revoke the key', () => {
        const actions = identityFindingActions(identity('key_in_production', KEY));
        expect(kinds(actions)).toEqual(['workload_identity_guide:Move to workload identity', 'revoke_key:Revoke key']);
        expect(actions[0]).toMatchObject({ href: 'https://docs.brutor.ai/build-demo-system-agent/identity/production/' });
    });

    it('first seen network: Expected, bind a plain key to the networks it names (never an erased one), revoke', () => {
        const actions = identityFindingActions(identity('first_seen_network', { ...KEY, networks: NETWORKS }));
        expect(kinds(actions)).toEqual(['expected:Expected', 'bind_key_networks:Bind key to networks…', 'revoke_key:Revoke']);
        expect(actions[1]).toMatchObject({ api_key_id: 'k-1', networks: ['203.0.113.0/24'] });
        expect(actions[0].confirm).toMatch(/do not raise this finding again/);
    });

    it('first seen network of a guarded key or a workload credential: nothing to bind', () => {
        expect(kinds(identityFindingActions(identity('first_seen_network', { ...KEY, guarded_key: true, networks: NETWORKS })))).toEqual(['expected:Expected', 'revoke_key:Revoke']);
        expect(kinds(identityFindingActions(identity('first_seen_network', { ...WORKLOAD, networks: NETWORKS })))).toEqual(['expected:Expected']);
    });

    it('concurrent networks: Expected closes this item only; revoke, rotate', () => {
        const actions = identityFindingActions(identity('concurrent_networks', { ...KEY, networks: NETWORKS, window_minutes: 10 }));
        expect(kinds(actions)).toEqual(['expected:Expected', 'revoke_key:Revoke', 'rotate_key:Rotate key']);
        expect(actions[0].confirm).toMatch(/never suppressed/);
    });

    it('first seen client: Expected and revoke', () => {
        expect(kinds(identityFindingActions(identity('first_seen_client', { ...KEY, client_labels: [] })))).toEqual(['expected:Expected', 'revoke_key:Revoke']);
    });

    it('offers nothing for a resolved item, another category, or an identity item that is no detector finding', () => {
        expect(identityFindingActions(identity('concurrent_networks', KEY, { state: 'resolved' }))).toEqual([]);
        expect(identityFindingActions({ category: 'drift', ai_system_id: 's', evidence: { finding: 'identity.below_policy', ...KEY } })).toEqual([]);
        expect(identityFindingActions({ category: 'identity', ai_system_id: 's', evidence: { exception_id: 'e' } })).toEqual([]);
        expect(identityFindingActions({ category: 'identity', ai_system_id: 's', evidence: { finding: 42 } })).toEqual([]);
    });

    it('every action that changes something asks first and names its permission', () => {
        const all = [
            ...identityFindingActions(identity('below_policy', KEY)),
            ...identityFindingActions(identity('concurrent_networks', KEY)),
            ...identityFindingActions(identity('first_seen_network', { ...KEY, networks: NETWORKS })),
        ];
        const asked = all.filter((a) => a.kind === 'revoke_key' || a.kind === 'raise_policy_to_enforce' || a.kind === 'expected');
        expect(asked.length).toBeGreaterThan(4);
        expect(asked.filter((a) => !a.confirm).map((a) => a.kind)).toEqual([]);
        const keyActions = all.filter((a) => a.kind === 'revoke_key' || a.kind === 'rotate_key' || a.kind === 'bind_key_networks');
        expect(keyActions.filter((a) => a.permission !== API_KEYS_MANAGE).map((a) => a.kind)).toEqual([]);
    });
});

describe('a partner’s finding', () => {
    const external = (evidence: Record<string, unknown>) => ({ category: 'external_finding', ai_system_id: null, state: 'open', evidence });

    it('revokes or rotates the key it names, by id or by reference', () => {
        expect(kinds(externalFindingActions(external({ api_key_id: 'k-9', kind: 'credential_leak' })))).toEqual(['revoke_key:Revoke key', 'rotate_key:Rotate key']);
        expect(externalFindingActions(external({ credential_ref: 'api_key:k-8' }))[0]).toMatchObject({ api_key_id: 'k-8' });
    });

    it('offers nothing when it names no key, or names one in a shape that is not text', () => {
        expect(externalFindingActions(external({ credential_ref: 'token:idp:sub' }))).toEqual([]);
        expect(externalFindingActions(external({ api_key_id: { $ne: null } }))).toEqual([]);
        expect(externalFindingActions(external({ api_key_id: '' }))).toEqual([]);
    });
});

describe('an integration credential’s item', () => {
    const integration = (evidence: Record<string, unknown>) => ({ category: 'integration', ai_system_id: null, state: 'open', evidence });

    it('an expiry reminder opens the credential for its one action', () => {
        const [action] = integrationItemActions(integration({ credential_id: 'int-1', action: 'Rotate' }));
        expect(action).toMatchObject({ kind: 'integration_rotate', label: 'Rotate', tab: 'config:integrations:int-1', credential_id: 'int-1' });
        expect(integrationItemActions(integration({ credential_id: 'int-2', action: 'Renew' }))[0]).toMatchObject({ kind: 'integration_renew' });
    });

    it('a suspension offers reinstate and revoke; a rate-limit item opens its first credential', () => {
        expect(kinds(integrationItemActions(integration({ credential_id: 'int-1', actions: ['Reinstate', 'Revoke'], reason: 'rate_abuse' })))).toEqual([
            'integration_reinstate:Reinstate',
            'integration_revoke:Revoke',
        ]);
        expect(integrationItemActions(integration({ credential_ids: ['int-3', 'int-4'], limit: 'burst' }))).toEqual([
            expect.objectContaining({ label: 'Open the credential', tab: integrationCredentialTab('int-3') }),
        ]);
        expect(integrationItemActions(integration({}))).toEqual([]);
    });

    it('is gathered with the others for the item detail', () => {
        expect(inboxItemActions(integration({ credential_id: 'int-1', action: 'Renew' }))).toHaveLength(1);
        expect(inboxItemActions(identity('key_in_production', KEY))).toHaveLength(2);
    });
});

describe('the enforce-mode request', () => {
    it('is handed to the Identity tab of that system once', () => {
        requestEnforceMode('sys-1');
        expect(takeEnforceModeRequest('sys-2')).toBe(false);
        expect(takeEnforceModeRequest('sys-1')).toBe(true);
        expect(takeEnforceModeRequest('sys-1')).toBe(false);
    });
});
