/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The lifecycle gate's "level cannot be presented" names, for each agent,
 * why each form is not presentable, in the same words as the AI System's
 * credential forms panel: both read one list of reason codes, so the gate
 * and the identity view never disagree.
 */

import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';

import LevelNotPresentable from '../LevelNotPresentable';
import { agentFormReasonText } from '../../../lib/credentialForms';
import type { GateRequirement } from '../../../lib/aiSystemTypes';

afterEach(cleanup);

const REQUIREMENT = {
    key: 'workload_identity_enforced',
    label: 'Machine callers authenticate with workload identity',
    satisfied: false,
    detail: 'x',
    unmet_reasons: ['required_level_not_presentable'],
    presentability: {
        required: 'workload_pop',
        stage: 'active',
        lowered_by: [],
        installation_offers_level: true,
        offered_forms: [{ form: 'dpop_brutor_token', level: 'workload_pop', credential_kind: 'brutor_token', label: 'DPoP-bound Brutor token' }],
        forms_at_level: ['dpop_brutor_token'],
        agents_total: 1,
        agents_unable: [
            {
                agent_id: 'agent-1', name: 'screener', idp_server_id: 'spire', group_id: 'sys-1', reason: 'below_level', required: 'workload_pop', required_differs: false,
                reaches: 'workload', forms: ['workload_token'], forms_not_offered: [],
                form_verdicts: [
                    { form: 'dpop_brutor_token', presentable: false, reasons: ['binding_excludes_form'] },
                    { form: 'x509_svid', presentable: false, reasons: ['issuer_not_spiffe', 'required_claims_present'] },
                ],
            },
        ],
        agents_unable_total: 1,
        docs_url: null,
    },
} as unknown as GateRequirement;

describe('LevelNotPresentable: why each agent cannot present a form', () => {
    it('lists each form with the reasons, in the words of the credential forms panel', () => {
        render(<LevelNotPresentable requirement={REQUIREMENT} aiSystemId="sys-1" testId="np" />);
        const agents = screen.getByTestId('np-agents');
        const dpop = within(agents).getByTestId('np-agent-1-dpop_brutor_token');
        expect(dpop).toHaveTextContent('DPoP-bound Brutor token');
        expect(dpop).toHaveTextContent(agentFormReasonText(['binding_excludes_form']));
        expect(within(agents).getByTestId('np-agent-1-x509_svid')).toHaveTextContent(agentFormReasonText(['issuer_not_spiffe', 'required_claims_present']));
    });
});
