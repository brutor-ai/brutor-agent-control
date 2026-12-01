/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The minimum credential level a policy may require offers exactly what the
 * Control Plane accepts: a group's policy may not require less than the
 * floor it inherits (`inherited_floor`, which the server lowers to bound_key
 * for a production AI System under a gate exception or the tenant setting),
 * and the tenant default has no floor. A stored policy below the floor still
 * shows its level. Choosing bound_key shows what it weakens and the
 * guardrails that hold.
 */

import { describe, expect, it, vi } from 'vitest';
import { render, screen, within } from '@testing-library/react';

import IdentityPolicyFields from '../IdentityPolicyFields';
import { toDraft } from '../policyDraft';
import { DEVELOPMENT_DEFAULT, NETWORK_BOUND_GUARDRAILS, NETWORK_BOUND_RISK, type AssuranceLevel } from '../../../lib/identityPolicy';

const renderFields = (min_assurance: AssuranceLevel, floor: AssuranceLevel | null = null) =>
    render(
        <IdentityPolicyFields
            draft={toDraft({ ...DEVELOPMENT_DEFAULT, min_assurance })}
            onChange={vi.fn()}
            fieldError={() => null}
            issuers={[]}
            idPrefix="t"
            floor={floor}
        />,
    );

const levelOptions = () => within(screen.getByLabelText('Minimum credential level')).getAllByRole('option').map((option) => option.getAttribute('value'));

describe('IdentityPolicyFields: the minimum credential level', () => {
    it('offers every level, bound key included, where nothing is inherited (the tenant default)', () => {
        renderFields('key');
        expect(levelOptions()).toEqual(['key', 'bound_key', 'workload', 'workload_pop']);
    });

    it('offers every level under a floor of key (a group in development)', () => {
        renderFields('key', 'key');
        expect(levelOptions()).toEqual(['key', 'bound_key', 'workload', 'workload_pop']);
    });

    it('does not offer bound key, nor key, where the server requires workload identity (production, nothing lowered)', () => {
        renderFields('workload', 'workload');
        expect(levelOptions()).toEqual(['workload', 'workload_pop']);
    });

    it('offers bound key where the server lowered the floor to it (a gate exception or the tenant setting)', () => {
        renderFields('workload', 'bound_key');
        expect(levelOptions()).toEqual(['bound_key', 'workload', 'workload_pop']);
    });

    it('offers only proof of possession under a high-risk floor', () => {
        renderFields('workload_pop', 'workload_pop');
        expect(levelOptions()).toEqual(['workload_pop']);
    });

    it('still shows a stored level below the floor, so it can be seen and raised', () => {
        renderFields('key', 'workload');
        expect(levelOptions()).toEqual(['key', 'workload', 'workload_pop']);
        expect(screen.getByLabelText('Minimum credential level')).toHaveValue('key');
    });

    it('says what bound key weakens, and the guardrails, when it is chosen', () => {
        renderFields('bound_key', 'bound_key');
        const note = screen.getByTestId('bound-key-trade-off');
        expect(note).toHaveTextContent(NETWORK_BOUND_RISK);
        expect(note).toHaveTextContent(/attributed to this agent/);
        expect(within(note).getAllByRole('listitem').map((item) => item.textContent)).toEqual([...NETWORK_BOUND_GUARDRAILS]);
    });

    it('says nothing of bound key for another level', () => {
        renderFields('workload', 'bound_key');
        expect(screen.queryByTestId('bound-key-trade-off')).toBeNull();
    });
});
