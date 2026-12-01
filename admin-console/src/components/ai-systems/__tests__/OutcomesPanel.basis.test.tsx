/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The catalogue's basis on the declared outcomes editor, and the opt-in
 * health switch. The switch saves through the AI System update, never with
 * the catalogue.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';

const mockFetch = vi.fn();
const mockPut = vi.fn();
const mockFetchGroup = vi.fn();
const mockSetHealth = vi.fn();

vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({
        fetchAISystemOutcomes: mockFetch,
        putAISystemOutcomes: mockPut,
        fetchResourceGroup: mockFetchGroup,
        setDelegateBasisHealth: mockSetHealth,
    }),
}));

import OutcomesPanel from '../OutcomesPanel';
import type { OutcomesResponse } from '../../../lib/runOutcomes';

const CAT = [
    Object.assign(
        { id: 'screened', label: 'Screened', counts_toward_baseline: true },
        { basis: { require: ['record', 'as_of'], max_validity_seconds: 900 } },
    ),
    { id: 'plain', label: 'Plain', counts_toward_baseline: true },
];

function resp(): OutcomesResponse {
    return {
        ai_system_id: 'sys-1',
        outcomes: CAT,
        active_outcomes: CAT,
        active_contract_version: 2,
        reportable_ids: [],
        config_drifted: false,
    };
}

beforeEach(() => {
    vi.clearAllMocks();
    mockFetch.mockResolvedValue(resp());
    mockPut.mockResolvedValue(resp());
    mockFetchGroup.mockResolvedValue({ id: 'sys-1', delegate_basis_health: false });
    mockSetHealth.mockResolvedValue({ id: 'sys-1', delegate_basis_health: true });
});

describe('basis block', () => {
    it('loads a saved basis into four checkboxes and the validity', async () => {
        render(<OutcomesPanel aiSystemId="sys-1" />);
        await screen.findByTestId('outcome-0');
        expect(screen.getByTestId('outcome-0-basis-enabled')).toBeChecked();
        expect(screen.getByTestId('outcome-0-basis-record')).toBeChecked();
        expect(screen.getByTestId('outcome-0-basis-as_of')).toBeChecked();
        expect(screen.getByTestId('outcome-0-basis-ruleset')).not.toBeChecked();
        expect(screen.getByTestId('outcome-0-basis-expires')).not.toBeChecked();
        expect(screen.getByTestId('outcome-0-basis-max')).toHaveValue(900);
        expect(screen.getByTestId('outcome-1-basis-enabled')).not.toBeChecked();
        expect(screen.queryByTestId('outcome-1-basis-record')).toBeNull();
    });

    it('carries the help line about what is sealed and what is judged', async () => {
        render(<OutcomesPanel aiSystemId="sys-1" />);
        await screen.findByTestId('outcome-0');
        expect(screen.getByTestId('outcome-0-basis-help')).toHaveTextContent(
            'does not check the system of record. Record ids are sealed as keyed hashes; the clear id is kept outside the audit chain and can be erased.',
        );
    });

    it('saves the basis in the catalogue, and omits it when switched off', async () => {
        render(<OutcomesPanel aiSystemId="sys-1" />);
        await screen.findByTestId('outcome-0');
        fireEvent.click(screen.getByTestId('outcome-0-basis-ruleset'));
        fireEvent.click(screen.getByTestId('outcome-1-basis-enabled'));
        fireEvent.click(screen.getByTestId('outcome-1-basis-expires'));
        fireEvent.change(screen.getByTestId('outcome-1-basis-max'), { target: { value: '60' } });
        fireEvent.click(screen.getByTestId('outcomes-save'));
        await waitFor(() => expect(mockPut).toHaveBeenCalled());
        const body = mockPut.mock.calls[0][1] as Array<{ basis?: unknown }>;
        expect(body[0].basis).toEqual({ require: ['record', 'as_of', 'ruleset'], max_validity_seconds: 900 });
        expect(body[1].basis).toEqual({ require: ['expires'], max_validity_seconds: 60 });
    });

    it('refuses before a round trip: no field, and a validity out of range', async () => {
        render(<OutcomesPanel aiSystemId="sys-1" />);
        await screen.findByTestId('outcome-0');
        fireEvent.click(screen.getByTestId('outcome-0-basis-record'));
        fireEvent.click(screen.getByTestId('outcome-0-basis-as_of'));
        fireEvent.change(screen.getByTestId('outcome-0-basis-max'), { target: { value: '86401' } });
        fireEvent.click(screen.getByTestId('outcomes-save'));
        expect(await screen.findByTestId('outcome-0-error-basis-require')).toHaveTextContent('require must list 1–4');
        expect(screen.getByTestId('outcome-0-error-basis-max')).toHaveTextContent('1 to 86400');
        expect(mockPut).not.toHaveBeenCalled();
    });

    it('places the server 422 by loc beside the basis fields', async () => {
        mockPut.mockRejectedValue({
            details: {
                detail: [
                    { loc: ['body', 'outcomes', 0, 'basis', 'require'], msg: 'require must list 1–4 distinct basis fields: record, as_of, ruleset, expires' },
                    { loc: ['body', 'outcomes', 0, 'basis', 'max_validity_seconds'], msg: 'max_validity_seconds must be a whole number from 1 to 86400' },
                ],
            },
        });
        render(<OutcomesPanel aiSystemId="sys-1" />);
        await screen.findByTestId('outcome-0');
        fireEvent.click(screen.getByTestId('outcome-0-basis-ruleset'));
        fireEvent.click(screen.getByTestId('outcomes-save'));
        expect(await screen.findByTestId('outcome-0-error-basis-require')).toBeInTheDocument();
        expect(screen.getByTestId('outcome-0-error-basis-max')).toBeInTheDocument();
    });
});

describe('Count basis deviations in this system’s health', () => {
    it('is off by default and states the thresholds in its help', async () => {
        render(<OutcomesPanel aiSystemId="sys-1" />);
        const toggle = await screen.findByTestId('delegate-basis-health');
        await waitFor(() => expect(mockFetchGroup).toHaveBeenCalledWith('sys-1'));
        expect(toggle).not.toBeChecked();
        expect(screen.getByTestId('delegate-basis-health-help')).toHaveTextContent('at least 20');
        expect(screen.getByTestId('delegate-basis-health-help')).toHaveTextContent('1%');
        expect(screen.getByTestId('delegate-basis-health-help')).toHaveTextContent('5%');
    });

    it('reflects the saved setting', async () => {
        mockFetchGroup.mockResolvedValue({ id: 'sys-1', delegate_basis_health: true });
        render(<OutcomesPanel aiSystemId="sys-1" />);
        await waitFor(() => expect(screen.getByTestId('delegate-basis-health')).toBeChecked());
    });

    it('saves through the AI System update, not with the catalogue, and says it takes effect at the next scoring', async () => {
        render(<OutcomesPanel aiSystemId="sys-1" />);
        const toggle = await screen.findByTestId('delegate-basis-health');
        await waitFor(() => expect(mockFetchGroup).toHaveBeenCalled());
        fireEvent.click(toggle);
        await waitFor(() => expect(mockSetHealth).toHaveBeenCalledWith('sys-1', true));
        expect(mockPut).not.toHaveBeenCalled();
        await waitFor(() => expect(screen.getByTestId('delegate-basis-health')).toBeChecked());
        expect(await screen.findByTestId('delegate-basis-health-notice')).toHaveTextContent('next health computation');
    });

    it('puts the switch back and says why when the save fails', async () => {
        mockSetHealth.mockRejectedValue(new Error('nope'));
        render(<OutcomesPanel aiSystemId="sys-1" />);
        const toggle = await screen.findByTestId('delegate-basis-health');
        await waitFor(() => expect(mockFetchGroup).toHaveBeenCalled());
        fireEvent.click(toggle);
        expect(await screen.findByTestId('delegate-basis-health-error')).toHaveTextContent('nope');
        expect(screen.getByTestId('delegate-basis-health')).not.toBeChecked();
    });
});

describe('require_signature', () => {
    it('loads, toggles and saves the signature requirement with the basis', async () => {
        mockFetch.mockResolvedValue({
            ...resp(),
            outcomes: [{ ...CAT[0], basis: { require: ['record'], max_validity_seconds: 900, require_signature: true } }, CAT[1]],
        });
        render(<OutcomesPanel aiSystemId="sys-1" />);
        await screen.findByTestId('outcome-0');
        expect(screen.getByTestId('outcome-0-basis-require-signature')).toBeChecked();
        expect(screen.getByTestId('outcome-0-basis-signature-help')).toHaveTextContent('outcome_signing_jwks');
        fireEvent.click(screen.getByTestId('outcome-1-basis-enabled'));
        fireEvent.click(screen.getByTestId('outcome-1-basis-expires'));
        fireEvent.change(screen.getByTestId('outcome-1-basis-max'), { target: { value: '60' } });
        expect(screen.getByTestId('outcome-1-basis-require-signature')).not.toBeChecked();
        fireEvent.click(screen.getByTestId('outcome-1-basis-require-signature'));
        fireEvent.click(screen.getByTestId('outcomes-save'));
        await waitFor(() => expect(mockPut).toHaveBeenCalled());
        const body = mockPut.mock.calls[0][1] as Array<{ basis?: unknown }>;
        expect(body[0].basis).toEqual({ require: ['record'], max_validity_seconds: 900, require_signature: true });
        expect(body[1].basis).toEqual({ require: ['expires'], max_validity_seconds: 60, require_signature: true });
    });

    it('omits it when off', async () => {
        render(<OutcomesPanel aiSystemId="sys-1" />);
        await screen.findByTestId('outcome-0');
        fireEvent.click(screen.getByTestId('outcome-0-basis-ruleset'));
        fireEvent.click(screen.getByTestId('outcomes-save'));
        await waitFor(() => expect(mockPut).toHaveBeenCalled());
        const body = mockPut.mock.calls[0][1] as Array<{ basis?: Record<string, unknown> }>;
        expect(body[0].basis).not.toHaveProperty('require_signature');
    });
});
