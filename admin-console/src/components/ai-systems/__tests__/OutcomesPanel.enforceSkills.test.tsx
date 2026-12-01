/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The AI System's `enforce_declared_skills` switch: off by default, explained, saved through the AI System update. */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/react';

const mockFetch = vi.fn();
const mockFetchGroup = vi.fn();
const mockSetEnforce = vi.fn();

vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({
        fetchAISystemOutcomes: mockFetch,
        putAISystemOutcomes: vi.fn(),
        fetchResourceGroup: mockFetchGroup,
        setDelegateBasisHealth: vi.fn(),
        setEnforceDeclaredSkills: mockSetEnforce,
    }),
}));

import OutcomesPanel from '../OutcomesPanel';

beforeEach(() => {
    vi.clearAllMocks();
    mockFetch.mockResolvedValue({
        ai_system_id: 'sys-1', outcomes: [], active_outcomes: [], active_contract_version: 1, reportable_ids: [], config_drifted: false,
    });
    mockFetchGroup.mockResolvedValue({ id: 'sys-1', enforce_declared_skills: false });
    mockSetEnforce.mockResolvedValue({ id: 'sys-1', enforce_declared_skills: true });
});

describe('enforce declared skills', () => {
    it('is off by default and says what it does', async () => {
        render(<OutcomesPanel aiSystemId="sys-1" />);
        const toggle = await screen.findByTestId('enforce-declared-skills');
        expect(toggle).not.toBeChecked();
        const help = screen.getByTestId('enforce-declared-skills-help');
        expect(help).toHaveTextContent('flagged on the record');
        expect(help).toHaveTextContent('skill_contract_undeclared');
    });

    it('shows a stored on, and saves a change', async () => {
        mockFetchGroup.mockResolvedValue({ id: 'sys-1', enforce_declared_skills: true });
        render(<OutcomesPanel aiSystemId="sys-1" />);
        const toggle = await screen.findByTestId('enforce-declared-skills');
        await waitFor(() => expect(toggle).toBeChecked());
        mockSetEnforce.mockResolvedValue({ id: 'sys-1', enforce_declared_skills: false });
        fireEvent.click(toggle);
        await waitFor(() => expect(mockSetEnforce).toHaveBeenCalledWith('sys-1', false));
        await waitFor(() => expect(toggle).not.toBeChecked());
    });

    it('puts the switch back and says why when the save is refused', async () => {
        mockSetEnforce.mockRejectedValue(new Error('only valid on an AI System'));
        render(<OutcomesPanel aiSystemId="sys-1" />);
        const toggle = await screen.findByTestId('enforce-declared-skills');
        fireEvent.click(toggle);
        expect(await screen.findByTestId('enforce-declared-skills-error')).toHaveTextContent('only valid');
        expect(toggle).not.toBeChecked();
    });
});

describe('the AI System read of the switches', () => {
    it('says the settings could not be read, with what the other side said, so the switches are not taken for what is saved', async () => {
        mockFetchGroup.mockRejectedValue(new Error('The gateway is not reachable'));
        render(<OutcomesPanel aiSystemId="sys-1" />);
        expect(await screen.findByTestId('read-failed')).toHaveTextContent(/Failed to load the AI System’s settings.*not reachable/);
    });
});
