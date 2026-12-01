/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The declared risk classes of a skill version: a box per class and
 * "Declared: none". With nothing ticked the skill is not declared (null),
 * which the editor explains: a group whose grants deny a risk class refuses
 * it. A fixed version's declaration is read-only.
 */

import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, cleanup } from '@testing-library/react';
import SkillRiskClassesEditor from '../SkillRiskClassesEditor';

afterEach(cleanup);

describe('SkillRiskClassesEditor', () => {
    it('explains that an undeclared skill is refused by risk grants', () => {
        render(<SkillRiskClassesEditor value={null} readOnly={false} onSave={vi.fn()} />);
        expect(screen.getByTestId('skill-risk-undeclared').textContent).toContain('deny_tool_risk');
    });

    it('saves the ticked classes sorted, none as [], nothing as null', async () => {
        const onSave = vi.fn();
        render(<SkillRiskClassesEditor value={null} readOnly={false} onSave={onSave} />);
        fireEvent.click(screen.getByLabelText('Read-only'));
        fireEvent.click(screen.getByLabelText('Idempotent'));
        expect(screen.queryByTestId('skill-risk-undeclared')).toBeNull();
        fireEvent.click(screen.getByText('Save risk classes'));
        await waitFor(() => expect(onSave).toHaveBeenLastCalledWith(['idempotent', 'read_only']));

        fireEvent.click(screen.getByLabelText('Declared: none'));
        expect(screen.getByLabelText<HTMLInputElement>('Read-only').checked).toBe(false);
        fireEvent.click(screen.getByText('Save risk classes'));
        await waitFor(() => expect(onSave).toHaveBeenLastCalledWith([]));

        fireEvent.click(screen.getByLabelText('Declared: none'));
        fireEvent.click(screen.getByText('Save risk classes'));
        await waitFor(() => expect(onSave).toHaveBeenLastCalledWith(null));
    });

    it('shows a saved declaration and is read-only on a fixed version', () => {
        render(<SkillRiskClassesEditor value={[]} readOnly onSave={vi.fn()} />);
        const none = screen.getByLabelText<HTMLInputElement>('Declared: none');
        expect(none.checked).toBe(true);
        expect(none.disabled).toBe(true);
        expect(screen.queryByText('Save risk classes')).toBeNull();
    });
});
