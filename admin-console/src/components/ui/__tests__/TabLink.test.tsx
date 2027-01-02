/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';

import { TabLink } from '../TabLink';

describe('TabLink', () => {
    it('opens the page it names', () => {
        const setActiveTab = vi.fn();
        render(<TabLink tab="agent-policies" setActiveTab={setActiveTab}>Agent Policies</TabLink>);
        fireEvent.click(screen.getByRole('button', { name: 'Agent Policies' }));
        expect(setActiveTab).toHaveBeenCalledWith('agent-policies');
    });

    it('is only the name where there is no way to go there', () => {
        render(<TabLink tab="agent-policies">Agent Policies</TabLink>);
        expect(screen.getByText('Agent Policies')).toBeInTheDocument();
        expect(screen.queryByRole('button')).toBeNull();
    });
});
