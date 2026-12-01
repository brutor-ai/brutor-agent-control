/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The status strip: the delegate_basis signal beside health, only when the system opted in. */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';

const mockHealth = vi.fn();
vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({
        fetchSystemHealth: mockHealth,
        fetchAISystemLiveness: vi.fn().mockResolvedValue({ state: 'alive', reason: 'ok', configured: true }),
        fetchAISystemDrift: vi.fn().mockResolvedValue({ events: [], total: 0, open_count: 0, unexplained_count: 0 }),
    }),
}));

import StatusStrip from '../StatusStrip';

const base = { ai_system_id: 'sys-1', health_state: 'healthy', health_score: 1, runs_24h: 1, reasons: [], is_trustworthy: true, computed_at: new Date().toISOString() };
const sig = { min_segments: 20, warn_share: 0.01, fail_share: 0.05 };

beforeEach(() => vi.clearAllMocks());

describe('StatusStrip delegate basis', () => {
    it('has no chip when the signal is off or absent', async () => {
        mockHealth.mockResolvedValue({ ...base, delegate_basis: { enabled: false, ...sig } });
        render(<StatusStrip aiSystemId="sys-1" stats={null} />);
        await waitFor(() => expect(screen.getByTestId('strip-health')).toHaveTextContent('Healthy'));
        expect(screen.queryByTestId('strip-delegate-basis')).toBeNull();
    });

    it('shows the score and the deviations when on and measured', async () => {
        mockHealth.mockResolvedValue({
            ...base,
            delegate_basis: { enabled: true, measured_segments: 400, deviations: 6, deviation_share: 0.015, score: 0.5, ...sig },
        });
        render(<StatusStrip aiSystemId="sys-1" stats={null} />);
        await waitFor(() => expect(screen.getByTestId('strip-delegate-basis')).toHaveTextContent('Delegate basis 50%'));
        expect(screen.getByTestId('strip-delegate-basis').title).toContain('6 of 400 served outcomes deviated');
    });

    it('says not measured under the minimum, and carries the line in the health tooltip', async () => {
        mockHealth.mockResolvedValue({
            ...base,
            delegate_basis: { enabled: true, measured_segments: 3, deviations: 0, deviation_share: null, score: null, ...sig },
        });
        render(<StatusStrip aiSystemId="sys-1" stats={null} />);
        await waitFor(() => expect(screen.getByTestId('strip-delegate-basis')).toHaveTextContent('not measured'));
        expect(screen.getByTestId('strip-health').title).toContain('Delegate basis: not measured');
    });
});
