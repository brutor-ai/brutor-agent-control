/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** Composition: the delegate verdicts on a shared-service edge, in the List and the Diagram. */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';

const mockFetchComposition = vi.fn();
const stableGateway = {
    fetchAISystemContracts: vi.fn().mockResolvedValue({ contracts: [] }),
    fetchSystemHealth: vi.fn().mockResolvedValue({ dependency_health: [] }),
};
vi.mock('../../../hooks/useGateway', () => ({
    useGateway: () => ({
        fetchAISystemComposition: mockFetchComposition,
        fetchAISystemContracts: stableGateway.fetchAISystemContracts,
        fetchSystemHealth: stableGateway.fetchSystemHealth,
    }),
}));

import CompositionTab from '../CompositionTab';
import { COMPOSITION_VIEW_STORAGE_KEY } from '../../../lib/compositionView';
import type { AISystemCompositionView } from '../../../lib/aiSystemTypes';
import { COMPOSITION_PAYLOAD } from './fixtures/compositionPayload';

const SENTENCE = 'Delegate verdicts: 95 ok · 1 capped · 1 missing; basis age at receipt p50 1 s, p95 4 s (last 7 days)';

function withBasis(): AISystemCompositionView {
    const deps = COMPOSITION_PAYLOAD.dependencies.map((d, i) =>
        i === 0
            ? Object.assign({}, d, {
                  outcome_basis: {
                      window_hours: 168,
                      outcomes: 97,
                      by_conformance: { none: 0, ok: 95, capped: 1, missing: 1, invalid: 0 },
                      recorded_age_seconds: { count: 96, p50: 1, p95: 4 },
                  },
              })
            : d,
    );
    return { ...COMPOSITION_PAYLOAD, dependencies: deps };
}

async function renderTab(payload: AISystemCompositionView) {
    mockFetchComposition.mockResolvedValue(payload);
    render(<CompositionTab aiSystemId="sys-demo" windowHours={168} setActiveTab={vi.fn()} />);
    await screen.findByTestId('composition-tab');
}

describe('Composition tab: delegate verdicts', () => {
    beforeEach(() => localStorage.clear());

    it('the List writes the verdicts of the edge', async () => {
        localStorage.setItem(COMPOSITION_VIEW_STORAGE_KEY, 'list');
        await renderTab(withBasis());
        expect(screen.getByTestId('composition-list')).toHaveTextContent(SENTENCE);
    });

    it('the Diagram writes them on the delegation node', async () => {
        localStorage.setItem(COMPOSITION_VIEW_STORAGE_KEY, 'diagram');
        await renderTab(withBasis());
        expect(screen.getByTestId('composition-diagram')).toHaveTextContent('Delegate verdicts');
        expect(screen.getByTestId('composition-diagram')).toHaveTextContent(SENTENCE.replace('Delegate verdicts: ', ''));
    });

    it('says nothing on a payload without edge figures', async () => {
        localStorage.setItem(COMPOSITION_VIEW_STORAGE_KEY, 'list');
        await renderTab(COMPOSITION_PAYLOAD);
        expect(screen.getByTestId('composition-list')).not.toHaveTextContent('Delegate verdicts');
    });
});
