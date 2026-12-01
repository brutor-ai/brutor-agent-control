/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The stacked cost-composition chart: adaptive grain via the shared
 * rule, "other" band presence, and the honest empty state.
 */

import { describe, it, expect, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';

import { CostCompositionChart, CostSeriesResponse } from '../MissionControlCharts';

function series(days: number, keys = ['openai', 'other'], dimension = 'provider'): CostSeriesResponse {
    const start = new Date('2026-01-01T00:00:00Z');
    return {
        dimension,
        grain: 'day',
        keys: keys.map(k => ({ key: k, name: k === 'other' ? 'Other' : k })),
        data: Array.from({ length: days }, (_, i) => {
            const d = new Date(start);
            d.setUTCDate(d.getUTCDate() + i);
            return {
                date: d.toISOString().slice(0, 10),
                values: Object.fromEntries(keys.map(k => [k, { cost: 1, requests: 1 }])),
            };
        }),
    };
}

describe('CostCompositionChart', () => {
    it('labels the grain from the shared day→week→month rule', () => {
        const { rerender } = render(<CostCompositionChart series={series(14)} />);
        expect(screen.getByText(/daily buckets/)).toBeInTheDocument();

        rerender(<CostCompositionChart series={series(90)} />);
        expect(screen.getByText(/weekly buckets/)).toBeInTheDocument();

        rerender(<CostCompositionChart series={series(365)} />);
        expect(screen.getByText(/monthly buckets/)).toBeInTheDocument();
    });

    it('renders the honest empty state without data', () => {
        render(<CostCompositionChart series={null} />);
        expect(screen.getByText('No cost data for this period')).toBeInTheDocument();
    });

    it('names the dimension in the header', () => {
        render(<CostCompositionChart series={series(10)} />);
        expect(screen.getByText(/by provider/)).toBeInTheDocument();
    });

    it('offers the dimensions, model / tool and price kind among them, and says which one is chosen', () => {
        const onDimensionChange = vi.fn();
        render(<CostCompositionChart series={series(10)} dimension="provider" onDimensionChange={onDimensionChange} />);
        const select = screen.getByLabelText<HTMLSelectElement>('Cost composition by');
        expect([...select.options].map((o) => [o.value, o.textContent])).toEqual([
            ['provider', 'Provider'],
            ['model', 'Model'],
            ['team', 'Team (resource group)'],
            ['resource_type', 'Model / tool'],
            ['price_kind', 'Price kind'],
        ]);
        fireEvent.change(select, { target: { value: 'price_kind' } });
        expect(onDimensionChange).toHaveBeenCalledWith('price_kind');
    });

    it('keeps the selector when a dimension has no data, so the choice can be undone', () => {
        render(<CostCompositionChart series={null} dimension="price_kind" onDimensionChange={vi.fn()} />);
        expect(screen.getByLabelText<HTMLSelectElement>('Cost composition by').value).toBe('price_kind');
        expect(screen.getByText('No cost data for this period')).toBeInTheDocument();
    });

    it('names the bands of a model / tool series in words', () => {
        render(<CostCompositionChart series={series(10, ['model', 'tool'], 'resource_type')} dimension="resource_type" onDimensionChange={vi.fn()} />);
        expect(screen.getByText(/by resource type/)).toBeInTheDocument();
    });
});
