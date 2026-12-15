/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The text and lines inside the Mission Control charts come from the theme:
 * a literal light-theme grey is unreadable on the dark surface, and
 * Recharts' default tick grey is under AA there.
 */
import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';
import { render } from '@testing-library/react';
import type { PieLabelRenderProps } from 'recharts';

import { AXIS_TICK, GRID_STROKE, pieSliceLabel } from '../chartTheme';

const label = (percent: number) =>
    pieSliceLabel({ x: 10, y: 20, textAnchor: 'start', name: 'timeout', percent } as unknown as PieLabelRenderProps);

describe('chart theme', () => {
    it('labels a slice in the theme\'s secondary text colour', () => {
        const { container } = render(<svg>{label(0.42)}</svg>);
        const text = container.querySelector('text');
        expect(text).toHaveTextContent('timeout (42%)');
        expect(text).toHaveAttribute('fill', 'var(--color-text-secondary)');
    });

    it('leaves a slice under 5% unlabelled', () => {
        expect(label(0.04)).toBeNull();
    });

    it('draws ticks and gridlines from tokens', () => {
        expect(AXIS_TICK).toEqual({ fontSize: 11, fill: 'var(--color-text-secondary)' });
        expect(GRID_STROKE).toBe('var(--color-border)');
    });

    it('leaves no literal colour on a chart\'s text or lines', () => {
        const source = readFileSync(path.resolve(__dirname, '../MissionControlCharts.tsx'), 'utf8');
        expect(source).not.toMatch(/<text[^>]*fill="#/);
        expect(source).not.toMatch(/stroke="#[0-9a-fA-F]{3,8}"/);
        expect(source).not.toMatch(/tick=\{\{ fontSize: 11 \}\}/);
    });
});
