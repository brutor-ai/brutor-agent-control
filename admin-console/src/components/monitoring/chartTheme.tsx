/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import type { PieLabelRenderProps } from 'recharts';

/**
 * The text and lines inside a chart, from the theme: Recharts' own defaults
 * (#666 ticks) and a light-theme literal are under AA, or glaring, on the
 * dark theme's surface. Secondary text is 7.6:1 on the light surface and
 * 12:1 on the dark one.
 */
export const AXIS_TICK = { fontSize: 11, fill: 'var(--color-text-secondary)' } as const;
export const GRID_STROKE = 'var(--color-border)';

/** A slice's name and share beside it; slices under 5% go unlabelled. */
export function pieSliceLabel(props: PieLabelRenderProps) {
    const pct = Number(props.percent) || 0;
    if (pct < 0.05) return null;
    return (
        <text x={props.x} y={props.y} textAnchor={props.textAnchor} fill={AXIS_TICK.fill} fontSize={10}>
            {props.name} ({(pct * 100).toFixed(0)}%)
        </text>
    );
}
