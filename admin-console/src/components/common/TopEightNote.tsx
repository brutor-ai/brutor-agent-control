/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The caption under a ranked list that shows only its first eight rows: it says
 * so on screen, with the total, so a reader never takes eight rows for all of
 * them. It renders nothing when every row is shown.
 */
export const TOP_ROWS_SHOWN = 8;

export function TopEightNote({ total, noun }: { total: number; noun: string }) {
    if (total <= TOP_ROWS_SHOWN) return null;
    return (
        <p className="text-xs text-muted px-3 py-1.5">
            Top {TOP_ROWS_SHOWN} of {total} {noun}
        </p>
    );
}
