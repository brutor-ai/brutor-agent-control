/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A registry text in a generated Markdown table stays one cell: its pipes
 * are escaped, and so are its backslashes first, so a text ending in `\`
 * before a `|` cannot turn the escape back into a cell break (CodeQL
 * js/incomplete-sanitization, public alert 37). Rendered text is unchanged:
 * Markdown shows `\\` as `\`.
 */
import { describe, expect, it } from 'vitest';

import { readmeTables } from '../../scripts/gen-env-docs.mjs';

/** The cells of one Markdown table row, split on unescaped pipes only. */
function cells(row: string): string[] {
    return row.replace(/^\|/, '').replace(/\|$/, '').split(/(?<!\\)(?:\\\\)*\|/);
}

function row(description: string): string {
    const registry = {
        variables: [
            {
                name: 'BRUTOR_X',
                build_name: null,
                read_by: 'container',
                type: 'string',
                default: null,
                edition: 'both',
                description,
                accepted: 'any',
                example: 'x',
            },
        ],
    };
    const line = readmeTables(registry as never)
        .split('\n')
        .find((l) => l.startsWith('| `BRUTOR_X`'));
    expect(line).toBeDefined();
    return line as string;
}

describe('a registry text in a table cell', () => {
    it('keeps a pipe inside its cell', () => {
        expect(cells(row('a | b'))).toHaveLength(7);
    });

    it('keeps a backslash before a pipe inside its cell', () => {
        const line = row('C:\\path\\|then');
        expect(cells(line)).toHaveLength(7);
        expect(line).toContain('C:\\\\path\\\\\\|then');
    });
});
