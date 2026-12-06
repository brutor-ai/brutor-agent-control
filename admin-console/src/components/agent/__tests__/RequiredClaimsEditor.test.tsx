/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The pinned claims of an agent identity: rows of a claim name, its type and
 * the value the token must carry, exactly. What the Control Plane says of
 * the claims (its own check, asked by the dialog) is shown beside the rows,
 * and so is what the kind of the identity's provider needs pinned. The rows
 * only say what cannot be sent at all: a value not of its type.
 */

import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, within } from '@testing-library/react';

import RequiredClaimsEditor from '../RequiredClaimsEditor';
import type { ClaimRow } from '../../../lib/workloadPresets';

function Harness({
    initial = [],
    hint = null,
    serverProblems = [],
    spy,
}: {
    initial?: ClaimRow[];
    hint?: string | null;
    serverProblems?: string[];
    spy?: (rows: ClaimRow[]) => void;
}) {
    const [rows, setRows] = useState<ClaimRow[]>(initial);
    return (
        <RequiredClaimsEditor
            rows={rows}
            hint={hint}
            serverProblems={serverProblems}
            onChange={(next) => {
                spy?.(next);
                setRows(next);
            }}
        />
    );
}

const rowsOf = () => screen.queryAllByTestId(/^claim-row-\d+$/);

describe('RequiredClaimsEditor', () => {
    it('adds a row, and edits its name, type and value', () => {
        const spy = vi.fn();
        render(<Harness spy={spy} />);
        expect(rowsOf()).toHaveLength(0);
        fireEvent.click(screen.getByRole('button', { name: /Add claim/ }));
        const row = within(rowsOf()[0]);
        fireEvent.change(row.getByLabelText('Claim name'), { target: { value: 'repository_id' } });
        fireEvent.change(row.getByLabelText('Claim type'), { target: { value: 'integer' } });
        fireEvent.change(row.getByLabelText('Claim value'), { target: { value: '42' } });
        expect(spy).toHaveBeenLastCalledWith([{ name: 'repository_id', type: 'integer', value: '42' }]);
    });

    it('takes true or false for a boolean, from a list', () => {
        const spy = vi.fn();
        render(<Harness initial={[{ name: 'ref_protected', type: 'boolean', value: 'true' }]} spy={spy} />);
        const value = within(rowsOf()[0]).getByLabelText<HTMLSelectElement>('Claim value');
        expect(value.tagName).toBe('SELECT');
        fireEvent.change(value, { target: { value: 'false' } });
        expect(spy).toHaveBeenLastCalledWith([{ name: 'ref_protected', type: 'boolean', value: 'false' }]);
    });

    it('removes a row', () => {
        render(<Harness initial={[{ name: 'a', type: 'string', value: '1' }, { name: 'b', type: 'string', value: '2' }]} />);
        fireEvent.click(within(rowsOf()[0]).getByRole('button', { name: /Remove/ }));
        expect(rowsOf()).toHaveLength(1);
        expect(within(rowsOf()[0]).getByLabelText<HTMLInputElement>('Claim name').value).toBe('b');
    });

    it('shows what the Control Plane said of the claims, and what cannot be sent', () => {
        render(<Harness initial={[{ name: 'a', type: 'integer', value: 'many' }]} serverProblems={['exp: is checked by the verifier and cannot be pinned']} />);
        const problems = screen.getByTestId('claims-problems');
        expect(problems).toHaveTextContent('exp: is checked by the verifier and cannot be pinned');
        expect(problems).toHaveTextContent(/a is not a number/);
    });

    it('refuses nothing the Control Plane accepts: an empty string is a value, and rows are not capped here', () => {
        render(<Harness initial={Array.from({ length: 21 }, (_, i) => ({ name: `c${i}`, type: 'string' as const, value: '' }))} />);
        expect(screen.queryByTestId('claims-problems')).toBeNull();
        expect(screen.getByRole('button', { name: /Add claim/ })).toBeEnabled();
    });

    it('notes what an empty value means, without refusing it', () => {
        render(<Harness initial={[{ name: 'environment', type: 'string', value: '' }]} />);
        expect(screen.getByTestId('claims-empty-note')).toHaveTextContent(/environment.*only a token whose environment is the empty string/);
    });

    it('shows the hint of the provider\'s kind', () => {
        render(<Harness hint="GitHub Actions identities must pin the repository." />);
        expect(screen.getByTestId('claims-hint')).toHaveTextContent('must pin the repository');
    });

    it('says that a value must match exactly, type included', () => {
        render(<Harness />);
        expect(screen.getByTestId('claims-rule')).toHaveTextContent(/exactly/);
    });
});

