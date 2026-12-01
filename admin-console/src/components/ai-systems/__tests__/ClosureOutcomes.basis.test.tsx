/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The sealed closure's outcomes show each basis, read-only. */

import { describe, expect, it } from 'vitest';
import { render, screen, within } from '@testing-library/react';

import { ClosureOutcomes } from '../ClosureOutcomes';

describe('ClosureOutcomes basis', () => {
    const outcomes = [
        {
            id: 'screening_completed',
            label: 'Applicant screened',
            counts_toward_baseline: true,
            variants: [{ id: 'clear', label: 'Verdict: clear' }],
            basis: { require: ['ruleset', 'record', 'as_of'], max_validity_seconds: 900 },
        },
        { id: 'nothing', label: 'Nothing to do', counts_toward_baseline: false },
    ];

    it('writes the basis of an outcome in canonical order, with its validity', () => {
        render(<ClosureOutcomes outcomes={outcomes} />);
        const items = screen.getAllByTestId('closure-outcome-item');
        expect(within(items[0]).getByTestId('closure-outcome-basis')).toHaveTextContent(
            'Basis: record, as_of, ruleset · valid ≤ 900 s',
        );
    });

    it('shows no basis line on an outcome without one', () => {
        render(<ClosureOutcomes outcomes={outcomes} />);
        expect(within(screen.getAllByTestId('closure-outcome-item')[1]).queryByTestId('closure-outcome-basis')).toBeNull();
    });

    it('ignores a malformed basis', () => {
        render(<ClosureOutcomes outcomes={[{ ...outcomes[1], basis: { require: [], max_validity_seconds: 0 } }]} />);
        expect(screen.queryByTestId('closure-outcome-basis')).toBeNull();
    });
});
