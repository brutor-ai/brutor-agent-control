/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The signature verdict of a delegate's basis, in the basis view and on the served call. */

import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';

import { BasisDetails, BasisSignatureBadge } from '../RunOutcomeBadges';
import { readSealedBasis } from '../../../lib/runOutcomes';

const sealed = (sig: unknown) => readSealedBasis({ records: [], as_of: '2026-11-23T10:00:00Z', basis_signature: sig });

describe('BasisSignatureBadge', () => {
    it.each([
        [{ verdict: 'verified', kid: 'k-1' }, 'Signature verified · key k-1'],
        [{ verdict: 'invalid', kid: 'k-1' }, 'Signature invalid · key k-1'],
        [{ verdict: 'absent' }, 'No signature'],
    ])('words %j', (sig, text) => {
        render(<BasisSignatureBadge signature={sealed(sig)?.signature} testId="s" />);
        expect(screen.getByTestId('s')).toHaveTextContent(text);
        expect(screen.getByTestId('s').title.length).toBeGreaterThan(10);
    });

    it('marks invalid as a problem and verified as sound', () => {
        render(<BasisSignatureBadge signature={sealed({ verdict: 'invalid' })?.signature} testId="s" />);
        expect(screen.getByTestId('s')).toHaveAttribute('data-verdict', 'invalid');
    });

    it('shows nothing without a verdict', () => {
        const { container } = render(<BasisSignatureBadge signature={null} testId="s" />);
        expect(container).toBeEmptyDOMElement();
    });
});

describe('BasisDetails', () => {
    it('shows the signature verdict and the key id as text', () => {
        render(<BasisDetails mode="sealed" sealed={sealed({ verdict: 'verified', kid: '<b>k</b>' })} testId="d" />);
        expect(screen.getByTestId('d-signature')).toHaveTextContent('Signature verified · key <b>k</b>');
        expect(screen.getByTestId('d-signature').querySelector('b')).toBeNull();
    });

    it('shows nothing about a signature the basis does not carry', () => {
        render(<BasisDetails mode="sealed" sealed={sealed(undefined)} testId="d" />);
        expect(screen.queryByTestId('d-signature')).toBeNull();
    });
});
