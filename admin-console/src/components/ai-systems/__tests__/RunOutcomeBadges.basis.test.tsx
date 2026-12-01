/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The basis badge and the expandable basis: clear ids only where the API
 * returned them, "record id erased" with kind and version after an erasure,
 * the sealed form (12 hex digits and "sealed id") for segments, and nothing
 * of a value rendered as markup.
 */

import { describe, expect, it } from 'vitest';
import { render, screen, within } from '@testing-library/react';

import { BasisConformanceBadge, BasisDetails } from '../RunOutcomeBadges';
import { readSealedBasis, readClearBasis } from '../../../lib/runOutcomes';

const SEALED = readSealedBasis({
    carrier: 'header',
    received_at: '2026-11-23T10:00:05Z',
    raw_hmac: 'rraw1:k1:00',
    records: [{ kind: 'application', id_hmac: 'rid1:k1:0123456789abcdef0123', version: '7' }],
    as_of: '2026-11-23T10:00:00Z',
    ruleset: 'sanctions@2026.11',
    expires: '2026-11-23T10:30:00Z',
    expires_effective: '2026-11-23T10:15:00Z',
});

describe('BasisConformanceBadge', () => {
    it.each([
        ['none', 'No basis required'],
        ['ok', 'Basis ok'],
        ['capped', 'Basis ok · expiry capped'],
        ['missing', 'Basis missing'],
        ['invalid', 'Basis invalid'],
    ] as const)('words %s as "%s"', (value, label) => {
        render(<BasisConformanceBadge conformance={value} testId="b" />);
        expect(screen.getByTestId('b')).toHaveTextContent(label);
        expect(screen.getByTestId('b').title.length).toBeGreaterThan(10);
    });

    it('shows nothing for null', () => {
        const { container } = render(<BasisConformanceBadge conformance={null} testId="b" />);
        expect(container).toBeEmptyDOMElement();
    });
});

describe('BasisDetails', () => {
    it('clear mode shows the clear id, the times, the carrier and both expiries', () => {
        render(
            <BasisDetails
                mode="clear"
                sealed={SEALED}
                clear={readClearBasis({ records: [{ kind: 'application', id: 'A-1001', version: '7' }] })}
                testId="d"
            />,
        );
        const d = screen.getByTestId('d');
        expect(within(d).getByTestId('d-record-0')).toHaveTextContent('application · A-1001 · version 7');
        expect(d).toHaveTextContent('sanctions@2026.11');
        expect(d).toHaveTextContent('Reported expiry');
        expect(d).toHaveTextContent('Effective expiry');
        expect(d).toHaveTextContent('header');
        expect(d.textContent).not.toContain('0123456789ab');
    });

    it('after an erasure says "record id erased" with kind and version, never the clear id', () => {
        render(<BasisDetails mode="clear" sealed={SEALED} clear={null} erased testId="d" />);
        expect(screen.getByTestId('d-record-0')).toHaveTextContent('record id erased · application · version 7');
    });

    it('says the id is withheld when the caller may not read stored bodies', () => {
        render(<BasisDetails mode="clear" sealed={SEALED} clear={null} withheld testId="d" />);
        expect(screen.getByTestId('d-record-0')).toHaveTextContent('record id withheld');
    });

    it('sealed mode shows kind, version and the first 12 hex digits as a sealed id', () => {
        render(<BasisDetails mode="sealed" sealed={SEALED} testId="d" />);
        expect(screen.getByTestId('d-record-0')).toHaveTextContent('application · version 7 · 0123456789ab sealed id');
        expect(screen.getByTestId('d').textContent).not.toContain('0123456789abcdef0123');
    });

    it('sealed mode never shows a clear id even when one is passed', () => {
        render(
            <BasisDetails mode="sealed" sealed={SEALED} clear={readClearBasis({ records: [{ kind: 'application', id: 'LEAKED-ID', version: '7' }] })} testId="d" />,
        );
        expect(screen.getByTestId('d').textContent).not.toContain('LEAKED-ID');
    });

    it('an invalid basis names the problem and the raw text as text, or "erased"', () => {
        const bad = readSealedBasis({ carrier: 'header', received_at: 't', raw_hmac: 'rraw1:k1:00', problem: 'bad_timestamp' });
        const raw = '<img src=x onerror=alert(1)>';
        const { rerender } = render(<BasisDetails mode="clear" sealed={bad} clear={readClearBasis({ raw })} testId="d" />);
        expect(screen.getByTestId('d-problem')).toHaveTextContent('bad_timestamp');
        expect(screen.getByTestId('d-raw')).toHaveTextContent(raw);
        expect(screen.getByTestId('d').querySelector('img')).toBeNull();
        rerender(<BasisDetails mode="clear" sealed={bad} clear={null} erased testId="d" />);
        expect(screen.getByTestId('d-raw')).toHaveTextContent('erased');
    });

    it('lists the fields a missing basis lacks, and says when the stored basis is unreadable', () => {
        const miss = readSealedBasis({ carrier: 'metadata', received_at: 't', missing: ['as_of', 'ruleset'] });
        const { rerender } = render(<BasisDetails mode="sealed" sealed={miss} testId="d" />);
        expect(screen.getByTestId('d-missing')).toHaveTextContent('as_of, ruleset');
        rerender(<BasisDetails mode="clear" sealed={null} unreadable testId="d" />);
        expect(screen.getByTestId('d')).toHaveTextContent('not readable');
    });
});
