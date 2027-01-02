/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The rail the stage, contract and assurance diagrams are drawn with. What
 * it must hold: every state and arrow is a cell with its three parts in
 * order (the wide layout places them on a three-row grid by that order),
 * the columns it hands the stylesheet fit what each arrow carries, the
 * tones and markers reach the markup the stylesheet reads, and it never
 * renders a `<style>` (the Content-Security-Policy refuses one).
 */
import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';

import { RailDiagram } from '../RailDiagram';

const steps = [
    { key: 'a', label: 'Alpha', tone: 'ok' as const, strong: true, marker: '▲ here', markerTone: 'ok' as const, attrs: { 'data-testid': 'a' } },
    { key: 'b', label: 'Beta', items: [{ key: 'f', text: 'a fact', tone: 'dim' as const }] },
    { key: 'c', label: 'Gamma', tone: 'past' as const },
];

describe('RailDiagram', () => {
    it('draws every state and arrow as a cell of three parts, in order', () => {
        const { container } = render(
            <RailDiagram
                title="A rail"
                steps={steps}
                links={[{ key: 'ab', items: [{ key: 'r', text: '✗ owner set', tone: 'wait' }], strong: true }, { key: 'bc', label: 'promote', direction: 'back' }]}
                testId="rail"
            />,
        );
        const cells = Array.from(container.querySelectorAll('.rail-track > .rail-cell'));
        expect(cells.map((c) => c.getAttribute('data-kind'))).toEqual(['step', 'link', 'step', 'link', 'step']);
        for (const cell of cells) {
            expect(Array.from(cell.children).map((c) => c.className)).toEqual(['rail-top', 'rail-mid', 'rail-bottom']);
        }
        expect(screen.getByTestId('rail').querySelector('figcaption')).toHaveTextContent('A rail');
        expect(container.querySelector('style, svg')).toBeNull();
    });

    it('sizes a column by what its arrow carries', () => {
        const { container } = render(
            <RailDiagram
                title="t"
                steps={steps}
                links={[{ key: 'ab', items: [{ key: 'r', text: 'x' }] }, { key: 'bc', label: 'v+1' }]}
            />,
        );
        const track = container.querySelector<HTMLElement>('.rail-track');
        expect(track?.style.getPropertyValue('--rail-columns')).toBe(
            'minmax(5.5rem, 1fr) minmax(min-content, 1.15fr) minmax(5.5rem, 1fr) minmax(3.5rem, 0.45fr) minmax(5.5rem, 1fr)',
        );
        expect(track).toHaveAttribute('data-labelled', 'true');
    });

    it('gives a bare arrow a narrow column and says the rail carries no labels', () => {
        const { container } = render(<RailDiagram title="t" steps={steps.slice(0, 2)} links={[{ key: 'ab' }]} />);
        const track = container.querySelector<HTMLElement>('.rail-track');
        expect(track?.style.getPropertyValue('--rail-columns')).toBe('minmax(5.5rem, 1fr) 1.75rem minmax(5.5rem, 1fr)');
        expect(track).toHaveAttribute('data-labelled', 'false');
    });

    it('hands the stylesheet the tones, the strong border, the marker and the direction', () => {
        const { container } = render(
            <RailDiagram title="t" steps={steps.slice(0, 2)} links={[{ key: 'ab', direction: 'back', strong: true }]} />,
        );
        const node = screen.getByTestId('a').querySelector('.rail-node');
        expect(node).toHaveAttribute('data-tone', 'ok');
        expect(node).toHaveAttribute('data-strong', 'true');
        expect(screen.getByText('▲ here')).toHaveAttribute('data-tone', 'ok');
        expect(screen.getByText('a fact')).toHaveAttribute('data-tone', 'dim');
        const arrow = container.querySelector('.rail-arrow');
        expect(arrow).toHaveAttribute('data-direction', 'back');
        expect(arrow).toHaveAttribute('data-strong', 'true');
        expect(arrow).toHaveAttribute('aria-hidden', 'true');
    });

    it('refuses a rail whose arrows do not join its states', () => {
        expect(() => render(<RailDiagram title="t" steps={steps} links={[{ key: 'ab' }]} />)).toThrow(/3 states need 2 arrows/);
    });
});
