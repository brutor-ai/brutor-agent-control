/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A rail: states in a row, joined by arrows, with words under the states
 * and under the arrows. The system's stage, a contract version's states and
 * the assurance loop are all drawn with it.
 *
 * Why HTML and not an SVG: the console's Content-Security-Policy
 * (`style-src 'self' 'nonce-…'`) refuses a `<style>` element React renders,
 * so a drawing cannot carry its own stylesheet. And an SVG scales its text
 * with its width: 9px in a
 * 1040-wide drawing is 5px in a 600px column. Here the text is the
 * console's text at the console's size (rem, so the font-size setting
 * reaches it), it wraps instead of running into its neighbour, and the
 * colours are the theme's tokens (`.rail-*` in `src/styles/globals.css`).
 *
 * Layout, by the width of the rail's own container (a container query, so
 * the same rail works in a full-width tab and in a half-width column): wide,
 * one row on a grid whose three rows line every box and arrow up whatever
 * wraps; narrow, one state per line with its words beside it and the arrows
 * pointing down.
 */

import type { CSSProperties, ReactNode } from 'react';

/** How a state is drawn. Colour is never the only signal: the words say it too. */
export type RailTone = 'neutral' | 'ok' | 'wait' | 'stop' | 'past';

/** How a line of words under a state or an arrow reads. */
export type RailItemTone = 'plain' | 'ok' | 'wait' | 'dim';

export interface RailItem {
    key: string;
    text: ReactNode;
    tone?: RailItemTone;
}

/** `data-*` attributes and a test id, set on the state's or arrow's cell. */
export type RailAttributes = Record<`data-${string}`, string>;

export interface RailStep {
    key: string;
    label: ReactNode;
    tone?: RailTone;
    /** Drawn with the heavier border: the current stage, "you are here". */
    strong?: boolean;
    /** The line straight under the box ("▲ this system"). */
    marker?: ReactNode;
    markerTone?: RailItemTone;
    /** Lines under the marker. */
    items?: RailItem[];
    /** Anything else under the box (a button). */
    extra?: ReactNode;
    attrs?: RailAttributes;
}

export interface RailLink {
    key: string;
    /** The word on the arrow ("promote"). */
    label?: ReactNode;
    /** `back` points the arrow at the earlier state. */
    direction?: 'forward' | 'back';
    /** The live gate: the heavier, darker arrow. */
    strong?: boolean;
    /** What the arrow requires, one line each. */
    items?: RailItem[];
    attrs?: RailAttributes;
}

interface RailDiagramProps {
    /** The caption, drawn in small capitals. */
    title: string;
    /** `links[i]` joins `steps[i]` and `steps[i + 1]`. */
    steps: RailStep[];
    links: RailLink[];
    /** One line under the caption: what the rail does not draw as an arrow. */
    aside?: ReactNode;
    /** Lines after the rail. */
    footer?: ReactNode;
    testId?: string;
    attrs?: RailAttributes;
}

/** A column for a state, and one for an arrow by what it carries. */
function columns(steps: RailStep[], links: RailLink[]): string {
    const out: string[] = [];
    steps.forEach((_, i) => {
        // Wide enough for "deprecated" on one line: a state's name never breaks.
        out.push('minmax(5.5rem, 1fr)');
        const link = links[i];
        if (i === steps.length - 1 || !link) return;
        // As wide as its longest word at least: no word is broken in the middle.
        if (link.items?.length) out.push('minmax(min-content, 1.15fr)');
        else if (link.label) out.push('minmax(3.5rem, 0.45fr)');
        else out.push('1.75rem');
    });
    return out.join(' ');
}

function Items({ items, className }: { items?: RailItem[]; className: string }) {
    if (!items?.length) return null;
    return (
        <ul className={className}>
            {items.map((item) => (
                <li key={item.key} className="rail-item" data-tone={item.tone ?? 'plain'}>
                    {item.text}
                </li>
            ))}
        </ul>
    );
}

/** A rail of states and arrows; see the module comment. */
export function RailDiagram({ title, steps, links, aside, footer, testId, attrs }: RailDiagramProps) {
    if (links.length !== Math.max(0, steps.length - 1)) {
        throw new Error(`RailDiagram: ${steps.length} states need ${steps.length - 1} arrows, not ${links.length}`);
    }
    const labelled = links.some((l) => l.label);
    // A custom property set through the style object (CSSOM, which the
    // policy's `style-src-attr 'none'` does not govern); the wide layout
    // alone reads it.
    const style = { '--rail-columns': columns(steps, links) } as CSSProperties;

    return (
        <figure className="rail" data-testid={testId} {...attrs}>
            <figcaption className="rail-title">{title}</figcaption>
            {aside && <p className="rail-aside">{aside}</p>}
            <div className="rail-track" data-labelled={labelled ? 'true' : 'false'} style={style}>
                {steps.map((step, i) => {
                    const link = i < links.length ? links[i] : undefined;
                    return [
                        <div key={step.key} className="rail-cell" data-kind="step" {...step.attrs}>
                            <div className="rail-top" />
                            <div className="rail-mid">
                                <div
                                    className="rail-node"
                                    data-tone={step.tone ?? 'neutral'}
                                    data-strong={step.strong ? 'true' : 'false'}
                                >
                                    {step.label}
                                </div>
                            </div>
                            <div className="rail-bottom">
                                {step.marker && (
                                    <p className="rail-marker" data-tone={step.markerTone ?? 'plain'}>
                                        {step.marker}
                                    </p>
                                )}
                                <Items items={step.items} className="rail-items" />
                                {step.extra}
                            </div>
                        </div>,
                        link && (
                            <div key={`${link.key}-link`} className="rail-cell" data-kind="link" {...link.attrs}>
                                <div className="rail-top">
                                    {link.label && <span className="rail-label">{link.label}</span>}
                                </div>
                                <div className="rail-mid">
                                    <span
                                        className="rail-arrow"
                                        data-direction={link.direction ?? 'forward'}
                                        data-strong={link.strong ? 'true' : 'false'}
                                        aria-hidden="true"
                                    />
                                </div>
                                <div className="rail-bottom">
                                    <Items items={link.items} className="rail-items rail-requirements" />
                                </div>
                            </div>
                        ),
                    ];
                })}
            </div>
            {footer}
        </figure>
    );
}

export default RailDiagram;
