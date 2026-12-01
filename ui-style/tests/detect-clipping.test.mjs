/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * jsdom has no layout engine — `scrollHeight` and `clientHeight` are always
 * 0 — so the geometry is stubbed per element and the *decision logic* is what
 * is under test: which combinations of overflow and scrollability make
 * content unreachable, and which do not.
 *
 * The live geometry is exercised by running the same function in a real
 * browser against the running apps (see README).
 */

import { beforeEach, describe, expect, it } from 'vitest';

import { detectClipping } from '../src/browser/detectClipping.js';

/** Give an element a fake layout: content taller than its box. */
function stub(el, { scrollHeight, clientHeight, width = 400, height = 300 }) {
    Object.defineProperty(el, 'scrollHeight', { value: scrollHeight, configurable: true });
    Object.defineProperty(el, 'clientHeight', { value: clientHeight, configurable: true });
    el.getBoundingClientRect = () => ({
        width, height, top: 0, left: 0, right: width, bottom: height, x: 0, y: 0,
    });
}

beforeEach(() => {
    document.body.innerHTML = '';
    // The document itself does not scroll in these fixtures.
    stub(document.documentElement, { scrollHeight: 800, clientHeight: 800 });
    stub(document.body, { scrollHeight: 800, clientHeight: 800 });
});

describe('unreachable content', () => {
    /*
     * The failure, reduced: a clipping column whose body is taller than its
     * box, with no scroll container anywhere between.
     */
    it('reports a tall body inside a clipping column', () => {
        document.body.innerHTML = `
            <div id="col" style="overflow: hidden">
                <div id="body">Delete run-ledger rows after</div>
            </div>`;
        stub(document.getElementById('col'), { scrollHeight: 300, clientHeight: 300 });
        stub(document.getElementById('body'), { scrollHeight: 798, clientHeight: 632 });

        const findings = detectClipping();
        expect(findings).toHaveLength(1);
        expect(findings[0].selector).toBe('div#body');
        expect(findings[0].clippedBy).toBe('div#col');
        expect(findings[0].hidden).toBe(166);
        expect(findings[0].text).toContain('run-ledger');
    });

    it('walks past `visible` ancestors to find the clipper', () => {
        // Overflow propagates through visible ancestors, so the clipper is
        // not necessarily the parent.
        document.body.innerHTML = `
            <div id="clip" style="overflow: hidden">
                <div id="mid">
                    <div id="body">tall</div>
                </div>
            </div>`;
        for (const id of ['clip', 'mid']) stub(document.getElementById(id), { scrollHeight: 300, clientHeight: 300 });
        stub(document.getElementById('body'), { scrollHeight: 900, clientHeight: 400 });

        const findings = detectClipping();
        expect(findings).toHaveLength(1);
        expect(findings[0].clippedBy).toBe('div#clip');
    });

    it('reports one finding per clipping region, not one per nested element', () => {
        document.body.innerHTML = `
            <div id="clip" style="overflow: hidden">
                <div id="outer"><div id="inner">tall</div></div>
            </div>`;
        stub(document.getElementById('clip'), { scrollHeight: 300, clientHeight: 300 });
        stub(document.getElementById('outer'), { scrollHeight: 900, clientHeight: 400 });
        stub(document.getElementById('inner'), { scrollHeight: 900, clientHeight: 400 });

        expect(detectClipping()).toHaveLength(1);
    });
});

describe('reachable content is not reported', () => {
    it('ignores an element that scrolls itself', () => {
        document.body.innerHTML = `
            <div id="clip" style="overflow: hidden">
                <div id="body" style="overflow-y: auto">tall</div>
            </div>`;
        stub(document.getElementById('clip'), { scrollHeight: 300, clientHeight: 300 });
        stub(document.getElementById('body'), { scrollHeight: 900, clientHeight: 400 });

        expect(detectClipping()).toEqual([]);
    });

    it('ignores content with a scrolling ancestor above the clipper', () => {
        // This is the `scroll-region` arrangement: the region scrolls, so a
        // clipping shell further up is correct and harmless.
        document.body.innerHTML = `
            <div id="shell" style="overflow: hidden">
                <div id="scroller" style="overflow-y: auto">
                    <div id="body">tall</div>
                </div>
            </div>`;
        stub(document.getElementById('shell'), { scrollHeight: 300, clientHeight: 300 });
        stub(document.getElementById('scroller'), { scrollHeight: 900, clientHeight: 400 });
        stub(document.getElementById('body'), { scrollHeight: 900, clientHeight: 400 });

        expect(detectClipping()).toEqual([]);
    });

    it('ignores overflow within tolerance', () => {
        document.body.innerHTML = `<div id="clip" style="overflow: hidden"><div id="body">x</div></div>`;
        stub(document.getElementById('clip'), { scrollHeight: 300, clientHeight: 300 });
        // A 1px border rounding difference is not a bug.
        stub(document.getElementById('body'), { scrollHeight: 401, clientHeight: 400 });

        expect(detectClipping()).toEqual([]);
    });

    it('ignores elements too small to hide anything a user would miss', () => {
        document.body.innerHTML = `<div id="clip" style="overflow: hidden"><div id="bar">x</div></div>`;
        stub(document.getElementById('clip'), { scrollHeight: 2, clientHeight: 2 });
        // A 2px progress bar whose inner div is forced to a full viewport height.
        stub(document.getElementById('bar'), { scrollHeight: 968, clientHeight: 2, width: 96, height: 2 });

        expect(detectClipping()).toEqual([]);
    });

    it('ignores hidden elements', () => {
        document.body.innerHTML = `
            <div id="clip" style="overflow: hidden">
                <div id="body" style="display: none">tall</div>
            </div>`;
        stub(document.getElementById('clip'), { scrollHeight: 300, clientHeight: 300 });
        stub(document.getElementById('body'), { scrollHeight: 900, clientHeight: 400 });

        expect(detectClipping()).toEqual([]);
    });

    it('ignores content the document itself can scroll to', () => {
        document.body.innerHTML = `<div id="body">tall</div>`;
        stub(document.getElementById('body'), { scrollHeight: 900, clientHeight: 400 });
        // A normal long page: the window scrolls.
        stub(document.documentElement, { scrollHeight: 1200, clientHeight: 800 });

        expect(detectClipping()).toEqual([]);
    });
});

describe('injectable form', () => {
    it('is a self-contained expression with no imports', async () => {
        const { DETECT_CLIPPING_SOURCE } = await import('../src/browser/detectClipping.js');
        expect(DETECT_CLIPPING_SOURCE).not.toContain('import');
        expect(DETECT_CLIPPING_SOURCE.startsWith('(function')).toBe(true);
        // Evaluating it in this jsdom must produce an array, not throw.
        expect(Array.isArray(eval(DETECT_CLIPPING_SOURCE))).toBe(true);
    });
});
