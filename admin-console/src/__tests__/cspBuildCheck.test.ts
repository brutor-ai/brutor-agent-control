/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The check both images run on the built page (`scripts/check-csp-build.mjs`)
 * sees what the Content-Security-Policy would block, and the printable pages
 * of the console are documents the policy allows: their one style element
 * carries the page's nonce, they have no script, and nothing is written into
 * a document as markup.
 */

import { readFileSync } from 'node:fs';
import path from 'node:path';

import { describe, expect, it } from 'vitest';

import { NONCE_PLACEHOLDER } from '../../scripts/content-security-policy.mjs';
import { imagePolicy, policyProblemsOf, problemsOf } from '../../scripts/check-csp-build.mjs';
import { printablePage } from '../lib/printableDocuments';
import { SRC_ROOT } from '../test/sourceRoots';

const N = `nonce="${NONCE_PLACEHOLDER}"`;
const GOOD = `<html><head><script src="/page-security.js" ${N}></script><style ${N}>a{}</style>` +
    `<link rel="stylesheet" href="/a.css" ${N}><link rel="icon" href="/f.svg"></head><body><div class="x"></div>` +
    `<script type="module" src="/assets/i.js" ${N}></script></body></html>`;

describe('the check of the built page', () => {
    it('passes a page whose every script and style carries the nonce', () => {
        expect(problemsOf(GOOD)).toEqual([]);
    });

    it.each([
        ['a script without the nonce', GOOD.replace(`<script type="module" src="/assets/i.js" ${N}>`, '<script type="module" src="/assets/i.js">'), 'no nonce'],
        ['a style without the nonce', GOOD.replace(`<style ${N}>`, '<style>'), 'no nonce'],
        ['a stylesheet link without the nonce', GOOD.replace(`<link rel="stylesheet" href="/a.css" ${N}>`, '<link rel="stylesheet" href="/a.css">'), 'no nonce'],
        ['an inline handler', GOOD.replace('<div class="x">', '<div onclick="go()">'), 'an inline onclick attribute'],
        ['a style attribute', GOOD.replace('<div class="x">', '<div style="color:red">'), 'an inline style attribute'],
        ['a policy in a meta tag', GOOD.replace('<head>', `<head><meta http-equiv="Content-Security-Policy" content="x">`), 'a policy in a <meta> tag'],
    ])('refuses %s', (_what, html, said) => {
        expect(problemsOf(html).join('\n')).toContain(said);
    });

});

describe('the check of the policy the image sends', () => {
    it('passes the template as it is: no `unsafe-*` source, no style attribute', () => {
        expect(imagePolicy()).toContain("default-src 'none'");
        expect(policyProblemsOf(imagePolicy())).toEqual([]);
    });

    it.each([
        ['style attributes', (p: string) => p.replace("style-src-attr 'none'", "style-src-attr 'unsafe-inline'"), ["an unsafe source: style-src-attr 'unsafe-inline'", "the policy does not say style-src-attr 'none'"]],
        ['inline scripts', (p: string) => p.replace("'strict-dynamic'", "'strict-dynamic' 'unsafe-inline'"), [expect.stringMatching(/^an unsafe source: script-src /)]],
        ['eval', (p: string) => `${p}; script-src-elem 'self' 'unsafe-eval'`, ["an unsafe source: script-src-elem 'self' 'unsafe-eval'"]],
        ['hashed handlers', (p: string) => p.replace("script-src-attr 'none'", "script-src-attr 'unsafe-hashes' 'sha256-x'"), ["an unsafe source: script-src-attr 'unsafe-hashes' 'sha256-x'"]],
        ['a style attribute directive left out', (p: string) => p.replace("style-src-attr 'none'; ", ''), ["the policy does not say style-src-attr 'none'"]],
    ])('refuses a policy that allows %s', (_what, plant, said) => {
        expect(policyProblemsOf(plant(imagePolicy()))).toEqual(said);
    });
});

describe('a printable page', () => {
    it('carries the nonce on its one style element, has no script, and escapes its title', () => {
        const page = printablePage('<Report & co>', '<p>body</p>', 'n0nce');
        expect(page).toContain('<style nonce="n0nce">');
        expect(page).toContain('<title>&lt;Report &amp; co&gt;</title>');
        expect(page).not.toMatch(/<script/i);
    });

    it('is opened as a document of its own, never written into one as markup', () => {
        const source = readFileSync(path.join(SRC_ROOT, 'lib', 'printableDocuments.ts'), 'utf8');
        expect(source).not.toMatch(/document\.write|innerHTML|outerHTML|insertAdjacentHTML/);
        expect(source).toMatch(/URL\.createObjectURL\(new Blob\(/);
    });
});
