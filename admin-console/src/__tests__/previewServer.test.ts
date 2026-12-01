/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * `vite preview` serves the built page as the image does: the security
 * headers with a fresh nonce per response, the same nonce written into the
 * page, and the page never revalidated from a cache (a `304` would hand the
 * browser a page carrying an earlier response's nonce, and every script of
 * it would be blocked). Assets are Vite's.
 */

import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { preview, type PreviewServer } from 'vite';

import { contentSecurityPolicy, NONCE_PLACEHOLDER, previewPage } from '../../scripts/content-security-policy.mjs';

const N = `nonce="${NONCE_PLACEHOLDER}"`;
// Longer than the compression middleware's threshold, so a compressed answer would show.
const PAGE = `<!doctype html><html><head><script src="/page-security.js" ${N}></script></head><body>${'<p>x</p>'.repeat(300)}<script type="module" src="/assets/i.js" ${N}></script></body></html>`;

let root: string;
let dist: string;
let server: PreviewServer;
let base: string;

beforeAll(async () => {
    root = mkdtempSync(path.join(tmpdir(), 'admin-preview-'));
    dist = path.join(root, 'dist');
    mkdirSync(path.join(dist, 'assets'), { recursive: true });
    mkdirSync(path.join(dist, 'docs'));
    writeFileSync(path.join(dist, 'index.html'), PAGE);
    writeFileSync(path.join(dist, 'docs', 'index.html'), PAGE.replace('<p>', '<p>docs '));
    writeFileSync(path.join(dist, 'assets', 'i.js'), 'export {};\n');
    server = await preview({ root, configFile: false, logLevel: 'silent', plugins: [contentSecurityPolicy()], preview: { host: '127.0.0.1', port: 0 } });
    base = server.resolvedUrls!.local[0].replace(/\/$/, '');
});

afterAll(async () => {
    await new Promise<void>((resolve) => (server ? server.httpServer.close(() => resolve()) : resolve()));
    rmSync(root, { recursive: true, force: true });
});

const nonceOf = (policy: string | null) => /'nonce-([0-9a-f]{32})'/.exec(policy ?? '')?.[1];

describe('vite preview', () => {
    it.each(['/', '/index.html', '/settings/users', '/docs/'])('answers %s with the page, its nonce the policy\'s', async (route) => {
        const response = await fetch(`${base}${route}`, { headers: { accept: 'text/html', 'accept-encoding': 'gzip' } });
        expect(response.status).toBe(200);
        expect(response.headers.get('content-type')).toBe('text/html; charset=utf-8');
        expect(response.headers.get('cache-control')).toBe('no-store');
        expect(response.headers.get('etag')).toBeNull();
        const body = await response.text();
        const nonce = nonceOf(response.headers.get('content-security-policy'));
        expect(nonce).toBeDefined();
        expect(body).not.toContain(NONCE_PLACEHOLDER);
        expect(body.split(`nonce="${nonce}"`)).toHaveLength(3);
        if (route === '/docs/') expect(body).toContain('<p>docs ');
    });

    it('gives every response a nonce of its own, even when asked to revalidate', async () => {
        const first = await fetch(`${base}/`);
        const second = await fetch(`${base}/`, { headers: { 'if-none-match': first.headers.get('etag') ?? '*' } });
        expect(second.status).toBe(200);
        const [a, b] = [nonceOf(first.headers.get('content-security-policy')), nonceOf(second.headers.get('content-security-policy'))];
        expect(a).not.toBe(b);
        expect(await second.text()).toContain(`nonce="${b}"`);
    });

    it('leaves an asset to Vite, with the security headers', async () => {
        const response = await fetch(`${base}/assets/i.js`);
        expect(response.status).toBe(200);
        expect(await response.text()).toBe('export {};\n');
        expect(response.headers.get('content-security-policy')).toContain("default-src 'none'");
    });
});

describe('the page a preview request is for', () => {
    it.each([
        [{ method: 'GET', url: '/' }, 'index.html'],
        [{ method: 'HEAD', url: '/a/b?x=1' }, 'index.html'],
        [{ method: 'GET', url: '/docs/' }, 'docs/index.html'],
        [{ method: 'GET', url: '/docs' }, 'docs/index.html'],
        [{ method: 'GET', url: '/missing.html' }, undefined],
        [{ method: 'GET', url: '/assets/i.js' }, undefined],
        [{ method: 'POST', url: '/' }, undefined],
        [{ method: 'GET', url: '/../../etc/passwd.html' }, undefined],
        [{ method: 'GET', url: '/%E0%A' }, undefined],
    ])('%j: %s', (req, page) => {
        const found = previewPage(dist, req);
        expect(found === undefined ? undefined : path.relative(dist, found).split(path.sep).join('/')).toBe(page);
    });
});
