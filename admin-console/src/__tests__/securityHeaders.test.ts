/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Admin Console's security headers, in every response.
 *
 * The Content-Security-Policy is nonce-based with 'strict-dynamic', has no
 * `unsafe-*` source, allows no style attribute and no worker, is the same
 * for both editions, limits connect-src to the page and the Control Plane it is given, requires
 * Trusted Types and reports to the Control Plane; it is enforced, or sent
 * report-only with BRUTOR_CSP_REPORT_ONLY_ENABLED while a baseline
 * (framing, plugins, base address) stays enforced. HSTS is two years with
 * includeSubDomains, and preload with BRUTOR_HSTS_PRELOAD_ENABLED.
 * `nginx-security-headers.conf` is the template; the image's entrypoint
 * renders it at start, and the Vite servers render it the same way
 * (`scripts/content-security-policy.mjs`): both renderings are checked here,
 * against each other.
 *
 * The console may not be framed by another page:
 * `X-Frame-Options` and the `frame-ancestors` directive of a
 * Content-Security-Policy work as response headers only. In a `<meta>` tag
 * the browser ignores both.
 *
 * nginx sends them, and an nginx `add_header` is inherited from the level
 * above only by a block that has no `add_header` of its own. The blocks that
 * serve `index.html`, the scripts and the health check each set a header of
 * their own, so each must carry the security headers too. This test reads
 * nginx.conf, resolves which block serves a path the way nginx does, and
 * checks that block. The Enterprise User Portal has the same test.
 *
 * The Community package checks its own page, image and build context. The
 * Enterprise package runs this file again (it reads the edition under test)
 * and checks the Enterprise ones as well, so the Community run reads nothing
 * under `enterprise/` and passes with that tree deleted.
 */

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';

import { CONTEXT_ROOT, contextPath, sentBy } from '../test/dockerContext';
import { enterpriseUnderTest } from '../test/sourceRoots';
import { removeContainers, startContainer } from '../test/containerEntrypoint';
import {
    NONCE_PLACEHOLDER,
    PLUGIN_NAME,
    TEMPLATE_FILE,
    headersOf,
    placeholders,
    render,
} from '../../scripts/content-security-policy.mjs';

const ROOT = path.resolve(__dirname, '..', '..');
const read = (file: string) => readFileSync(path.join(ROOT, file), 'utf8');

afterAll(removeContainers);

/** The edition under test: the Community package's own, and the Enterprise package's beside it in its run. */
const enterprise = enterpriseUnderTest();
/** The page each edition under test builds. */
const PAGES = ['index.html', ...(enterprise ? ['enterprise/index.html'] : [])];
/** The image each edition under test builds; each copies the nginx configuration. */
const DOCKERFILES = ['Dockerfile', ...(enterprise ? ['enterprise/Dockerfile'] : [])];
/** The ignore file of each image's build context (the repository root). */
const DOCKERIGNORES = ['Dockerfile.dockerignore', ...(enterprise ? ['enterprise/Dockerfile.dockerignore'] : [])];

/** Where the entrypoint writes the headers nginx.conf includes, and where the images put their template. */
const RENDERED = '/etc/nginx/conf.d/security-headers.conf';
const TEMPLATE_IN_IMAGE = '/etc/nginx/security-headers.conf.template';

const directives = (value: string) =>
    value
        .split(';')
        .map((directive) => directive.trim())
        .filter(Boolean);
const directive = (value: string, name: string) => directives(value).find((d) => d === name || d.startsWith(`${name} `));

/** The default Control Plane address of the registry, as the entrypoint takes it. */
const CONTROL = 'http://localhost:5050';

/**
 * The full policy: nonce-based scripts and styles and nothing `unsafe-*`,
 * no style attribute and no worker, the page talking to itself and the
 * Control Plane only, Trusted Types required with the default policy alone,
 * reports to the Control Plane. `nonce` is the nonce the policy names.
 */
function isTheConsolePolicy(value: string, nonce: string, control = CONTROL): boolean {
    const ws = control.replace(/^http/, 'ws');
    const expected: Record<string, string> = {
        'default-src': "default-src 'none'",
        'script-src': `script-src 'nonce-${nonce}' 'strict-dynamic'`,
        'script-src-attr': "script-src-attr 'none'",
        'style-src': `style-src 'self' 'nonce-${nonce}'`,
        'style-src-attr': "style-src-attr 'none'",
        'worker-src': "worker-src 'none'",
        'connect-src': `connect-src 'self' ${control} ${ws}`,
        'object-src': "object-src 'none'",
        'base-uri': "base-uri 'none'",
        'frame-ancestors': "frame-ancestors 'none'",
        'require-trusted-types-for': "require-trusted-types-for 'script'",
        'trusted-types': 'trusted-types default',
        'report-uri': `report-uri ${control}/v1/csp-reports`,
        'report-to': 'report-to csp',
    };
    const all = directives(value);
    const unsafe = all.filter((d) => /'unsafe-/.test(d));
    return unsafe.length === 0 && Object.entries(expected).every(([name, want]) => directive(value, name) === want);
}

/** What is enforced whatever the switch says. */
const BASELINE = "object-src 'none'; base-uri 'none'; frame-ancestors 'none'";

/** The headers every response must carry, and what each must say (nginx's nonce: `$request_id`). */
const REQUIRED: Record<string, (values: string[]) => boolean> = {
    'X-Frame-Options': (values) => values.length === 1 && values[0] === 'DENY',
    // The full policy and the baseline: two policies, both enforced.
    'Content-Security-Policy': (values) =>
        values.length === 2 && isTheConsolePolicy(values[0], '$request_id') && values[1] === BASELINE,
    'Reporting-Endpoints': (values) => values.length === 1 && values[0] === `csp="${CONTROL}/v1/csp-reports"`,
    'Strict-Transport-Security': (values) => values.length === 1 && values[0] === 'max-age=63072000; includeSubDomains',
    'X-Content-Type-Options': (values) => values.length === 1 && values[0] === 'nosniff',
    'Referrer-Policy': (values) => values.length === 1 && values[0] === 'strict-origin-when-cross-origin',
    'Cross-Origin-Opener-Policy': (values) => values.length === 1 && values[0] === 'same-origin',
    // The browser's own filter is switched off: where it still exists it can
    // be turned against the page it filters.
    'X-XSS-Protection': (values) => values.length === 1 && values[0] === '0',
};

/** The headers the entrypoint renders for `env`. */
function rendered(env: Record<string, string> = {}): string {
    const run = startContainer(env);
    expect({ status: run.status, output: run.status === 0 ? '' : run.output }).toEqual({ status: 0, output: '' });
    return run.headers ?? '';
}

/**
 * nginx.conf with every `include` of a file of this repository replaced by
 * the file, as nginx reads it: the container path of each copied file is the
 * one the Dockerfiles copy it to (from the build context, the repository
 * root), and the headers are what the entrypoint renders at start;
 * `mime.types` comes with the image.
 */
function copiedFiles(dockerfile: string): Map<string, string> {
    const copies = [...read(dockerfile).matchAll(/^COPY\s+(?!--from)(\S+)\s+(\/etc\/nginx\/\S+)\s*$/gm)];
    return new Map(copies.map((m) => [m[2], m[1]]));
}

const copied = copiedFiles('Dockerfile');
/** What the entrypoint writes at start besides the headers: nginx's logging
 * (`logJsonEntrypoint.test.ts` holds it), with no header in it. */
const WRITTEN_AT_START = ['/etc/nginx/conf.d/logging-main.conf', '/etc/nginx/conf.d/logging-http.conf'];
const nginxSource = read('nginx.conf');
const includedFiles = [...nginxSource.matchAll(/^\s*include\s+(\S+);/gm)].map((m) => m[1]);
const defaultHeaders = rendered();
const nginx = nginxSource.replace(/^\s*include\s+(\S+);/gm, (line, target: string) => {
    if (target === '/etc/nginx/mime.types') return line;
    if (target === RENDERED) return defaultHeaders;
    if (WRITTEN_AT_START.includes(target)) {
        if (!read('docker-entrypoint.sh').includes(path.basename(target))) {
            throw new Error(`nginx.conf includes ${target}, which the entrypoint does not write`);
        }
        return '';
    }
    const source = copied.get(target);
    if (source === undefined) throw new Error(`nginx.conf includes ${target}, which the Dockerfile does not copy`);
    return readFileSync(path.join(CONTEXT_ROOT, source), 'utf8');
});

interface Header {
    name: string;
    value: string;
    always: boolean;
}

/** The `add_header` directives written directly in a block, not in a block inside it. */
function ownHeaders(body: string): Header[] {
    let depth = 0;
    let own = '';
    for (const char of body) {
        if (char === '{') depth += 1;
        else if (char === '}') depth -= 1;
        else if (depth === 0) own += char;
    }
    return [...own.matchAll(/^\s*add_header\s+(\S+)\s+("(?:[^"\\]|\\.)*"|\S+?)(\s+always)?\s*;/gm)].map((m) => ({
        name: m[1],
        value: m[2].replace(/^"|"$/g, '').replace(/\\"/g, '"'),
        always: m[3] !== undefined,
    }));
}

/** The text between the brace that opens at `open` and the one that closes it. */
function blockBody(text: string, open: number): string {
    let depth = 0;
    for (let at = open; at < text.length; at += 1) {
        if (text[at] === '{') depth += 1;
        else if (text[at] === '}') {
            depth -= 1;
            if (depth === 0) return text.slice(open + 1, at);
        }
    }
    throw new Error('a block of nginx.conf is not closed');
}

const serverOpen = /^\s*server\s*\{/m.exec(nginx);
const server = serverOpen ? blockBody(nginx, serverOpen.index + serverOpen[0].length - 1) : '';
const locations = [...server.matchAll(/^\s*location\s+([^{]+?)\s*\{/gm)].map((m) => ({
    name: m[1],
    body: blockBody(server, m.index + m[0].length - 1),
    headers: ownHeaders(blockBody(server, m.index + m[0].length - 1)),
}));
type Location = (typeof locations)[number];

/**
 * The location nginx serves a path from: an exact match; else the longest
 * matching prefix when it is marked `^~`; else the first regular-expression
 * location in the order of the file that matches; else the longest matching
 * prefix.
 */
function locationFor(requestPath: string): Location | undefined {
    const exact = locations.find((location) => location.name === `= ${requestPath}`);
    if (exact) return exact;
    const prefixOf = (name: string) => (/^[~=]/.test(name) ? null : name.replace(/^\^~\s+/, ''));
    const longestPrefix = locations
        .filter((location) => {
            const prefix = prefixOf(location.name);
            return prefix !== null && requestPath.startsWith(prefix);
        })
        .sort((a, b) => (prefixOf(b.name) ?? '').length - (prefixOf(a.name) ?? '').length)[0];
    if (longestPrefix?.name.startsWith('^~')) return longestPrefix;
    for (const location of locations) {
        const regex = /^(~\*?)\s+(.+)$/.exec(location.name);
        if (regex && new RegExp(regex[2], regex[1] === '~*' ? 'i' : '').test(requestPath)) return location;
    }
    return longestPrefix;
}

/**
 * The block whose headers answer a path. `try_files` ending in a URI is an
 * internal redirect when no earlier argument names a file, and the headers
 * then come from the block that serves that URI. A path with no dot in its
 * last segment is taken to be an address of the application, not a file.
 */
function answeringLocation(requestPath: string): Location | undefined {
    const location = locationFor(requestPath);
    const fallback = /^\s*try_files\s+[^;]*\s(\/\S+);/m.exec(location?.body ?? '');
    const looksLikeFile = /\.[^/]+$/.test(requestPath);
    if (fallback && !looksLikeFile && fallback[1] !== requestPath) return locationFor(fallback[1]);
    return location;
}

/** The headers a response for the path carries: the block's own, or the server's when the block has none. */
function headersFor(requestPath: string): Header[] {
    const location = answeringLocation(requestPath);
    return location && location.headers.length > 0 ? location.headers : serverHeaders;
}

const serverHeaders = ownHeaders(server);

const PATHS = [
    '/',
    '/index.html',
    '/some/spa/route',
    '/assets/index-abc.js',
    '/assets/x.worker.js',
    '/assets/style.css',
    '/assets/logo-abc.png',
    '/favicon.svg',
    '/env-config.js',
    '/health',
];

describe('the page', () => {
    it.each(PAGES)('%s does not set X-Frame-Options or frame-ancestors in a <meta> tag', (file) => {
        const page = read(file);
        expect(page).not.toMatch(/http-equiv=["']X-Frame-Options["']/i);
        expect(page).not.toMatch(/<meta[^>]*frame-ancestors/i);
    });

    it.each(PAGES)('%s leaves every security header to the response, which is its single authority', (file) => {
        // A policy in a <meta> tag is enforced next to the one in the header,
        // so a second, different copy would block what the header allows.
        const httpEquiv = [...read(file).matchAll(/http-equiv=["']([^"']+)["']/gi)].map((m) => m[1].toLowerCase());
        expect(httpEquiv.filter((name) => name !== 'x-ua-compatible')).toEqual([]);
    });
});

describe('the page and its policy', () => {
    it.each(PAGES)('%s has no inline script, handler or style attribute: every script is a file the build nonces', (file) => {
        const page = read(file);
        expect([...page.matchAll(/<script(?![^>]*\bsrc=)[^>]*>/gi)].map((m) => m[0])).toEqual([]);
        expect(page).not.toMatch(/<[a-z][^>]*\s(on[a-z]+|style)\s*=/i);
        expect(page).toMatch(/<script src="\/page-security\.js"><\/script>/);
        // The first script of the page: the default Trusted Types policy is in place before any other runs.
        expect(page.indexOf('/page-security.js')).toBeLessThan(page.indexOf('/env-config.js'));
    });
});

// Each case runs the real entrypoint in a shell: allowed the time a loaded machine takes.
describe('the template, as the entrypoint and the Vite servers render it', { timeout: 60_000 }, () => {
    const template = readFileSync(TEMPLATE_FILE, 'utf8');
    const settings = { controlPlaneUrl: CONTROL, reportOnly: false, hstsPreload: false, nonce: '$request_id' };

    it('the two renderings are the same, for every switch and address', () => {
        const cases: Array<[Record<string, string>, typeof settings]> = [
            [{}, settings],
            [{ BRUTOR_CSP_REPORT_ONLY_ENABLED: 'true' }, { ...settings, reportOnly: true }],
            [{ BRUTOR_HSTS_PRELOAD_ENABLED: 'On' }, { ...settings, hstsPreload: true }],
            [
                { BRUTOR_CONTROL_PLANE_PUBLIC_URL: 'HTTPS://Control.Example.test:443/api/' },
                { ...settings, controlPlaneUrl: 'https://control.example.test' },
            ],
            [
                { BRUTOR_CONTROL_PLANE_PUBLIC_URL: 'http://10.0.0.5:8080' },
                { ...settings, controlPlaneUrl: 'http://10.0.0.5:8080' },
            ],
            // Served with its Control Plane at one address.
            [{ BRUTOR_CONTROL_PLANE_PUBLIC_URL: '/' }, { ...settings, controlPlaneUrl: '/' }],
        ];
        for (const [env, values] of cases) {
            expect({ env, headers: headersOf(rendered(env)) }).toEqual({ env, headers: headersOf(render(template, placeholders(values))) });
        }
    });

    it('enforces by default, and only reports with the switch on, keeping the baseline enforced', () => {
        const enforced = headersOf(rendered());
        expect(enforced.filter(([name]) => name === 'Content-Security-Policy')).toHaveLength(2);
        expect(enforced.filter(([name]) => name === 'Content-Security-Policy-Report-Only')).toHaveLength(0);

        const reporting = headersOf(rendered({ BRUTOR_CSP_REPORT_ONLY_ENABLED: 'yes' }));
        const reportOnly = reporting.filter(([name]) => name === 'Content-Security-Policy-Report-Only').map(([, v]) => v);
        expect(reportOnly).toHaveLength(1);
        expect(isTheConsolePolicy(reportOnly[0], '$request_id')).toBe(true);
        expect(reporting.filter(([name]) => name === 'Content-Security-Policy').map(([, v]) => v)).toEqual([BASELINE]);
    });

    it('limits connect-src to the Control Plane it is given, and reports there', () => {
        const value = headersOf(rendered({ BRUTOR_CONTROL_PLANE_PUBLIC_URL: 'https://control.example.test/' }))[1][1];
        expect(isTheConsolePolicy(value, '$request_id', 'https://control.example.test')).toBe(true);
        expect(value).not.toMatch(/https:\/\/\*|http:\/\/localhost/);
    });

    it('adds preload to HSTS only with the switch on', () => {
        const hsts = (env: Record<string, string>) => headersOf(rendered(env)).find(([name]) => name === 'Strict-Transport-Security')?.[1];
        expect(hsts({})).toBe('max-age=63072000; includeSubDomains');
        expect(hsts({ BRUTOR_HSTS_PRELOAD_ENABLED: 'true' })).toBe('max-age=63072000; includeSubDomains; preload');
    });

    it.each([
        ['a switch that is no spelling of one', { BRUTOR_CSP_REPORT_ONLY_ENABLED: 'maybe' }, 'BRUTOR_CSP_REPORT_ONLY_ENABLED is not valid'],
        ['a Control Plane address that is not http(s)', { BRUTOR_CONTROL_PLANE_PUBLIC_URL: 'ftp://x' }, 'BRUTOR_CONTROL_PLANE_PUBLIC_URL is not valid'],
    ])('refuses to start nginx on %s', (_what, env, said) => {
        const run = startContainer(env);
        expect(run.status).not.toBe(0);
        expect(run.nginxStarted).toBe(false);
        expect(run.output).toContain(said);
    });

    it('the build writes the placeholder nginx replaces, in the page and in the policy', () => {
        expect(nginxSource).toContain(`sub_filter '${NONCE_PLACEHOLDER}' '$request_id';`);
        expect(nginxSource).toMatch(/sub_filter_once off;/);
    });

    it('nginx starts without a warning: no user directive, no duplicate MIME type', () => {
        // The image runs nginx as the user nginx: a `user` directive there
        // is the "only makes sense if the master process runs with
        // super-user privileges" warning, and naming text/html, sub_filter's
        // own type, is the "duplicate MIME type" one.
        expect(nginxSource).not.toMatch(/^\s*user\s/m);
        expect(nginxSource).not.toMatch(/^\s*sub_filter_types\s/m);
    });

    it('the Vite servers use the plugin that renders the same template', () => {
        expect(read('vite.config.ts')).toMatch(/contentSecurityPolicy\(\)/);
        expect(PLUGIN_NAME).toBe('brutor:content-security-policy');
    });
});

describe('the headers nginx sends', () => {
    it('has the blocks this test reads', () => {
        expect(serverOpen).not.toBeNull();
        expect(locations.map((location) => location.name)).toContain('~* \\.html$');
        expect(locations.map((location) => location.name)).toContain('/');
        expect(locations.map((location) => location.name)).toContain('/health');
    });

    it('sets every security header, with `always`, for the server', () => {
        for (const [name, accepts] of Object.entries(REQUIRED)) {
            const sent = serverHeaders.filter((header) => header.name === name);
            expect(accepts(sent.map((header) => header.value)), `${name}: ${sent.map((h) => h.value).join(' | ')}`).toBe(true);
            expect(sent.every((header) => header.always), `${name} is sent on every status`).toBe(true);
        }
    });

    it.each(PATHS)('sends every security header, with `always`, for %s', (requestPath) => {
        const headers = headersFor(requestPath);
        for (const [name, accepts] of Object.entries(REQUIRED)) {
            const sent = headers.filter((header) => header.name === name);
            expect(accepts(sent.map((header) => header.value)), `${requestPath}: ${name}`).toBe(true);
            expect(sent.every((header) => header.always), `${requestPath}: ${name} is sent on every status`).toBe(true);
        }
    });

    it('serves an address of the application as index.html, from the block for .html', () => {
        for (const requestPath of ['/', '/some/spa/route']) {
            expect(answeringLocation(requestPath)?.name).toBe('~* \\.html$');
        }
    });

    it('repeats them in every block that sets a header of its own', () => {
        for (const location of locations.filter((entry) => entry.headers.length > 0)) {
            expect(location.headers, `location ${location.name}`).toEqual(expect.arrayContaining(serverHeaders));
        }
    });

    it('sends each header once in a block, the policy as its two parts', () => {
        for (const location of [{ name: 'server', headers: serverHeaders }, ...locations]) {
            const names = location.headers.map((header) => header.name).filter((name) => name !== 'Content-Security-Policy');
            expect(new Set(names).size, `location ${location.name}: ${names.join(', ')}`).toBe(names.length);
        }
    });

    it('never sets Content-Type with add_header', () => {
        // `add_header` adds a second Content-Type next to the one nginx
        // derives from the file or from `default_type`.
        const set = [{ name: 'server', headers: serverHeaders }, ...locations].filter((location) =>
            location.headers.some((header) => header.name.toLowerCase() === 'content-type'),
        );
        expect(set.map((location) => location.name)).toEqual([]);
    });

    it('does not name its version', () => {
        expect(nginx).toMatch(/^\s*server_tokens\s+off;/m);
    });

    it('sends no header from an `if` block', () => {
        // A further level of `add_header` inheritance this test does not read.
        expect(server).not.toMatch(/^\s*if\s*\(/m);
    });
});

describe('a file nginx.conf includes', () => {
    it('is copied by every image of the edition under test to the same place, or rendered there at start', () => {
        const own = includedFiles.filter((file) => file !== '/etc/nginx/mime.types');
        expect(own).toContain(RENDERED);
        for (const dockerfile of DOCKERFILES) {
            const copies = copiedFiles(dockerfile);
            expect(copies.get('/etc/nginx/nginx.conf'), `${dockerfile} copies nginx.conf`).toBe(contextPath('nginx.conf'));
            expect(copies.get(TEMPLATE_IN_IMAGE), `${dockerfile} copies the template`).toBe(contextPath('nginx-security-headers.conf'));
            for (const file of own.filter((f) => f !== RENDERED)) {
                expect(copies.get(file), `${dockerfile} copies ${file}`).toBe(copied.get(file));
            }
            expect(read(dockerfile), `${dockerfile} checks the built page`).toMatch(/^RUN node scripts\/check-csp-build\.mjs \S+$/m);
        }
    });

    it('is not left out of any build context of the edition under test', () => {
        for (const ignoreFile of DOCKERIGNORES) {
            const sent = sentBy(ignoreFile);
            for (const source of copied.values()) {
                expect({ ignoreFile, source, sent: sent(source) }).toEqual({ ignoreFile, source, sent: true });
            }
        }
    });
});

describe('the health check', () => {
    const health = locations.find((location) => location.name === '/health');

    it('answers at /health and sets its type with default_type', () => {
        expect(locationFor('/health')).toBe(health);
        expect(health?.body).toMatch(/^\s*default_type\s+text\/plain;/m);
    });
});
