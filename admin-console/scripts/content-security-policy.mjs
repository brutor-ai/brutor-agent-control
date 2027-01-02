/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// The console's security headers, rendered from one template.
//
// `nginx-security-headers.conf` is the template: nginx `add_header` lines
// with `@NAME@` placeholders. The image's entrypoint (`docker-entrypoint.sh`)
// renders it at container start, from the container's environment. The
// development server and `vite preview` render it here, the same way. `src/__tests__/securityHeaders.test.ts`
// holds the two renderings to each other.
//
// The policy is nonce-based: every script and style element of the page
// carries the nonce of its response (`html.cspNonce` puts the placeholder
// NONCE_PLACEHOLDER on them; nginx replaces it with `$request_id`, a random
// 128-bit value per request, in the page and in the header), scripts the
// page loads are trusted through 'strict-dynamic', no style attribute is
// allowed, and nothing is `unsafe-*`. Trusted Types are required for every
// script sink. The policy is the same for both editions: no build can
// widen it.

import { randomBytes } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { containerFlag, readRegistry } from './tool-env.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));

/** The template the entrypoint and this module render. */
export const TEMPLATE_FILE = path.resolve(HERE, '..', 'nginx-security-headers.conf');

/** What `html.cspNonce` writes on every script and style element; replaced per response. */
export const NONCE_PLACEHOLDER = '__BRUTOR_CSP_NONCE__';

/** The path of the Control Plane that takes the policy's reports. */
export const REPORT_PATH = '/v1/csp-reports';

/** An origin (`scheme://host[:port]`) of an http(s) URL, and its WebSocket twin. */
export function originsOf(url) {
    const parsed = new URL(url);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new Error(`${url}: the Control Plane's address must be an http:// or https:// URL`);
    }
    return { origin: parsed.origin, websocket: parsed.origin.replace(/^http/, 'ws') };
}

/**
 * The values the template's placeholders take.
 *
 * @param {object} settings
 * @param {string} settings.controlPlaneUrl     BRUTOR_CONTROL_PLANE_PUBLIC_URL, or `/`
 * @param {boolean} settings.reportOnly         BRUTOR_CSP_REPORT_ONLY_ENABLED
 * @param {boolean} settings.hstsPreload        BRUTOR_HSTS_PRELOAD_ENABLED
 * @param {string} settings.nonce               the nonce of this response (nginx: `$request_id`)
 */
export function placeholders({ controlPlaneUrl, reportOnly, hstsPreload, nonce }) {
    // `/`: the console's own address, whichever that is for this visitor.
    const own = controlPlaneUrl === '/';
    const { origin, websocket } = own ? { origin: "'self'", websocket: "'self'" } : originsOf(controlPlaneUrl);
    return {
        CSP_HEADER: reportOnly ? 'Content-Security-Policy-Report-Only' : 'Content-Security-Policy',
        CONTROL_PLANE_ORIGIN: origin,
        CONTROL_PLANE_WS_ORIGIN: websocket,
        REPORT_URI: own ? REPORT_PATH : `${origin}${REPORT_PATH}`,
        HSTS_PRELOAD: hstsPreload ? '; preload' : '',
        NONCE: nonce,
    };
}

/** The template with every placeholder replaced; a placeholder left over is an error. */
export function render(template, values) {
    const out = template.replace(/@([A-Z_]+)@/g, (match, name) => {
        if (!(name in values)) throw new Error(`nginx-security-headers.conf: no value for ${match}`);
        return values[name];
    });
    return out;
}

/**
 * The `add_header` lines of a rendered template, as [name, value] pairs in
 * order. A name can come twice: the Content-Security-Policy is two policies
 * (the full one, and the part enforced whatever the switch says).
 */
export function headersOf(rendered) {
    return [...rendered.matchAll(/^\s*add_header\s+(\S+)\s+"((?:[^"\\]|\\.)*)"\s+always\s*;/gm)].map((m) => [
        m[1],
        m[2].replace(/\\"/g, '"'),
    ]);
}

/** The headers of one response, rendered from the template. */
export function securityHeaders(settings) {
    return headersOf(render(readFileSync(TEMPLATE_FILE, 'utf8'), placeholders(settings)));
}

/** A fresh nonce, in the form nginx's `$request_id` has: 32 hexadecimal digits. */
export function freshNonce() {
    return randomBytes(16).toString('hex');
}

/** The name of the plugin below. */
export const PLUGIN_NAME = 'brutor:content-security-policy';

/**
 * The settings of a run from source: the Control Plane address Vite was
 * given (`VITE_CONTROL_PLANE_PUBLIC_URL`, else the registry's default) and
 * the container's two switches, as the environment states them.
 */
export function sourceSettings(viteEnv) {
    const control = (readRegistry('community')?.variables ?? []).find((v) => v.name === 'BRUTOR_CONTROL_PLANE_PUBLIC_URL');
    return {
        controlPlaneUrl: viteEnv.VITE_CONTROL_PLANE_PUBLIC_URL || control?.default || 'http://localhost:5050',
        reportOnly: containerFlag('BRUTOR_CSP_REPORT_ONLY_ENABLED'),
        hstsPreload: containerFlag('BRUTOR_HSTS_PRELOAD_ENABLED'),
    };
}

/**
 * The built page a `vite preview` request is for: the `.html` file it
 * names, else `index.html` for an address of the application (a path
 * without an extension), as nginx serves it. Undefined for anything else
 * (a script, an image), and for a path outside the build.
 *
 * @param {string} outDir   the build output
 * @param {{ method?: string, url?: string }} req
 */
export function previewPage(outDir, req) {
    if (req.method !== 'GET' && req.method !== 'HEAD') return undefined;
    let pathname;
    try {
        pathname = decodeURIComponent(new URL(req.url ?? '/', 'http://preview.invalid').pathname);
    } catch {
        return undefined;
    }
    const file = (relative) => {
        const candidate = path.resolve(outDir, `.${relative}`);
        if (candidate !== outDir && !candidate.startsWith(outDir + path.sep)) return undefined;
        return existsSync(candidate) && statSync(candidate).isFile() ? candidate : undefined;
    };
    if (pathname.endsWith('/')) return file(`${pathname}index.html`) ?? file('/index.html');
    if (pathname.endsWith('.html')) return file(pathname);
    if (path.posix.extname(pathname) === '') return file(`${pathname}.html`) ?? file(`${pathname}/index.html`) ?? file('/index.html');
    return undefined;
}

/**
 * The Vite plugin of the policy.
 *
 * - `html.cspNonce`: Vite writes the placeholder on every script, style and
 *   stylesheet link of the page, and a `<meta property="csp-nonce">` that its
 *   own preload helper reads.
 * - The development server and `vite preview` send the headers of the image,
 *   with a fresh nonce per page, which they also write into the page. The
 *   development server sends the policy report-only: its own client injects
 *   code (the error overlay) that the shipped bundle does not have.
 * - `vite preview` answers a page itself, the nonce written in and never
 *   cached (`Cache-Control: no-store`: a page revalidated to `304` would
 *   carry an earlier response's nonce). Everything else it leaves to Vite.
 */
export function contentSecurityPolicy() {
    let viteEnv = {};
    let outDir = '';
    const sendHeaders = (res, developing, nonce) => {
        const current = sourceSettings(viteEnv);
        const headers = securityHeaders({ ...current, reportOnly: developing || current.reportOnly, nonce });
        const byName = new Map();
        for (const [name, value] of headers) byName.set(name, [...(byName.get(name) ?? []), value]);
        for (const [name, values] of byName) res.setHeader(name, values.length === 1 ? values[0] : values);
    };
    const development = (req, res, next) => {
        const nonce = freshNonce();
        sendHeaders(res, true, nonce);
        const end = res.end.bind(res);
        res.end = (chunk, ...rest) => {
            const type = String(res.getHeader('content-type') ?? '');
            if (chunk && type.includes('text/html')) {
                const text = Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk);
                const body = text.split(NONCE_PLACEHOLDER).join(nonce);
                if (!res.headersSent) res.setHeader('content-length', Buffer.byteLength(body));
                return end(body, ...rest);
            }
            return end(chunk, ...rest);
        };
        next();
    };
    const previewing = (req, res, next) => {
        const nonce = freshNonce();
        sendHeaders(res, false, nonce);
        const page = previewPage(outDir, req);
        if (page === undefined) return next();
        const body = readFileSync(page, 'utf8').split(NONCE_PLACEHOLDER).join(nonce);
        res.statusCode = 200;
        res.setHeader('Content-Type', 'text/html; charset=utf-8');
        res.setHeader('Cache-Control', 'no-store');
        res.setHeader('Content-Length', Buffer.byteLength(body));
        res.end(req.method === 'HEAD' ? undefined : body);
    };
    return {
        name: PLUGIN_NAME,
        config() {
            return { html: { cspNonce: NONCE_PLACEHOLDER } };
        },
        configResolved(config) {
            viteEnv = config.env ?? {};
            outDir = path.resolve(config.root, config.build.outDir);
        },
        configureServer(server) {
            server.middlewares.use(development);
        },
        configurePreviewServer(server) {
            server.middlewares.use(previewing);
        },
    };
}
