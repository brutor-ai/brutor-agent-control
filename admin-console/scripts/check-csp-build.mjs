/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// The built page as the Content-Security-Policy needs it, checked on the
// build output: `node scripts/check-csp-build.mjs <dist>`.
//
// - every script, style and stylesheet (or preloaded script) link carries the
//   nonce placeholder nginx replaces per response;
// - no element has an inline event handler or a style attribute (the policy
//   allows neither, and no nonce covers them);
// - the page states no policy of its own (`<meta http-equiv>`): the header is
//   the single authority;
// - the policy the image sends (`nginx-security-headers.conf`, rendered) has
//   no `unsafe-*` source and allows no style attribute.
//
// Both Dockerfiles run it after the build; the gates run it too.

import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { NONCE_PLACEHOLDER, securityHeaders } from './content-security-policy.mjs';

/** What is wrong with a policy: an `unsafe-*` source anywhere, a style attribute allowed. */
export function policyProblemsOf(policy) {
    const problems = [];
    const directives = policy.split(';').map((d) => d.trim()).filter(Boolean);
    for (const d of directives) if (/'unsafe-/.test(d)) problems.push(`an unsafe source: ${d}`);
    if (!directives.includes("style-src-attr 'none'")) problems.push("the policy does not say style-src-attr 'none'");
    return problems;
}

/** The policy the image sends, as its entrypoint renders it by default. */
export function imagePolicy() {
    const headers = securityHeaders({ controlPlaneUrl: 'http://localhost:5050', reportOnly: false, hstsPreload: false, nonce: '$request_id' });
    return headers.find(([name]) => name === 'Content-Security-Policy')?.[1] ?? '';
}

/** What is wrong with a built page; empty when nothing is. */
export function problemsOf(html) {
    const problems = [];
    for (const match of html.matchAll(/<(script|style|link)\b([^>]*)>/gi)) {
        const [tag, name, attributes] = match;
        const needsNonce =
            name.toLowerCase() !== 'link' || /\brel=["']?(stylesheet|modulepreload|preload)\b/i.test(attributes);
        if (needsNonce && !attributes.includes(`nonce="${NONCE_PLACEHOLDER}"`)) problems.push(`no nonce: ${tag}`);
    }
    for (const match of html.matchAll(/<[a-z][^>]*\s(on[a-z]+|style)\s*=/gi)) {
        problems.push(`an inline ${match[1].toLowerCase()} attribute: ${match[0]}`);
    }
    if (/<meta[^>]+http-equiv=["']?content-security-policy/i.test(html)) problems.push('a policy in a <meta> tag');
    return problems;
}

function main(dist) {
    const html = readFileSync(path.join(dist, 'index.html'), 'utf8');
    const problems = [...problemsOf(html), ...policyProblemsOf(imagePolicy())];
    if (problems.length > 0) {
        console.error(`The built page does not meet the Content-Security-Policy (${dist}):`);
        for (const problem of problems) console.error(`  ${problem}`);
        process.exit(1);
    }
    console.log(`The built page meets the Content-Security-Policy: ${dist}`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
    if (!process.argv[2]) {
        console.error('usage: node scripts/check-csp-build.mjs <dist>');
        process.exit(2);
    }
    main(process.argv[2]);
}
