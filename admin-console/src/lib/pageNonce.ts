/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The nonce of the page's Content-Security-Policy: the value nginx wrote for
 * this response on every script and style element of the page, and on the
 * `<meta property="csp-nonce">` the build adds (the browser hides it from
 * the attribute; the `nonce` property keeps it). Empty outside such a page
 * (a test).
 */
export function pageNonce(): string {
    if (typeof document === 'undefined') return '';
    const meta = document.querySelector<HTMLMetaElement>('meta[property="csp-nonce"]');
    return meta?.nonce || meta?.getAttribute('nonce') || '';
}
