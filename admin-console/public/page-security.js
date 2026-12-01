/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The first script of the page, before anything else runs. It is served as
 * it is (no build step), so it is plain ES5 and imports nothing.
 *
 * 1. The page's nonce. The Content-Security-Policy allows the script and
 *    style elements that carry the nonce of the response; this script carries
 *    it, and hands it on: every <style> element the console's code creates
 *    gets it (the policy editor and the toast library add their styles
 *    that way), and `window.__nonce__` is where the toast library reads it.
 * 2. The default Trusted Types policy. The policy requires a Trusted Type at
 *    every script sink, and names no policy but this one: every sink reaches
 *    it, and it lets through only what is harmless: an HTML string of white
 *    space (a library empties an element with it) and a script URL of this
 *    origin. Everything else is refused, and the browser reports it.
 * 3. The theme, before the first paint: the stored preference of the shared
 *    theme provider ({"theme":"dark","fontSize":"medium"}), else dark.
 */
(function () {
    var self = document.currentScript;
    var nonce = self && self.nonce ? self.nonce : '';

    // 1. The nonce, for the style elements the console creates.
    window.__nonce__ = nonce;
    var createElement = Document.prototype.createElement;
    Document.prototype.createElement = function (name, options) {
        var element = createElement.call(this, name, options);
        if (nonce && String(name).toLowerCase() === 'style') element.nonce = nonce;
        return element;
    };

    // 2. The default Trusted Types policy.
    if (window.trustedTypes && typeof window.trustedTypes.createPolicy === 'function') {
        window.trustedTypes.createPolicy('default', {
            createHTML: function (html) {
                return /^\s*$/.test(html) ? html : null;
            },
            createScriptURL: function (url) {
                var parsed = new URL(url, window.location.href);
                return parsed.origin === window.location.origin ? parsed.href : null;
            },
            createScript: function () {
                return null;
            },
        });
    }

    // 3. The theme.
    try {
        var raw = window.localStorage.getItem('admin-theme');
        var theme = raw ? (JSON.parse(raw) || {}).theme : 'dark';
        if (theme !== 'light' && theme !== 'dark') theme = 'dark';
        document.documentElement.setAttribute('data-theme', theme);
    } catch (e) {
        document.documentElement.setAttribute('data-theme', 'dark');
    }

    // The loading screen gives way once the application has loaded.
    window.addEventListener('load', function () {
        document.body.classList.add('react-loaded');
    });
})();
