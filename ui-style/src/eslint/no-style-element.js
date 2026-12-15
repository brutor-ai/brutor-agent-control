/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// Both apps' Content-Security-Policy allows a stylesheet from the app's own
// origin or one carrying the page's nonce (`style-src 'self' 'nonce-…'`,
// each app's nginx-security-headers.conf). A `<style>`
// element React renders carries no nonce, so the browser refuses it and every
// rule in it is lost, silently: an SVG's labels fall back to black 16px text,
// dark on a dark theme. The development server only reports, so it still
// draws them, and the loss shows only in the built image. Rules go into the
// app's stylesheet (src/styles/globals.css in both).
//
// One finding, wherever a style element is made:
//   jsx    — a `<style>` element (also `<svg><style>`);
//   create — `createElement('style', …)`, React's or the document's.

const isStyleString = (node) =>
    node &&
    ((node.type === 'Literal' && node.value === 'style') ||
        (node.type === 'TemplateLiteral' && node.expressions.length === 0 && node.quasis[0].value.cooked === 'style'));

const calleeName = (callee) => {
    if (callee.type === 'Identifier') return callee.name;
    if (callee.type === 'MemberExpression' && !callee.computed && callee.property.type === 'Identifier') return callee.property.name;
    return null;
};

/** @type {import('eslint').Rule.RuleModule} */
export default {
    meta: {
        type: 'problem',
        docs: { description: 'Forbid <style> elements: the Content-Security-Policy refuses them.' },
        schema: [],
        messages: {
            jsx: "A <style> element is refused by the app's Content-Security-Policy (style-src 'self' 'nonce-…'): none of its rules apply. Put them in src/styles/globals.css and use the classes.",
            create: "A style element made with createElement is refused by the app's Content-Security-Policy: none of its rules apply. Put them in src/styles/globals.css.",
        },
    },
    create(context) {
        return {
            JSXOpeningElement(node) {
                if (node.name.type === 'JSXIdentifier' && node.name.name === 'style') context.report({ node, messageId: 'jsx' });
            },
            CallExpression(node) {
                const name = calleeName(node.callee);
                if ((name === 'createElement' || name === 'createElementNS') && node.arguments.some(isStyleString)) {
                    context.report({ node, messageId: 'create' });
                }
            },
        };
    },
};
