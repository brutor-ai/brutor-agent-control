/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// The console renders text as text. `dangerouslySetInnerHTML` hands a string
// to the browser as markup: a partner's finding title, an evidence value or
// any other answer would then run as HTML in an administrator's session.
// Every value is a React text node (or `<pre>{JSON.stringify(…)}</pre>`), and
// the printable documents build their HTML through `esc()`.
//
// One finding, wherever the name appears as a prop:
//   jsx    — the JSX attribute `dangerouslySetInnerHTML={…}`, also when
//            spread from an object literal written in place;
//   object — an object key `dangerouslySetInnerHTML` (props built for
//            `createElement`, or spread into an element).

const NAME = 'dangerouslySetInnerHTML';

const keyName = (property) => {
  if (property.type !== 'Property') return null;
  if (property.key.type === 'Identifier' && !property.computed) return property.key.name;
  if (property.key.type === 'Literal') return String(property.key.value);
  if (property.computed && property.key.type === 'TemplateLiteral' && property.key.expressions.length === 0) {
    return property.key.quasis[0].value.cooked;
  }
  return null;
};

const noRawHtml = {
  meta: {
    type: 'problem',
    docs: { description: 'Forbid dangerouslySetInnerHTML: render text as React text nodes.' },
    schema: [],
    messages: {
      jsx: 'dangerouslySetInnerHTML renders a string as markup. Render it as text (a React text node, or <pre>{JSON.stringify(value)}</pre>).',
      object: 'A dangerouslySetInnerHTML prop renders a string as markup. Render it as text (a React text node).',
    },
  },
  create(context) {
    return {
      JSXAttribute(node) {
        if (node.name.type === 'JSXIdentifier' && node.name.name === NAME) context.report({ node, messageId: 'jsx' });
      },
      Property(node) {
        if (keyName(node) === NAME) context.report({ node, messageId: 'object' });
      },
    };
  },
};

export default {
  meta: { name: 'brutor-html' },
  rules: { 'no-raw-html': noRawHtml },
};
