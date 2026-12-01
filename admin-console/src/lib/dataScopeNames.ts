/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The names a data-scope rule (or an unscoped entry) governs, as the Control
 * Plane accepts them (`app/database/models/ai_system_data_scope.py`): a
 * surface name (`skill:`, `a2a:`, `model:`, then a name) or an MCP tool's
 * `<server id>/<tool>`, each part a name (no `/`, `*`, `?`, `:`, whitespace
 * or control character), matched exactly.
 */

/** The kinds of name, and the prefix each is saved with ('' for an MCP tool). */
export const DATA_SCOPE_KINDS = [
    { id: 'mcp', prefix: '', label: 'MCP tool' },
    { id: 'skill', prefix: 'skill:', label: 'Skill' },
    { id: 'a2a', prefix: 'a2a:', label: 'A2A agent' },
    { id: 'model', prefix: 'model:', label: 'Model function' },
] as const;

export type DataScopeKind = (typeof DATA_SCOPE_KINDS)[number]['id'];

/** The kind of a stored name and the part after its prefix. */
export function dataScopeNameParts(value: string): { kind: DataScopeKind; rest: string } {
    for (const k of DATA_SCOPE_KINDS) {
        if (k.prefix && value.startsWith(k.prefix)) return { kind: k.id, rest: value.slice(k.prefix.length) };
    }
    return { kind: 'mcp', rest: value };
}

function isNamePart(part: string): boolean {
    if (part === '') return false;
    for (const ch of part) {
        const code = ch.codePointAt(0) ?? 0;
        if (code <= 0x1f || (code >= 0x7f && code <= 0x9f)) return false;
        if ('/*?:'.includes(ch) || /\s/.test(ch)) return false;
    }
    return true;
}

/** Whether `value` is an MCP name that names its server and one tool. */
export function namesItsServer(value: string): boolean {
    const at = value.indexOf('/');
    return at > 0 && isNamePart(value.slice(0, at)) && isNamePart(value.slice(at + 1));
}
