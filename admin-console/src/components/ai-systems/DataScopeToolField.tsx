/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What a data-scope rule (or an unscoped entry) governs: one MCP server's
 * tool, a skill, an agent card, or a function a model asks to call.
 *
 * An MCP tool is named by its server and its name (`<server id>/<tool>`), so
 * a rule on one server's `get_customer` never judges another server's tool of
 * the same name: the server is picked from the tenant's MCP servers, then the
 * tool from what it reports (or typed by its exact name). No "any server", no
 * pattern: a rule names one server's tool. A stored name without its server
 * (none can be saved) is shown as what the gateway does with it: it refuses
 * every call of that tool, on every server.
 */

import McpToolTargetPicker from '../governance/McpToolTargetPicker';
import type { McpToolServer } from '../../lib/grantConstraints';
import {
    DATA_SCOPE_KINDS,
    type DataScopeKind,
    dataScopeNameParts,
    namesItsServer,
} from '../../lib/dataScopeNames';

type Kind = DataScopeKind;
const KINDS = DATA_SCOPE_KINDS;

const PLACEHOLDER: Record<Exclude<Kind, 'mcp'>, string> = {
    skill: 'skill name',
    a2a: 'agent card name',
    model: 'function name',
};

interface Props {
    value: string;
    onChange: (value: string) => void;
    servers: McpToolServer[];
    /** What the field is, e.g. "Rule 1": its controls are named "Rule 1 kind", "Rule 1 MCP server", "Rule 1 Tool". */
    label: string;
}

const INPUT = 'px-2 py-1 text-xs border border-strong rounded bg-surface';

export function DataScopeToolField({ value, onChange, servers, label }: Props) {
    const { kind, rest } = dataScopeNameParts(value);
    const unqualified = kind === 'mcp' && value !== '' && !namesItsServer(value);
    return (
        <div className="space-y-1" data-testid="data-scope-tool-field">
            <div className="flex flex-wrap items-end gap-1.5">
                <select
                    value={kind}
                    aria-label={`${label} kind`}
                    onChange={(e) => {
                        const next = KINDS.find((k) => k.id === e.target.value);
                        // A new kind starts empty: a name of one kind is no name of another.
                        if (next && next.id !== kind) onChange(next.prefix);
                    }}
                    className={INPUT}
                >
                    {KINDS.map((k) => (
                        <option key={k.id} value={k.id}>
                            {k.label}
                        </option>
                    ))}
                </select>
                {kind === 'mcp' ? (
                    <McpToolTargetPicker
                        // A stored name without its server is no target: the picker starts empty.
                        servers={servers}
                        value={unqualified ? '' : value}
                        onChange={onChange}
                        exact
                        label={`${label} `}
                    />
                ) : (
                    <input
                        type="text"
                        value={rest}
                        aria-label={`${label} name`}
                        placeholder={PLACEHOLDER[kind]}
                        onChange={(e) => onChange(`${KINDS.find((k) => k.id === kind)?.prefix ?? ''}${e.target.value}`)}
                        className={`${INPUT} flex-1 min-w-[140px] font-mono`}
                    />
                )}
            </div>
            {unqualified && (
                <p className="text-xs text-red-700" data-testid="data-scope-unqualified">
                    Names no MCP server: the gateway refuses every call of this tool, on every server. Pick
                    the server and the tool.
                </p>
            )}
        </div>
    );
}
