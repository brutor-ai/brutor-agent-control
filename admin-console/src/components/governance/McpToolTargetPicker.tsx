/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * The target of an `mcp_tool` grant: a server, then a tool of it.
 *
 * A grant names the server whose tool it governs (`<server id>/<tool>`), so a
 * tool of the same name on another server is another target: an allow for one
 * server's `delete_record` never allows another's. The server is picked from
 * the tenant's MCP servers (its own, shared and the built-in system servers),
 * the tool from what that server reports, or as a pattern over its tools.
 * "Any server" (`*`) is offered too, and says so: it is the one choice that
 * reaches a tool of the same name on every server.
 *
 * `exact` (a data-scope rule): one server, one tool by its name. No "any
 * server", no "every tool", no pattern: a rule names one server's tool, and a
 * tool the server does not report yet is typed by its exact name.
 */

import React from 'react';
import { mcpToolTarget, mcpToolTargetParts, type McpToolServer } from '../../lib/grantConstraints';

/** The server part that names every server. */
export const ANY_SERVER = '*';
/** The tool part that names every tool of the server. */
export const ANY_TOOL = '*';
const PATTERN = '__pattern__';

interface Props {
    servers: McpToolServer[];
    /** The target picked so far (`<server>/<tool>`), or '' for none. */
    value: string;
    onChange: (target: string) => void;
    /** One server and one tool name only (no `*`, no pattern). */
    exact?: boolean;
    /** Prefix for the controls' accessible names (several pickers on a page). */
    label?: string;
}

const selectCls = 'border border-strong rounded px-2 py-1.5 text-sm bg-surface min-w-0';

const McpToolTargetPicker: React.FC<Props> = ({ servers, value, onChange, exact = false, label = '' }) => {
    // The picker keeps its own server and tool: a server picked before its
    // tool (or a pattern being typed) is no target yet, and the parent is
    // told '' until it is one.
    const initial = mcpToolTargetParts(value);
    const [server, setServer] = React.useState(initial?.server ?? '');
    const [tool, setTool] = React.useState(initial?.tool ?? '');
    const [patternOpen, setPatternOpen] = React.useState(false);
    // To start again (a grant was added), the parent gives it a new `key`.

    const chosen = servers.find(s => s.serverId === server);
    const known = chosen?.tools ?? [];
    const toolIsListed = (!exact && tool === ANY_TOOL) || known.some(t => t.name === tool);
    const showPattern = Boolean(server) && (patternOpen || (tool !== '' && !toolIsListed));

    const emit = (nextServer: string, nextTool: string) => {
        setServer(nextServer);
        setTool(nextTool);
        onChange(nextServer && nextTool ? mcpToolTarget(nextServer, nextTool) : '');
    };
    const pickServer = (next: string) => {
        setPatternOpen(false);
        emit(next, next && !exact ? ANY_TOOL : '');
    };
    const pickTool = (next: string) => {
        if (next === PATTERN) {
            setPatternOpen(true);
            emit(server, '');
            return;
        }
        setPatternOpen(false);
        emit(server, next);
    };

    return (
        <div className="flex flex-wrap items-end gap-2 flex-1 min-w-0" data-testid="mcp-target-picker">
            <select
                value={server}
                onChange={e => pickServer(e.target.value)}
                aria-label={`${label}MCP server`}
                data-testid="mcp-target-server"
                className={selectCls}
            >
                <option value="">Choose a server…</option>
                {servers.map(s => (
                    <option key={s.serverId} value={s.serverId}>
                        {s.system ? `${s.serverName} (system)` : s.serverName}
                    </option>
                ))}
                {!exact && (
                    <option value={ANY_SERVER}>Any server (every server&apos;s tool of that name)</option>
                )}
            </select>
            {server && (
                <select
                    value={showPattern ? PATTERN : tool}
                    onChange={e => pickTool(e.target.value)}
                    aria-label={`${label}Tool`}
                    data-testid="mcp-target-tool"
                    className={selectCls}
                >
                    {exact ? (
                        <option value="">Choose a tool…</option>
                    ) : (
                        <option value={ANY_TOOL}>Every tool{server === ANY_SERVER ? '' : ' of this server'}</option>
                    )}
                    {known.map(t => (
                        <option key={t.name} value={t.name} title={t.description || undefined}>{t.name}</option>
                    ))}
                    <option value={PATTERN}>{exact ? 'Another tool…' : 'A pattern…'}</option>
                </select>
            )}
            {showPattern && (
                <input
                    value={tool}
                    onChange={e => emit(server, e.target.value.trim())}
                    placeholder={exact ? 'tool name, e.g. get_customer' : 'tool pattern, e.g. read_*'}
                    aria-label={`${label}${exact ? 'Tool name' : 'Tool pattern'}`}
                    data-testid="mcp-target-pattern"
                    className="border border-strong rounded px-2 py-1.5 text-sm bg-surface min-w-[140px]"
                />
            )}
            {server && (
                <code className="text-xs text-muted" data-testid="mcp-target-value">{value || '—'}</code>
            )}
        </div>
    );
};

export default McpToolTargetPicker;
