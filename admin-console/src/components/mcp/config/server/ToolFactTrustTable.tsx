/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Per-tool trust of an MCP server as a fact source: each tool of the
 * server's capability snapshot inherits the server's setting, or is set
 * trusted or not trusted. Only the overrides are stored.
 */

import { useEffect, useMemo, useState } from 'react';

import { useAuth } from '../../../../hooks/useAuth';
import { errorMessage } from '../../../../lib/narrow';
import { RUN_POLICY_MANAGE } from '../../../../lib/runPolicies';
import { TABLE_TBODY } from '../../../ui/tableStyles';

type Choice = 'inherit' | 'trusted' | 'untrusted';
const MCP_SERVER_UPDATE = 'mcp:server:update';

interface Props {
    serverId: string;
    /** The tools of the capability snapshot. */
    tools: readonly string[];
    serverTrusted: boolean;
}

export default function ToolFactTrustTable({ serverId, tools, serverTrusted }: Props) {
    const { gatewayClient, hasPermission } = useAuth();
    const [choices, setChoices] = useState<Record<string, Choice>>({});
    const [loaded, setLoaded] = useState(false);
    const [error, setError] = useState('');
    const [saving, setSaving] = useState(false);
    const [notice, setNotice] = useState('');

    useEffect(() => {
        let cancelled = false;
        gatewayClient
            .fetchToolFactTrust(serverId)
            .then((t) => {
                if (cancelled) return;
                setChoices(Object.fromEntries(t.overrides.map((o): [string, Choice] => [o.toolName, o.trusted ? 'trusted' : 'untrusted'])));
                setLoaded(true);
            })
            .catch((e: unknown) => {
                if (!cancelled) setError(errorMessage(e, 'Failed to load the per-tool trust'));
            });
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, serverId]);

    // An override of a tool the snapshot no longer lists stays visible: it still applies.
    const rows = useMemo(() => [...new Set([...tools, ...Object.keys(choices)])].sort(), [tools, choices]);
    const canWrite = hasPermission(MCP_SERVER_UPDATE) && hasPermission(RUN_POLICY_MANAGE);

    const save = async () => {
        setSaving(true);
        setError('');
        setNotice('');
        try {
            const overrides = Object.entries(choices).flatMap(([toolName, c]) => (c === 'inherit' ? [] : [{ toolName, trusted: c === 'trusted' }]));
            await gatewayClient.putToolFactTrust(serverId, overrides);
            setNotice('Saved. The gateway applies it within 30 seconds; a call already decided keeps the trust it was judged with.');
        } catch (e) {
            setError(errorMessage(e, 'Failed to save the per-tool trust'));
        } finally {
            setSaving(false);
        }
    };

    return (
        <div className="space-y-2" data-testid="tool-fact-trust">
            <h5 className="text-sm font-medium text-default">Per-tool trust</h5>
            <p className="text-xs text-muted">
                A tool inherits the server&apos;s setting ({serverTrusted ? 'trusted' : 'not trusted'}) unless it is set here.
            </p>
            {error && <p className="text-xs text-red-700" data-testid="tft-error">{error}</p>}
            {loaded && rows.length === 0 && <p className="text-xs text-muted">The capability snapshot lists no tools.</p>}
            <table className="w-full text-xs">
                <tbody className={TABLE_TBODY}>
                    {rows.map((tool) => (
                        <tr key={tool}>
                            <td className="py-1 font-mono">{tool}</td>
                            <td className="py-1 text-right">
                                <select
                                    data-testid={`tft-select-${tool}`}
                                    aria-label={`Trust of ${tool}`}
                                    disabled={!canWrite}
                                    value={choices[tool] ?? 'inherit'}
                                    onChange={(e) => setChoices({ ...choices, [tool]: e.target.value as Choice })}
                                    className="px-2 py-1 border border-default rounded bg-surface"
                                >
                                    <option value="inherit">Inherit</option>
                                    <option value="trusted">Trusted</option>
                                    <option value="untrusted">Not trusted</option>
                                </select>
                            </td>
                        </tr>
                    ))}
                </tbody>
            </table>
            {canWrite && (
                <button type="button" data-testid="tft-save" onClick={() => void save()} disabled={saving} className="px-3 py-1.5 text-xs border border-strong rounded-lg hover:bg-surface-hover">
                    Save per-tool trust
                </button>
            )}
            {notice && <p className="text-xs text-secondary" data-testid="tft-notice">{notice}</p>}
        </div>
    );
}
