/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings → Tenant → Agent Skills: the tenant's "MCP Skills extension
 * (Beta)" (`tenants.skills_mcp_extension`, off by default). On, the tenant's
 * Agent Skills MCP server offers the read-only MCP Skills extension
 * (ext-skills v0.1.0), serving only versions whose standard distribution is
 * on and cleared by admission.
 *
 * Saved alone, as its own field of the tenant update, so a save here sends
 * nothing else and the page's save bar never sends it.
 */

import React, { useState } from 'react';
import { AlertTriangle, Loader2, Puzzle } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import { errorMessage, getBoolean } from '../../lib/narrow';
import { MCP_EXTENSION_HELP } from '../../lib/skillDistribution';
import { RoleFields } from '../common/RoleFields';

interface Props {
    /** The tenant record as the Control Plane answered it. */
    tenant: unknown;
    /** The switch as saved. */
    onSaved?: (enabled: boolean) => void;
}

const TenantSkillsMcpExtensionPanel: React.FC<Props> = ({ tenant, onSaved }) => {
    const { gatewayClient } = useGateway();
    const [enabled, setEnabled] = useState<boolean>(getBoolean(tenant, 'skills_mcp_extension') === true);
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [notice, setNotice] = useState<string | null>(null);

    const save = async (next: boolean) => {
        setSaving(true);
        setError(null);
        setNotice(null);
        try {
            const saved = await gatewayClient.updateSkillsMcpExtension(next);
            setEnabled(saved);
            setNotice(saved ? 'The MCP Skills extension is on.' : 'The MCP Skills extension is off.');
            onSaved?.(saved);
        } catch (err) {
            setError(errorMessage(err, 'The MCP Skills extension was not changed.'));
        } finally {
            setSaving(false);
        }
    };

    return (
        <div className="space-y-4 max-w-3xl" data-testid="tenant-skills-mcp-extension">
            <div className="flex flex-wrap items-center gap-3">
                <Puzzle className="w-4 h-4 text-secondary" />
                <h4 className="text-sm font-semibold text-default">MCP Skills extension</h4>
                <span className="px-1.5 py-0.5 text-[10px] font-semibold uppercase rounded bg-amber-100 text-amber-800" data-testid="tenant-skills-mcp-beta">Beta</span>
                <label className="inline-flex items-center gap-2 text-sm cursor-pointer">
                    <RoleFields needs="gateway:config:update">
                        <input
                            type="checkbox"
                            role="switch"
                            aria-checked={enabled}
                            checked={enabled}
                            disabled={saving}
                            onChange={(e) => void save(e.target.checked)}
                            data-testid="tenant-skills-mcp-switch"
                        />
                    </RoleFields>
                    <span data-testid="tenant-skills-mcp-state">{enabled ? 'On' : 'Off'}</span>
                </label>
                {saving && <Loader2 className="w-4 h-4 text-primary-600 animate-spin" />}
                <span className="text-xs text-muted">Off by default</span>
            </div>
            <p className="text-xs text-secondary" data-testid="tenant-skills-mcp-help">{MCP_EXTENSION_HELP}</p>
            <ul className="text-xs text-secondary list-disc pl-5 space-y-0.5" data-testid="tenant-skills-mcp-facts">
                <li>Beta: the extension follows ext-skills v0.1.0, which may still change.</li>
                <li>Read-only: hosts list, fetch and read skills; nothing is created or changed through it.</li>
                <li>
                    Only versions whose standard distribution is on (a skill&apos;s Distribution tab, off by default) and that admission clears are served;
                    every other version stays governed, run only in Brutor&apos;s skill runner.
                </li>
            </ul>
            <div className="flex items-start gap-2 p-3 rounded-lg border border-amber-300 bg-amber-50 text-xs text-amber-900">
                <AlertTriangle className="w-4 h-4 mt-0.5 flex-shrink-0" />
                <span>A skill served through the extension runs on the host that fetched it, outside Brutor: the gateway records the distribution, never the execution.</span>
            </div>
            {error && <p className="text-xs text-red-700" role="alert" data-testid="tenant-skills-mcp-error">{error}</p>}
            {notice && <p className="text-xs text-green-700" data-testid="tenant-skills-mcp-notice">{notice}</p>}
        </div>
    );
};

export default TenantSkillsMcpExtensionPanel;
