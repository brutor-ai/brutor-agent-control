/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * "Dynamic client registration" of an identity provider (RFC 7591): who may
 * register an OAuth client against it.
 *
 * - Nobody (off): the default. The registration endpoint answers as for a
 *   provider that does not exist.
 * - With an initial access token: only a client that presents a token issued
 *   here. A token is shown once, expires, registers a number of clients and
 *   can be revoked.
 * - Anyone: what MCP clients expect of a public server, under the endpoint's
 *   rate limits and the tenant's quota of registered clients.
 *
 * Reading takes `idp:server:read`, changing `idp:server:update`.
 */

import React, { useEffect, useState } from 'react';
import { Copy, KeyRound, Loader2, X } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import { useAuth } from '../../hooks/useAuth';
import type { ApiResponse } from '../../lib/api/controlPlaneTypes';
import type { IdpDcrSettings } from '../../lib/gatewayApi/idp';
import { asyncHandler, runBackground, runUserAction } from '../../lib/asyncSafe';
import { errorMessage } from '../../lib/narrow';
import { TABLE_CONTAINER, TABLE_ROW_HOVER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';
import { useCopy } from '../../hooks/useCopy';
import { CopyRefused } from '../common/CopyRefused';

type Settings = IdpDcrSettings;
type Mode = Settings['dcr_mode'];
type Issued = ApiResponse<'/v1/admin/idps/{idp_id}/dcr/initial-access-tokens', 'post'>;

export const IDP_SERVER_UPDATE = 'idp:server:update';

const MODES: ReadonlyArray<{ mode: Mode; label: string; hint: string }> = [
    { mode: 'disabled', label: 'Nobody (off)', hint: 'No client registers itself.' },
    {
        mode: 'initial_access_token',
        label: 'With an initial access token',
        hint: 'A client registers only with a token issued here.',
    },
    {
        mode: 'open',
        label: 'Anyone',
        hint: 'Any client registers, under rate limits and the tenant’s quota (what MCP clients expect).',
    },
];

interface DcrPanelProps {
    idp: { id: string; name: string };
    onClose: () => void;
}

const DcrPanel: React.FC<DcrPanelProps> = ({ idp, onClose }) => {
    const { gatewayClient } = useGateway();
    const { hasPermission } = useAuth();
    const canChange = hasPermission(IDP_SERVER_UPDATE);

    const [settings, setSettings] = useState<Settings | null>(null);
    const [error, setError] = useState('');
    const [busy, setBusy] = useState(false);
    const [issuing, setIssuing] = useState(false);
    const [draft, setDraft] = useState({ label: '', hours: 24, uses: 1 });
    const [issued, setIssued] = useState<Issued | null>(null);
    const copying = useCopy();

    useEffect(() => {
        if (!gatewayClient) return;
        runBackground(
            gatewayClient
                .getIdpDcr(idp.id)
                .then(setSettings)
                .catch((e: unknown) => setError(errorMessage(e, 'Failed to load dynamic client registration'))),
            'dcr',
        );
    }, [gatewayClient, idp.id]);

    const act = async (what: () => Promise<void>, fallback: string) => {
        setBusy(true);
        try {
            setError('');
            await what();
        } catch (e) {
            setError(errorMessage(e, fallback));
        } finally {
            setBusy(false);
        }
    };

    const setMode = (mode: Mode) =>
        act(async () => {
            if (!gatewayClient) return;
            setSettings(await gatewayClient.setIdpDcrMode(idp.id, { dcr_mode: mode }));
        }, 'Failed to change who may register clients');

    const issue = () =>
        act(async () => {
            if (!gatewayClient) return;
            const answer = await gatewayClient.issueDcrInitialAccessToken(idp.id, {
                label: draft.label.trim(),
                expires_in_hours: draft.hours,
                max_uses: draft.uses,
            });
            setIssued(answer);
            setIssuing(false);
            setDraft({ label: '', hours: 24, uses: 1 });
            setSettings(await gatewayClient.getIdpDcr(idp.id));
        }, 'Failed to issue the token');

    const revoke = (tokenId: string) =>
        act(async () => {
            if (!gatewayClient) return;
            await gatewayClient.revokeDcrInitialAccessToken(idp.id, tokenId);
            setSettings(await gatewayClient.getIdpDcr(idp.id));
        }, 'Failed to revoke the token');

    return (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
            <div className="bg-surface rounded-lg p-6 w-full max-w-2xl max-h-[90vh] overflow-y-auto space-y-4">
                <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                        <KeyRound className="w-5 h-5 text-primary-600" />
                        <h3 className="text-lg font-semibold text-default">Dynamic client registration — {idp.name}</h3>
                    </div>
                    <button onClick={onClose} title="Close" className="text-muted hover:text-default">
                        <X className="w-4 h-4" />
                    </button>
                </div>

                {error && (
                    <div role="alert" className="p-3 bg-red-50 border border-red-200 rounded-md text-sm text-red-700">
                        {error}
                    </div>
                )}

                {!settings ? (
                    !error && (
                        <div className="flex items-center gap-2 text-muted">
                            <Loader2 className="w-4 h-4 animate-spin" /> Loading...
                        </div>
                    )
                ) : (
                    <>
                        <fieldset className="space-y-2">
                            <legend className="text-sm font-medium text-secondary mb-1">Who may register a client</legend>
                            {MODES.map(({ mode, label, hint }) => (
                                <label key={mode} className="flex items-start gap-2 text-sm">
                                    <input
                                        type="radio"
                                        name={`dcr-mode-${idp.id}`}
                                        aria-label={label}
                                        checked={settings.dcr_mode === mode}
                                        disabled={!canChange || busy}
                                        onChange={() => runUserAction(setMode(mode), 'dcr mode')}
                                    />
                                    <span>
                                        <span className="text-default">{label}</span>
                                        <span className="block text-xs text-muted">{hint}</span>
                                    </span>
                                </label>
                            ))}
                        </fieldset>

                        <div>
                            <div className="text-sm font-medium text-secondary">Registration endpoint</div>
                            <code className="block break-all text-sm text-default">{settings.registration_endpoint}</code>
                        </div>

                        {issued && (
                            <div role="status" className="p-3 bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800 rounded-lg space-y-2">
                                <p className="text-sm font-medium text-amber-800 dark:text-amber-300">
                                    Copy the token now: it is not shown again. The client sends it as{' '}
                                    <code>Authorization: Bearer &lt;token&gt;</code> when it registers.
                                </p>
                                <code className="block break-all text-sm text-default select-all">{issued.token}</code>
                                <div className="flex gap-2">
                                    <button
                                        onClick={() => copying.copy(issued.token)}
                                        className="flex items-center gap-1 px-3 py-1.5 text-sm border border-strong rounded-md hover:bg-surface-alt text-secondary"
                                    >
                                        <Copy className="w-3.5 h-3.5" /> {copying.said === 'copied' ? 'Copied' : 'Copy token'}
                                    </button>
                                    <button onClick={() => setIssued(null)} className="px-3 py-1.5 text-sm bg-primary-600 text-white rounded-md hover:bg-primary-700">
                                        I've saved it
                                    </button>
                                </div>
                                <CopyRefused said={copying.said} what="the token" />
                            </div>
                        )}

                        <div>
                            <div className="flex items-center justify-between mb-2">
                                <h4 className="text-sm font-medium text-secondary">Initial access tokens</h4>
                                {canChange && !issuing && (
                                    <button
                                        onClick={() => setIssuing(true)}
                                        className="px-3 py-1.5 text-sm border border-strong rounded-md hover:bg-surface-alt text-secondary"
                                    >
                                        Issue token
                                    </button>
                                )}
                            </div>
                            {issuing && (
                                <div className="border border-default rounded-md p-3 mb-3 space-y-3">
                                    <input
                                        type="text"
                                        value={draft.label}
                                        onChange={(e) => setDraft({ ...draft, label: e.target.value })}
                                        placeholder="What the token is for"
                                        maxLength={255}
                                        className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-default text-sm"
                                    />
                                    <div className="flex flex-wrap gap-4 text-sm text-secondary">
                                        <label className="flex items-center gap-2">
                                            Expires in (hours)
                                            <input
                                                type="number"
                                                aria-label="Expires in (hours)"
                                                min={1}
                                                max={720}
                                                value={draft.hours}
                                                onChange={(e) =>
                                                    setDraft({ ...draft, hours: Math.min(720, Math.max(1, Number(e.target.value) || 1)) })
                                                }
                                                className="w-20 px-2 py-1 border border-strong rounded-md bg-surface text-default"
                                            />
                                        </label>
                                        <label className="flex items-center gap-2">
                                            Registrations
                                            <input
                                                type="number"
                                                aria-label="Registrations"
                                                min={1}
                                                max={1000}
                                                value={draft.uses}
                                                onChange={(e) =>
                                                    setDraft({ ...draft, uses: Math.min(1000, Math.max(1, Number(e.target.value) || 1)) })
                                                }
                                                className="w-20 px-2 py-1 border border-strong rounded-md bg-surface text-default"
                                            />
                                        </label>
                                    </div>
                                    <div className="flex gap-2">
                                        <button
                                            onClick={asyncHandler(issue, 'issue')}
                                            disabled={busy || !draft.label.trim()}
                                            className="px-3 py-1.5 text-sm bg-primary-600 text-white rounded-md hover:bg-primary-700 disabled:opacity-50"
                                        >
                                            Issue
                                        </button>
                                        <button onClick={() => setIssuing(false)} className="px-3 py-1.5 text-sm text-muted hover:text-default">
                                            Cancel
                                        </button>
                                    </div>
                                </div>
                            )}
                            {settings.initial_access_tokens.length === 0 ? (
                                <p className="text-sm text-muted">No tokens.</p>
                            ) : (
                                <div className={TABLE_CONTAINER}>
                                <table className="min-w-full text-sm">
                                    <thead className={TABLE_THEAD}>
                                        <tr>
                                            <th className={TABLE_TH}>Label</th>
                                            <th className={TABLE_TH}>Used</th>
                                            <th className={TABLE_TH}>Expires</th>
                                            <th className={TABLE_TH}>State</th>
                                            <th className={TABLE_TH} />
                                        </tr>
                                    </thead>
                                    <tbody className={TABLE_TBODY}>
                                        {settings.initial_access_tokens.map((token) => (
                                            <tr key={token.id} className={TABLE_ROW_HOVER}>
                                                <td className="px-4 py-1.5 text-default">{token.label}</td>
                                                <td className="px-4 py-1.5 text-secondary">
                                                    {token.uses} / {token.max_uses}
                                                </td>
                                                <td className="px-4 py-1.5 text-secondary">
                                                    {token.expires_at ? new Date(token.expires_at).toLocaleString() : '—'}
                                                </td>
                                                <td className="px-4 py-1.5 text-secondary">{token.state}</td>
                                                <td className="px-4 py-1.5 text-right">
                                                    {canChange && token.state === 'active' && (
                                                        <button
                                                            onClick={asyncHandler(() => revoke(token.id), 'revoke')}
                                                            disabled={busy}
                                                            className="text-red-600 hover:text-red-800 disabled:opacity-50"
                                                        >
                                                            Revoke
                                                        </button>
                                                    )}
                                                </td>
                                            </tr>
                                        ))}
                                    </tbody>
                                </table>
                                </div>
                            )}
                        </div>
                    </>
                )}
            </div>
        </div>
    );
};

export default DcrPanel;
