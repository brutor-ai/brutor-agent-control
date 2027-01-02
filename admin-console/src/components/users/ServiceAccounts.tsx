/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Service accounts: automation's own principal for the admin API.
 *
 * A script cannot sign in with a password and a second factor, and a
 * person's session lent to it either breaks with 2FA or defeats it. A
 * service account belongs to this tenant, holds the permissions it was
 * given (never more than the administrator who gave them holds, and never
 * one that manages administrators, roles, second factors or service
 * accounts: `not_grantable`), and authenticates with admin API tokens. A
 * token is shown once, expires within a year, may narrow the account's
 * permissions, and can be revoked. Reading takes `service_account:read`,
 * everything else `service_account:manage`.
 */

import React, { useEffect, useMemo, useState } from 'react';
import { AlertCircle, Bot, Copy, KeyRound, Loader, Plus, Trash2, X } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import { useAuth } from '../../hooks/useAuth';
import { useConfirm } from '../common/ConfirmationDialog';
import { TABLE_CONTAINER, TABLE_ROW_HOVER, TABLE_TBODY, TABLE_TH, TABLE_TH_TYPE, TABLE_THEAD } from '../ui/tableStyles';
import { asyncHandler, runBackground, runUserAction } from '../../lib/asyncSafe';
import { errorMessage } from '../../lib/narrow';
import type {
    IssuedServiceAccountToken,
    ServiceAccountDetail,
    ServiceAccountList,
} from '../../lib/gatewayApi/adminUsers';
import { useCopy } from '../../hooks/useCopy';
import { CopyRefused } from '../common/CopyRefused';

export const SERVICE_ACCOUNT_READ = 'service_account:read';
export const SERVICE_ACCOUNT_MANAGE = 'service_account:manage';
/** Holds every permission. */
const SYSTEM_ADMIN = 'system:admin';
const MAX_TOKEN_DAYS = 365;

type Account = ServiceAccountList['service_accounts'][number];

function when(iso: string | null | undefined): string {
    return iso ? new Date(iso).toLocaleString() : 'Never';
}

/** The permissions a picker offers: of the catalogue, those listed in `offered`, one checkbox each. */
function PermissionPicker({
    offered,
    chosen,
    onChange,
}: {
    offered: readonly string[];
    chosen: readonly string[];
    onChange: (next: string[]) => void;
}) {
    if (offered.length === 0) {
        return <p className="text-sm text-muted">You hold no permission a service account can be given.</p>;
    }
    return (
        <div className="max-h-56 overflow-y-auto border border-default rounded-md p-2 space-y-1">
            {offered.map((permission) => (
                <label key={permission} className="flex items-center gap-2 text-sm text-default">
                    <input
                        type="checkbox"
                        aria-label={permission}
                        checked={chosen.includes(permission)}
                        onChange={(e) =>
                            onChange(e.target.checked ? [...chosen, permission] : chosen.filter((p) => p !== permission))
                        }
                    />
                    <span className="font-mono">{permission}</span>
                </label>
            ))}
        </div>
    );
}

const ServiceAccounts: React.FC = () => {
    const { gatewayClient, isAuthenticated } = useGateway();
    const { user, hasPermission } = useAuth();
    const confirm = useConfirm();
    const canManage = hasPermission(SERVICE_ACCOUNT_MANAGE);
    // What the viewer holds, to offer: the session's permissions, or every
    // one for a viewer who holds them all. The control plane decides again.
    const holdsEverything = hasPermission(SYSTEM_ADMIN);
    const held = useMemo(() => new Set<string>(user?.permissions ?? []), [user]);

    const [accounts, setAccounts] = useState<Account[]>([]);
    const [notGrantable, setNotGrantable] = useState<string[]>([]);
    const [catalogue, setCatalogue] = useState<string[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState('');
    const [selected, setSelected] = useState<ServiceAccountDetail | null>(null);
    const [creating, setCreating] = useState(false);
    const [draft, setDraft] = useState<{ name: string; description: string; permissions: string[] }>({
        name: '',
        description: '',
        permissions: [],
    });
    const [issuing, setIssuing] = useState(false);
    const [tokenDraft, setTokenDraft] = useState<{ name: string; days: number; narrow: boolean; permissions: string[] }>({
        name: '',
        days: 90,
        narrow: false,
        permissions: [],
    });
    const [issued, setIssued] = useState<IssuedServiceAccountToken | null>(null);
    const copying = useCopy();
    const [busy, setBusy] = useState(false);

    /** Read the list again (after a change); a failure is the caller's to show. */
    const load = async () => {
        if (!gatewayClient) return;
        const answer = await gatewayClient.listServiceAccounts();
        setAccounts(answer.service_accounts);
        setNotGrantable(answer.not_grantable);
    };

    useEffect(() => {
        if (!isAuthenticated || !gatewayClient) return;
        runBackground(
            gatewayClient
                .listServiceAccounts()
                .then((answer) => {
                    setAccounts(answer.service_accounts);
                    setNotGrantable(answer.not_grantable);
                })
                .catch((e: unknown) => setError(errorMessage(e, 'Failed to load service accounts')))
                .finally(() => setLoading(false)),
            'service accounts',
        );
    }, [isAuthenticated, gatewayClient]);

    // The catalogue of permissions, for the picker: only a manager picks.
    useEffect(() => {
        if (!canManage || !gatewayClient) return;
        runBackground(
            gatewayClient.fetchPermissions().then((answer) => {
                setCatalogue(Object.values(answer.permissions_by_category).flat().map((p) => p.name));
            }),
            'permissions',
        );
    }, [canManage, gatewayClient]);

    /** What this viewer may give an account: what they hold, minus what no account may hold. */
    const grantable = useMemo(
        () =>
            catalogue
                .filter((p) => (holdsEverything || held.has(p) || held.has('*')) && !notGrantable.includes(p))
                .sort(),
        [catalogue, notGrantable, holdsEverything, held],
    );

    const open = async (account: Account) => {
        if (!gatewayClient) return;
        try {
            setError('');
            setIssued(null);
            setSelected(await gatewayClient.getServiceAccount(account.id));
        } catch (e) {
            setError(errorMessage(e, 'Failed to load the service account'));
        }
    };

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

    const create = () =>
        act(async () => {
            if (!gatewayClient) return;
            const created = await gatewayClient.createServiceAccount({
                name: draft.name.trim(),
                description: draft.description.trim() || null,
                permissions: [...draft.permissions].sort(),
            });
            setCreating(false);
            setDraft({ name: '', description: '', permissions: [] });
            setSelected(created);
            await load();
        }, 'Failed to create the service account');

    const setActive = (account: ServiceAccountDetail, active: boolean) =>
        act(async () => {
            if (!gatewayClient) return;
            setSelected(await gatewayClient.updateServiceAccount(account.id, { is_active: active }));
            await load();
        }, 'Failed to change the service account');

    const savePermissions = (account: ServiceAccountDetail, permissions: string[]) =>
        act(async () => {
            if (!gatewayClient) return;
            setSelected(await gatewayClient.updateServiceAccount(account.id, { permissions: [...permissions].sort() }));
            await load();
        }, 'Failed to change the permissions');

    const remove = async (account: Account) => {
        if (!gatewayClient) return;
        if (
            !(await confirm({
                title: 'Delete service account?',
                message: `"${account.name}" and every token of it stop working at once.`,
                confirmLabel: 'Delete',
                note: 'This action cannot be undone.',
            }))
        ) {
            return;
        }
        await act(async () => {
            await gatewayClient.deleteServiceAccount(account.id);
            setSelected(null);
            await load();
        }, 'Failed to delete the service account');
    };

    const issue = (account: ServiceAccountDetail) =>
        act(async () => {
            if (!gatewayClient) return;
            const answer = await gatewayClient.issueServiceAccountToken(
                account.id,
                tokenDraft.narrow
                    ? { name: tokenDraft.name.trim(), expires_in_days: tokenDraft.days, permissions: [...tokenDraft.permissions].sort() }
                    : { name: tokenDraft.name.trim(), expires_in_days: tokenDraft.days },
            );
            setIssued(answer);
            setIssuing(false);
            setTokenDraft({ name: '', days: 90, narrow: false, permissions: [] });
            setSelected(await gatewayClient.getServiceAccount(account.id));
        }, 'Failed to issue the token');

    const revoke = (account: ServiceAccountDetail, tokenId: string) =>
        act(async () => {
            if (!gatewayClient) return;
            await gatewayClient.revokeServiceAccountToken(account.id, tokenId);
            setSelected(await gatewayClient.getServiceAccount(account.id));
        }, 'Failed to revoke the token');

    if (loading) {
        return (
            <div className="flex items-center justify-center h-64">
                <Loader className="w-8 h-8 animate-spin text-primary-600" />
                <span className="ml-3 text-secondary">Loading service accounts...</span>
            </div>
        );
    }

    return (
        <div className="p-6 space-y-6">
            <div className="flex items-center justify-between">
                <div>
                    <h2 className="text-2xl font-bold text-default">Service Accounts</h2>
                    <p className="text-secondary mt-1">
                        Accounts for automation: they call the admin API with expiring tokens instead of a person's sign-in.
                    </p>
                </div>
                {canManage && (
                    <button
                        onClick={() => setCreating(true)}
                        className="flex items-center gap-2 px-4 py-2 bg-primary-600 text-white rounded-lg hover:bg-primary-700"
                    >
                        <Plus className="w-4 h-4" /> Create service account
                    </button>
                )}
            </div>

            {error && !creating && (
                <div role="alert" className="bg-red-50 border border-red-200 rounded-lg p-4 flex items-start gap-3">
                    <AlertCircle className="w-5 h-5 text-red-600 mt-0.5" />
                    <p className="text-sm text-red-700">{error}</p>
                </div>
            )}

            <div className="bg-surface rounded-lg border border-default overflow-hidden">
                <table className="min-w-full divide-y divide-default">
                    <thead className="bg-surface-alt">
                        <tr>
                            <th className={`${TABLE_TH_TYPE} px-6 py-3 text-left`}>Name</th>
                            <th className={`${TABLE_TH_TYPE} px-6 py-3 text-left`}>Permissions</th>
                            <th className={`${TABLE_TH_TYPE} px-6 py-3 text-left`}>Status</th>
                            <th className={`${TABLE_TH_TYPE} px-6 py-3 text-left`}>Last used</th>
                        </tr>
                    </thead>
                    <tbody className="bg-surface divide-y divide-default">
                        {accounts.length === 0 ? (
                            <tr>
                                <td colSpan={4} className="px-6 py-10 text-center text-muted">No service accounts.</td>
                            </tr>
                        ) : (
                            accounts.map((account) => (
                                <tr
                                    key={account.id}
                                    className={`cursor-pointer hover:bg-surface-alt ${selected?.id === account.id ? 'bg-surface-alt' : ''}`}
                                    onClick={asyncHandler(() => open(account), 'open')}
                                >
                                    <td className="px-6 py-3">
                                        <div className="flex items-center gap-2 text-sm font-medium text-default">
                                            <Bot className="w-4 h-4 text-muted" />
                                            <span>{account.name}</span>
                                        </div>
                                        {account.description && <div className="text-xs text-muted">{account.description}</div>}
                                    </td>
                                    <td className="px-6 py-3 text-sm text-secondary">{account.permissions.length}</td>
                                    <td className="px-6 py-3 text-sm">{account.is_active ? 'Active' : 'Deactivated'}</td>
                                    <td className="px-6 py-3 text-sm text-muted">{when(account.last_used_at)}</td>
                                </tr>
                            ))
                        )}
                    </tbody>
                </table>
            </div>

            {selected && (
                <div className="bg-surface border border-default rounded-lg p-5 space-y-4">
                    <div className="flex items-center justify-between">
                        <div>
                            <h3 className="text-lg font-semibold text-default">{selected.name}</h3>
                            <p className="text-xs text-muted">
                                Created by {selected.created_by} on {when(selected.created_at)}
                            </p>
                        </div>
                        <div className="flex items-center gap-2">
                            {canManage && (
                                <>
                                    <button
                                        onClick={asyncHandler(() => setActive(selected, !selected.is_active), 'toggle')}
                                        disabled={busy}
                                        className="px-3 py-1.5 border border-strong rounded-md text-sm text-secondary hover:bg-surface-alt disabled:opacity-50"
                                    >
                                        {selected.is_active ? 'Deactivate' : 'Activate'}
                                    </button>
                                    <button
                                        onClick={asyncHandler(() => remove(selected), 'delete')}
                                        title="Delete"
                                        className="text-red-600 hover:text-red-800"
                                    >
                                        <Trash2 className="w-4 h-4" />
                                    </button>
                                </>
                            )}
                            <button onClick={() => { setSelected(null); setIssued(null); }} title="Close" className="text-muted hover:text-default">
                                <X className="w-4 h-4" />
                            </button>
                        </div>
                    </div>

                    <div>
                        <h4 className="text-sm font-medium text-secondary mb-1">Permissions</h4>
                        {canManage ? (
                            <PermissionPicker
                                offered={[...new Set([...grantable, ...selected.permissions])].sort()}
                                chosen={selected.permissions}
                                onChange={(next) => runUserAction(savePermissions(selected, next), 'permissions')}
                            />
                        ) : (
                            <p className="text-sm font-mono text-default">{selected.permissions.join(', ')}</p>
                        )}
                    </div>

                    {issued && (
                        <div role="status" className="p-3 bg-amber-50 dark:bg-amber-900/20 border border-amber-200 dark:border-amber-800 rounded-lg space-y-2">
                            <p className="text-sm font-medium text-amber-800 dark:text-amber-300">
                                Copy the token now: it is not shown again. Send it as <code>Authorization: Bearer &lt;token&gt;</code>.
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
                            <h4 className="text-sm font-medium text-secondary">Tokens</h4>
                            {canManage && selected.is_active && !issuing && (
                                <button
                                    onClick={() => setIssuing(true)}
                                    className="flex items-center gap-1 px-3 py-1.5 text-sm border border-strong rounded-md hover:bg-surface-alt text-secondary"
                                >
                                    <KeyRound className="w-3.5 h-3.5" /> Issue token
                                </button>
                            )}
                        </div>

                        {issuing && (
                            <div className="border border-default rounded-md p-3 mb-3 space-y-3">
                                <input
                                    type="text"
                                    value={tokenDraft.name}
                                    onChange={(e) => setTokenDraft({ ...tokenDraft, name: e.target.value })}
                                    placeholder="What the token is for"
                                    maxLength={100}
                                    className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-default text-sm"
                                />
                                <label className="flex items-center gap-2 text-sm text-secondary">
                                    <span>Expires in (days)</span>
                                    <input
                                        type="number"
                                        aria-label="Expires in (days)"
                                        min={1}
                                        max={MAX_TOKEN_DAYS}
                                        value={tokenDraft.days}
                                        onChange={(e) =>
                                            setTokenDraft({
                                                ...tokenDraft,
                                                days: Math.min(MAX_TOKEN_DAYS, Math.max(1, Number(e.target.value) || 1)),
                                            })
                                        }
                                        className="w-24 px-2 py-1 border border-strong rounded-md bg-surface text-default"
                                    />
                                </label>
                                <label className="flex items-center gap-2 text-sm text-secondary">
                                    <input
                                        type="checkbox"
                                        checked={tokenDraft.narrow}
                                        onChange={(e) => setTokenDraft({ ...tokenDraft, narrow: e.target.checked, permissions: [] })}
                                    />
                                    Fewer permissions than the account
                                </label>
                                {tokenDraft.narrow && (
                                    <PermissionPicker
                                        offered={selected.permissions}
                                        chosen={tokenDraft.permissions}
                                        onChange={(next) => setTokenDraft({ ...tokenDraft, permissions: next })}
                                    />
                                )}
                                <div className="flex gap-2">
                                    <button
                                        onClick={asyncHandler(() => issue(selected), 'issue')}
                                        disabled={busy || !tokenDraft.name.trim() || (tokenDraft.narrow && tokenDraft.permissions.length === 0)}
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

                        {selected.tokens.length === 0 ? (
                            <p className="text-sm text-muted">No tokens.</p>
                        ) : (
                            <div className={TABLE_CONTAINER}>
                            <table className="min-w-full text-sm">
                                <thead className={TABLE_THEAD}>
                                    <tr>
                                        <th className={TABLE_TH}>Name</th>
                                        <th className={TABLE_TH}>Token</th>
                                        <th className={TABLE_TH}>Expires</th>
                                        <th className={TABLE_TH}>Last used</th>
                                        <th className={TABLE_TH}>State</th>
                                        <th className={TABLE_TH} />
                                    </tr>
                                </thead>
                                <tbody className={TABLE_TBODY}>
                                    {selected.tokens.map((token) => (
                                        <tr key={token.id} className={TABLE_ROW_HOVER}>
                                            <td className="px-4 py-1.5 text-default">{token.name}</td>
                                            <td className="px-4 py-1.5 font-mono text-secondary">{`${token.token_prefix}…`}</td>
                                            <td className="px-4 py-1.5 text-secondary">{when(token.expires_at)}</td>
                                            <td className="px-4 py-1.5 text-secondary">
                                                {when(token.last_used_at)}
                                                {token.last_used_ip ? ` (${token.last_used_ip})` : ''}
                                            </td>
                                            <td className="px-4 py-1.5 text-secondary">{token.state}</td>
                                            <td className="px-4 py-1.5 text-right">
                                                {canManage && token.state === 'active' && (
                                                    <button
                                                        onClick={asyncHandler(() => revoke(selected, token.id), 'revoke')}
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
                </div>
            )}

            {creating && (
                <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
                    <div className="bg-surface rounded-lg p-6 w-full max-w-lg space-y-4">
                        <h3 className="text-lg font-semibold">Create service account</h3>
                        <div>
                            <label className="block text-sm font-medium text-secondary mb-1">Name *</label>
                            <input
                                type="text"
                                value={draft.name}
                                onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                                placeholder="ci-deployer"
                                maxLength={100}
                                className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-default"
                            />
                        </div>
                        <div>
                            <label className="block text-sm font-medium text-secondary mb-1">Description</label>
                            <input
                                type="text"
                                value={draft.description}
                                onChange={(e) => setDraft({ ...draft, description: e.target.value })}
                                placeholder="What it automates"
                                className="w-full px-3 py-2 border border-strong rounded-md bg-surface text-default"
                            />
                        </div>
                        <div>
                            <label className="block text-sm font-medium text-secondary mb-1">Permissions *</label>
                            <PermissionPicker
                                offered={grantable}
                                chosen={draft.permissions}
                                onChange={(next) => setDraft({ ...draft, permissions: next })}
                            />
                        </div>
                        {error && <p className="text-sm text-red-700">{error}</p>}
                        <div className="flex justify-end gap-2">
                            <button onClick={() => setCreating(false)} className="px-4 py-2 border border-strong rounded-md text-secondary hover:bg-surface-alt">
                                Close
                            </button>
                            <button
                                onClick={asyncHandler(create, 'create')}
                                disabled={busy || draft.name.trim().length < 3 || draft.permissions.length === 0}
                                className="px-4 py-2 bg-primary-600 text-white rounded-md hover:bg-primary-700 disabled:opacity-50"
                            >
                                Create
                            </button>
                        </div>
                    </div>
                </div>
            )}
        </div>
    );
};

export default ServiceAccounts;
