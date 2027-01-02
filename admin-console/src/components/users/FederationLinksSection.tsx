/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * An end user's federation links: the identity provider subjects the person
 * is. An MCP client's access token from the gateway's OAuth facade for a
 * linked subject is this person's credential. The person links a subject by
 * connecting an OAuth MCP server in the Portal (Enterprise); an
 * administrator links one here, which is the way in on a Community gateway.
 * After every change the caller reads the person again from the server.
 */

import React, { useEffect, useMemo, useState } from 'react';
import { useGateway } from '../../hooks/useGateway';
import { errorKind, errorMessage, getRecord, getString } from '../../lib/narrow';
import type { FederationLink } from './federationLinks';
import { asyncHandler, runBackground } from '../../lib/asyncSafe';
import { RoleButton } from '../common/RoleButton';

interface ProviderOption {
    id: string;
    name: string;
}

function providersOf(idps: unknown): ProviderOption[] {
    const record = typeof idps === 'object' && idps !== null ? (idps as Record<string, unknown>) : {};
    return Object.values(record).flatMap((row): ProviderOption[] => {
        const id = getString(row, 'id');
        return id ? [{ id, name: getString(row, 'name') ?? id }] : [];
    });
}

function madeBy(link: FederationLink): string {
    return link.linkedBy === 'administrator'
        ? `Administrator ${link.linkedByAdmin ?? ''}`.trim()
        : 'The user, in the Portal';
}

const FederationLinksSection: React.FC<{
    userId: number;
    links: FederationLink[];
    /** Read the person again after a change. */
    onChanged: () => Promise<void>;
}> = ({ userId, links, onChanged }) => {
    const { fetchIdPConfigs, gatewayClient } = useGateway();
    const [providers, setProviders] = useState<ProviderOption[]>([]);
    const [adding, setAdding] = useState(false);
    const [providerId, setProviderId] = useState('');
    const [subject, setSubject] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [providersFailure, setProvidersFailure] = useState<string | null>(null);
    // Until the providers' request answers, a link's provider is "loading",
    // never its raw id: the id is shown only once the list is known not to
    // name it (the request failed, or the provider is no longer configured).
    const [providersLoaded, setProvidersLoaded] = useState(false);

    useEffect(() => {
        let live = true;
        runBackground((async () => {
            try {
                const r = await fetchIdPConfigs();
                if (live) {
                    setProviders(providersOf(getRecord(r, 'idps') ?? {}));
                    setProvidersFailure(null);
                    setProvidersLoaded(true);
                }
            } catch (err) {
                // The links are still shown, by provider id, and the section says why.
                console.error('Failed to load the identity providers:', errorKind(err));
                if (live) {
                    setProvidersFailure(errorMessage(err, 'The identity providers could not be listed'));
                    setProvidersLoaded(true);
                }
            }
        })(), 'identity providers');
        return () => { live = false; };
    }, [fetchIdPConfigs]);

    const names = useMemo(() => new Map(providers.map((p) => [p.id, p.name])), [providers]);
    /** The provider's name, its id once the list is known not to name it, or null while loading. */
    const providerLabel = (id: string): string | null => names.get(id) ?? (providersLoaded ? id : null);
    const canLink = providerId !== '' && subject.trim() !== '' && !busy;

    const add = async () => {
        setBusy(true);
        setError(null);
        try {
            await gatewayClient.addEndUserFederationLink(userId, { idp_server_id: providerId, idp_subject: subject });
            setAdding(false);
            setProviderId('');
            setSubject('');
            await onChanged();
        } catch (err) {
            console.error('Failed to link the identity provider subject:', errorKind(err));
            setError(errorMessage(err, 'Failed to link the identity provider subject'));
        } finally {
            setBusy(false);
        }
    };

    const remove = async (linkId: string) => {
        setBusy(true);
        setError(null);
        try {
            await gatewayClient.removeEndUserFederationLink(userId, linkId);
            await onChanged();
        } catch (err) {
            console.error('Failed to remove the federation link:', errorKind(err));
            setError(errorMessage(err, 'Failed to remove the federation link'));
        } finally {
            setBusy(false);
        }
    };

    return (
        <div data-testid="federation-links">
            <div className="flex items-center justify-between mb-2">
                <h4 className="text-md font-semibold text-default">MCP client sign-ins</h4>
                {!adding && (
                    <RoleButton needs="enduser:update"
                        type="button"
                        onClick={() => { setAdding(true); setError(null); }}
                        className="px-3 py-1.5 text-sm border border-strong rounded-md hover:bg-surface-alt"
                    >
                        Add link
                    </RoleButton>
                )}
            </div>
            <p className="text-sm text-secondary mb-3">
                An MCP client signed in to a linked identity provider subject acts as this user.
            </p>
            {links.length === 0 ? (
                <p className="text-sm text-secondary">
                    Not linked. The user links a sign-in by connecting an OAuth MCP server in the Portal, or an
                    administrator adds one here.
                </p>
            ) : (
                <ul className="divide-y divide-default border border-default rounded-md">
                    {links.map((link) => (
                        <li key={link.id} data-testid="federation-link-row" className="flex items-start justify-between gap-4 p-3">
                            <dl className="grid grid-cols-2 gap-x-4 gap-y-1 flex-1 text-sm">
                                <dt className="font-medium text-muted">Identity provider</dt>
                                <dd className="text-default">
                                    {providerLabel(link.idpServerId) ?? (
                                        <span className="text-muted" aria-busy="true" data-testid="federation-provider-loading">
                                            Loading…
                                        </span>
                                    )}
                                </dd>
                                <dt className="font-medium text-muted">Subject</dt>
                                <dd className="text-default break-all">{link.idpSubject}</dd>
                                <dt className="font-medium text-muted">Linked by</dt>
                                <dd className="text-default">{madeBy(link)}</dd>
                                {link.linkedAt && (
                                    <>
                                        <dt className="font-medium text-muted">Linked</dt>
                                        <dd className="text-default">{new Date(link.linkedAt).toLocaleString()}</dd>
                                    </>
                                )}
                            </dl>
                            <RoleButton needs="enduser:update"
                                type="button"
                                onClick={asyncHandler(() => remove(link.id), 'click')}
                                disabled={busy}
                                aria-label={`Remove the link to ${providerLabel(link.idpServerId) ?? 'this identity provider'}`}
                                className="px-3 py-1.5 text-sm text-red-600 border border-strong rounded-md hover:bg-surface-alt disabled:opacity-50"
                            >
                                Remove
                            </RoleButton>
                        </li>
                    ))}
                </ul>
            )}
            {adding && (
                <form
                    className="mt-3 grid gap-3 sm:grid-cols-[1fr_1fr_auto] items-end"
                    onSubmit={(e) => { e.preventDefault(); if (canLink) runBackground(add(), 'link'); }}
                >
                    <label className="text-sm text-muted flex flex-col gap-1">
                        Identity provider
                        <select
                            value={providerId}
                            onChange={(e) => setProviderId(e.target.value)}
                            className="px-2 py-1.5 border border-strong rounded-md bg-surface text-default"
                        >
                            <option value="">Choose…</option>
                            {providers.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                        </select>
                    </label>
                    <label className="text-sm text-muted flex flex-col gap-1">
                        Subject
                        <input
                            value={subject}
                            onChange={(e) => setSubject(e.target.value)}
                            maxLength={500}
                            placeholder="The sub the provider issues for this user"
                            className="px-2 py-1.5 border border-strong rounded-md bg-surface text-default"
                        />
                    </label>
                    <div className="flex gap-2">
                        <button
                            type="submit"
                            disabled={!canLink}
                            className="px-3 py-1.5 text-sm text-white bg-primary rounded-md disabled:opacity-50"
                        >
                            {busy ? 'Linking…' : 'Link'}
                        </button>
                        <button
                            type="button"
                            onClick={() => { setAdding(false); setError(null); }}
                            className="px-3 py-1.5 text-sm border border-strong rounded-md hover:bg-surface-alt"
                        >
                            Cancel
                        </button>
                    </div>
                </form>
            )}
            {providersFailure && <p className="text-xs text-muted mt-2" data-testid="federation-providers-failure">Links are shown by provider id: {providersFailure}.</p>}
            {error && <p role="alert" className="text-sm text-red-600 mt-2">{error}</p>}
        </div>
    );
};

export default FederationLinksSection;
