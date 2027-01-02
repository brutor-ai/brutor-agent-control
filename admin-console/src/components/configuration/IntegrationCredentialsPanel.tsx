/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings → Integrations → Credentials: how partners authenticate to post
 * findings.
 *
 * The methods are offered in this order: workload identity (OIDC: the
 * partner's own short-lived token from a JWT issuer the tenant registered)
 * and mTLS (the partner's X.509-SVID, a SPIFFE identity provider of the
 * tenant), both recommended; then a shared secret, the fallback, a bearer
 * secret of at most 90 days. A secret is shown once, in a dialog, with a
 * copy button: never stored by the console, never in a URL.
 *
 * Per credential: rotate (a shared secret: the next one shown once, the old
 * one valid for the overlap), renew (OIDC and mTLS: the binding reviewed,
 * up to 365 days), suspend (an administrator's suspension, with a reason),
 * reinstate (with a reason), revoke. Each asks for confirmation first, and
 * each is in the admin audit trail (never the secret).
 */

import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AlertCircle, KeyRound, Loader2, Plus, X } from 'lucide-react';

import { addressIs } from '../../app/ownAddress';
import { useAuth } from '../../hooks/useAuth';
import { asyncHandler, runBackground } from '../../lib/asyncSafe';
import { errorMessage } from '../../lib/narrow';
import {
    AUTH_METHODS,
    AUTH_METHOD_LABELS,
    AUTH_METHOD_MEANING,
    CREDENTIAL_STATE_LABELS,
    EXPIRY_CEILING_DAYS,
    INTEGRATION_CREDENTIALS_MANAGE,
    ROTATION_OVERLAP_HOURS,
    EMPTY_DRAFT,
    SUSPENSION_REASON_LABELS,
    clampedExpiry,
    createBody,
    integrationRefusal,
    partnerIdps,
    type AuthMethod,
    type CreateDraft,
    type IntegrationCredential,
    type PartnerIdp,
} from '../../lib/integrations';
import ConfirmationDialog from '../common/ConfirmationDialog';
import SecretShownOnceModal from '../common/SecretShownOnceModal';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';

const when = (iso: string | null): string => (iso ? new Date(iso).toLocaleString() : '—');
const day = (iso: string): string => iso.slice(0, 10);

/** The latest expiry a method allows, as a date input's value. */
const ceilingDate = (method: AuthMethod): string => new Date(Date.now() + EXPIRY_CEILING_DAYS[method] * 86_400_000).toISOString().slice(0, 10);

/** What a credential's binding is: the issuer and subject, the SPIFFE ID, or the secret's prefix. */
function bindingText(c: IntegrationCredential, idps: readonly PartnerIdp[]): string {
    const idpName = (id: string | null) => idps.find((i) => i.id === id)?.name ?? id ?? 'an identity provider';
    if (c.auth_method === 'oidc') return `${idpName(c.oidc_idp_server_id)}, sub ${c.oidc_subject ?? '—'}, aud ${c.oidc_audience ?? '—'}`;
    if (c.auth_method === 'mtls') return `${c.mtls_spiffe_id ?? '—'} (${idpName(c.mtls_idp_server_id)})`;
    return `${c.key_prefix ?? ''}…`;
}

const STATE_STYLE: Record<IntegrationCredential['state'], string> = {
    active: 'bg-green-100 text-green-800',
    expiring: 'bg-amber-100 text-amber-900 font-medium',
    expired: 'bg-surface-raised text-secondary',
    suspended: 'bg-red-100 text-red-800 font-medium',
    revoked: 'bg-surface-raised text-muted',
};

type Dialog =
    | { kind: 'rotate'; credential: IntegrationCredential; overlap: string; expires: string }
    | { kind: 'renew'; credential: IntegrationCredential; expires: string }
    | { kind: 'suspend' | 'reinstate'; credential: IntegrationCredential; reason: string }
    | { kind: 'revoke'; credential: IntegrationCredential };

interface Props {
    /** The credential to open (an Inbox item's action): highlighted and scrolled to. */
    focusCredentialId?: string;
    /** Called after a credential is created (a new source may exist). */
    onCreated?: () => void;
}

const IntegrationCredentialsPanel: React.FC<Props> = ({ focusCredentialId, onCreated }) => {
    const { gatewayClient, hasPermission, user } = useAuth();
    const canManage = hasPermission(INTEGRATION_CREDENTIALS_MANAGE);
    const [credentials, setCredentials] = useState<IntegrationCredential[] | null>(null);
    const [error, setError] = useState<string | null>(null);
    const [idps, setIdps] = useState<PartnerIdp[]>([]);
    const [idpsError, setIdpsError] = useState<string | null>(null);
    const [creating, setCreating] = useState<CreateDraft | null>(null);
    const [createError, setCreateError] = useState<string | null>(null);
    const [busy, setBusy] = useState(false);
    const [dialog, setDialog] = useState<Dialog | null>(null);
    const [dialogError, setDialogError] = useState<string | null>(null);
    const [issued, setIssued] = useState<{ title: string; credential: IntegrationCredential; secret: string } | null>(null);
    const [notice, setNotice] = useState<string | null>(null);
    const focused = useRef<HTMLTableRowElement | null>(null);

    const load = useCallback(
        () =>
            gatewayClient.listIntegrationCredentials().then(
                (list) => {
                    setCredentials(list);
                    setError(null);
                },
                (err: unknown) => setError(errorMessage(err, 'The integration credentials could not be read')),
            ),
        [gatewayClient],
    );

    useEffect(() => {
        runBackground(load(), 'integration credentials');
    }, [load]);

    useEffect(() => {
        if (!canManage) return;
        gatewayClient.fetchIdPConfigs().then(
            (answer) => {
                setIdps(partnerIdps(answer));
                setIdpsError(null);
            },
            (err: unknown) => setIdpsError(errorMessage(err, 'The identity providers could not be read')),
        );
    }, [canManage, gatewayClient]);

    useEffect(() => {
        if (focusCredentialId && credentials && focused.current) focused.current.scrollIntoView?.({ block: 'center' });
    }, [focusCredentialId, credentials]);

    const oidcIdps = useMemo(() => idps.filter((i) => i.method === 'oidc'), [idps]);
    const spiffeIdps = useMemo(() => idps.filter((i) => i.method === 'mtls'), [idps]);
    // Where the tenant has an address of its own, a partner's token is made for this console.
    const atOwnAddress = addressIs() === 'tenant';
    const defaultAudience = atOwnAddress ? window.location.origin : `brutor-integrations:${user?.tenant_id ?? '<tenant>'}`;

    const create = async (draft: CreateDraft) => {
        const { body } = createBody(draft);
        if (!body) return;
        setBusy(true);
        setCreateError(null);
        try {
            const answer = await gatewayClient.createIntegrationCredential(body);
            setCreating(null);
            onCreated?.();
            if (answer.secret) setIssued({ title: 'Integration credential created', credential: answer.credential, secret: answer.secret });
            else setNotice(`Credential '${answer.credential.name}' created: the partner authenticates with ${AUTH_METHOD_LABELS[answer.credential.auth_method]}.`);
            await load();
        } catch (err) {
            setCreateError(integrationRefusal(err)?.text ?? errorMessage(err, 'The credential was not created'));
        } finally {
            setBusy(false);
        }
    };

    const runDialog = async (d: Dialog) => {
        setBusy(true);
        setDialogError(null);
        try {
            const id = d.credential.id;
            if (d.kind === 'rotate') {
                const answer = await gatewayClient.rotateIntegrationCredential(id, {
                    overlap_hours: Number(d.overlap),
                    ...(d.expires ? { expires_at: clampedExpiry('secret', d.expires) } : {}),
                });
                if (answer.secret) setIssued({ title: 'Secret rotated', credential: answer.credential, secret: answer.secret });
            } else if (d.kind === 'renew') {
                const renewed = await gatewayClient.renewIntegrationCredential(id, d.expires ? { expires_at: clampedExpiry(d.credential.auth_method, d.expires) } : {});
                setNotice(`'${renewed.name}' renewed: it expires on ${renewed.expires_at ? day(renewed.expires_at) : 'an unknown date'}.`);
            } else if (d.kind === 'suspend') {
                await gatewayClient.suspendIntegrationCredential(id, d.reason.trim());
                setNotice(`'${d.credential.name}' is suspended: it authenticates nothing until it is reinstated.`);
            } else if (d.kind === 'reinstate') {
                await gatewayClient.reinstateIntegrationCredential(id, d.reason.trim());
                setNotice(`'${d.credential.name}' is reinstated.`);
            } else {
                await gatewayClient.revokeIntegrationCredential(id);
                setNotice(`'${d.credential.name}' is revoked.`);
            }
            setDialog(null);
            await load();
        } catch (err) {
            setDialogError(integrationRefusal(err)?.text ?? errorMessage(err, 'The action failed'));
        } finally {
            setBusy(false);
        }
    };

    const open = (d: Dialog) => {
        setDialog(d);
        setDialogError(null);
        setNotice(null);
    };

    const draftCheck = creating ? createBody(creating) : null;

    return (
        <section className="space-y-3" data-testid="integration-credentials">
            <div className="flex items-start justify-between gap-4">
                <div>
                    <h3 className="text-lg font-semibold text-default">Credentials</h3>
                    <p className="text-sm text-secondary">
                        How each partner authenticates to post findings (<code>POST /v1/integrations/findings</code>). Prefer workload identity
                        or mTLS: nothing long-lived is shared. A shared secret is the fallback, at most {EXPIRY_CEILING_DAYS.secret} days.
                    </p>
                </div>
                {canManage && !creating && (
                    <button
                        type="button"
                        onClick={() => {
                            setCreating({ ...EMPTY_DRAFT });
                            setCreateError(null);
                        }}
                        className="px-3 py-1.5 text-sm bg-primary-600 hover:bg-primary-700 text-white rounded-lg flex items-center gap-1.5 shrink-0"
                    >
                        <Plus className="w-4 h-4" /> New credential
                    </button>
                )}
            </div>

            {error && <p className="text-sm text-red-700">{error}</p>}
            {notice && (
                <p className="text-sm text-green-700" data-testid="integration-notice">
                    {notice}
                </p>
            )}

            {creating && draftCheck && (
                <div className="border border-default rounded-lg p-4 space-y-3 bg-surface" data-testid="integration-create">
                    <div className="flex items-center justify-between">
                        <h4 className="text-sm font-semibold text-default">New integration credential</h4>
                        <button type="button" onClick={() => setCreating(null)} aria-label="Cancel" className="text-muted hover:text-secondary">
                            <X className="w-4 h-4" />
                        </button>
                    </div>
                    {createError && (
                        <p className="text-sm text-red-700 flex items-start gap-1" data-testid="integration-create-error">
                            <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" /> {createError}
                        </p>
                    )}
                    <fieldset className="space-y-2" role="radiogroup" aria-label="Authentication method">
                        <legend className="text-xs font-medium text-secondary">Method</legend>
                        {AUTH_METHODS.map((method) => (
                            <label key={method} className="flex items-start gap-2 text-sm" data-testid={`integration-method-${method}`}>
                                <input
                                    type="radio"
                                    name="integration-method"
                                    className="mt-1"
                                    checked={creating.method === method}
                                    onChange={() => setCreating({ ...creating, method })}
                                />
                                <span>
                                    <span className="text-default font-medium">{AUTH_METHOD_LABELS[method]}</span>{' '}
                                    <span className={`text-xs px-1.5 py-0.5 rounded ${method === 'secret' ? 'bg-amber-100 text-amber-900' : 'bg-green-100 text-green-800'}`}>
                                        {method === 'secret' ? 'fallback' : 'recommended'}
                                    </span>
                                    <span className="block text-xs text-muted">{AUTH_METHOD_MEANING[method]}</span>
                                </span>
                            </label>
                        ))}
                    </fieldset>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-sm">
                        <label className="space-y-1">
                            <span className="block text-xs font-medium text-secondary">Name</span>
                            <input value={creating.name} onChange={(e) => setCreating({ ...creating, name: e.target.value })} maxLength={255} className="w-full px-2 py-1 border border-strong rounded" />
                            {draftCheck.problems.name && creating.name !== '' && <span className="block text-xs text-red-700">{draftCheck.problems.name}</span>}
                        </label>
                        <label className="space-y-1">
                            <span className="block text-xs font-medium text-secondary">Source (the partner)</span>
                            <input
                                value={creating.source_name}
                                onChange={(e) => setCreating({ ...creating, source_name: e.target.value })}
                                placeholder="acme-sec"
                                className="w-full px-2 py-1 border border-strong rounded font-mono"
                            />
                            <span className="block text-xs text-muted">Its items read external:{creating.source_name || '<source>'}. A new source starts at most warning, with no effect on health.</span>
                            {draftCheck.problems.source_name && creating.source_name !== '' && <span className="block text-xs text-red-700">{draftCheck.problems.source_name}</span>}
                        </label>

                        {creating.method === 'oidc' && (
                            <>
                                <label className="space-y-1">
                                    <span className="block text-xs font-medium text-secondary">Token issuer (a JWT workload issuer of this tenant)</span>
                                    <select value={creating.oidc_idp} onChange={(e) => setCreating({ ...creating, oidc_idp: e.target.value })} className="w-full px-2 py-1 border border-strong rounded" aria-label="Token issuer">
                                        <option value="">Choose…</option>
                                        {oidcIdps.map((i) => (
                                            <option key={i.id} value={i.id}>
                                                {i.name}
                                            </option>
                                        ))}
                                    </select>
                                    {oidcIdps.length === 0 && !idpsError && (
                                        <span className="block text-xs text-muted">No JWT workload issuer is registered: register the partner&apos;s issuer under Identity Providers first.</span>
                                    )}
                                </label>
                                <label className="space-y-1">
                                    <span className="block text-xs font-medium text-secondary">Subject (sub) of the partner&apos;s token</span>
                                    <input value={creating.oidc_subject} onChange={(e) => setCreating({ ...creating, oidc_subject: e.target.value })} maxLength={512} className="w-full px-2 py-1 border border-strong rounded font-mono" />
                                </label>
                                <label className="space-y-1 md:col-span-2">
                                    <span className="block text-xs font-medium text-secondary">Audience (aud)</span>
                                    <input
                                        value={creating.oidc_audience}
                                        onChange={(e) => setCreating({ ...creating, oidc_audience: e.target.value })}
                                        placeholder={defaultAudience}
                                        maxLength={255}
                                        className="w-full px-2 py-1 border border-strong rounded font-mono"
                                    />
                                    <span className="block text-xs text-muted">
                                        {atOwnAddress
                                            ? 'What the partner asks its token for. Empty: the address of this console. No other value is accepted, but for an issuer of Microsoft Entra: there it is the Application (client) ID of an application you registered for this partner.'
                                            : `Empty: ${defaultAudience}`}
                                    </span>
                                </label>
                            </>
                        )}

                        {creating.method === 'mtls' && (
                            <>
                                <label className="space-y-1">
                                    <span className="block text-xs font-medium text-secondary">SPIFFE identity provider (the partner&apos;s trust domain)</span>
                                    <select value={creating.mtls_idp} onChange={(e) => setCreating({ ...creating, mtls_idp: e.target.value })} className="w-full px-2 py-1 border border-strong rounded" aria-label="SPIFFE identity provider">
                                        <option value="">Choose…</option>
                                        {spiffeIdps.map((i) => (
                                            <option key={i.id} value={i.id}>
                                                {i.name} ({i.trust_domain})
                                            </option>
                                        ))}
                                    </select>
                                    {spiffeIdps.length === 0 && !idpsError && (
                                        <span className="block text-xs text-muted">No SPIFFE identity provider is registered: register the partner&apos;s trust domain first.</span>
                                    )}
                                </label>
                                <label className="space-y-1">
                                    <span className="block text-xs font-medium text-secondary">SPIFFE ID of the partner</span>
                                    <input
                                        value={creating.mtls_spiffe_id}
                                        onChange={(e) => setCreating({ ...creating, mtls_spiffe_id: e.target.value })}
                                        placeholder={`spiffe://${spiffeIdps.find((i) => i.id === creating.mtls_idp)?.trust_domain ?? 'partner.example'}/findings-poster`}
                                        maxLength={2048}
                                        className="w-full px-2 py-1 border border-strong rounded font-mono"
                                    />
                                </label>
                            </>
                        )}
                        {idpsError && creating.method !== 'secret' && <p className="text-xs text-red-700 md:col-span-2">{idpsError}</p>}

                        <label className="space-y-1">
                            <span className="block text-xs font-medium text-secondary">Expires</span>
                            <input
                                type="date"
                                value={creating.expires}
                                max={ceilingDate(creating.method)}
                                onChange={(e) => setCreating({ ...creating, expires: e.target.value })}
                                className="px-2 py-1 border border-strong rounded"
                                aria-label="Expires"
                            />
                            <span className="block text-xs text-muted">
                                Empty: in {EXPIRY_CEILING_DAYS[creating.method]} days, the most {creating.method === 'secret' ? 'a shared secret' : 'a binding'} may live
                                {creating.method === 'secret' ? '' : ' before it is reviewed (renewed)'}. Reminders at 14 and 3 days.
                            </span>
                            {draftCheck.problems.expires && <span className="block text-xs text-red-700">{draftCheck.problems.expires}</span>}
                        </label>
                    </div>
                    <div className="flex gap-2">
                        <button
                            type="button"
                            disabled={busy || draftCheck.body === null}
                            onClick={asyncHandler(() => create(creating), 'create integration credential')}
                            className="px-3 py-1.5 text-sm bg-primary-600 hover:bg-primary-700 text-white rounded-lg disabled:opacity-50 flex items-center gap-1.5"
                        >
                            {busy && <Loader2 className="w-4 h-4 animate-spin" />}
                            Create credential
                        </button>
                        <button type="button" onClick={() => setCreating(null)} className="px-3 py-1.5 text-sm border border-strong rounded-lg text-secondary">
                            Cancel
                        </button>
                    </div>
                </div>
            )}

            {credentials && credentials.length === 0 && (
                <p className="text-sm text-muted" data-testid="integration-credentials-empty">
                    No integration credential yet.
                </p>
            )}
            {credentials && credentials.length > 0 && (
                <div className={TABLE_CONTAINER}>
                    <table className="w-full text-sm" data-testid="integration-credentials-table">
                        <thead className={TABLE_THEAD}>
                            <tr>
                                <th className={TABLE_TH}>Credential</th>
                                <th className={TABLE_TH}>Method</th>
                                <th className={TABLE_TH}>State</th>
                                <th className={TABLE_TH}>Expires</th>
                                <th className={TABLE_TH}>Last used</th>
                                {canManage && <th className={TABLE_TH}>Actions</th>}
                            </tr>
                        </thead>
                        <tbody className={TABLE_TBODY}>
                            {credentials.map((c) => {
                                const live = c.state !== 'revoked' && c.state !== 'expired';
                                const isFocused = c.id === focusCredentialId;
                                return (
                                    <tr
                                        key={c.id}
                                        ref={isFocused ? focused : undefined}
                                        className={isFocused ? 'bg-primary-pale' : undefined}
                                        data-testid={`integration-credential-${c.id}`}
                                    >
                                        <td className="px-3 py-2 align-top">
                                            <div className="text-default">{c.name}</div>
                                            <div className="text-xs text-muted">
                                                external:{c.source_name} · <span className="font-mono break-all">{bindingText(c, idps)}</span>
                                            </div>
                                        </td>
                                        <td className="px-3 py-2 align-top text-secondary">
                                            {AUTH_METHOD_LABELS[c.auth_method]}
                                            {c.auth_method === 'secret' && <span className="block text-xs text-amber-800">fallback</span>}
                                        </td>
                                        <td className="px-3 py-2 align-top">
                                            <span className={`px-2 py-0.5 rounded text-xs ${STATE_STYLE[c.state]}`} data-testid={`integration-state-${c.id}`}>
                                                {CREDENTIAL_STATE_LABELS[c.state]}
                                            </span>
                                            {c.state === 'suspended' && c.suspended_reason && (
                                                <span className="block text-xs text-muted mt-1">{SUSPENSION_REASON_LABELS[c.suspended_reason] ?? c.suspended_reason}, {when(c.suspended_at)}</span>
                                            )}
                                            {c.previous_key_expires_at && (
                                                <span className="block text-xs text-muted mt-1">previous secret valid until {when(c.previous_key_expires_at)}</span>
                                            )}
                                        </td>
                                        <td className={`px-3 py-2 align-top ${c.state === 'expiring' ? 'text-amber-900 font-medium' : 'text-secondary'}`}>{c.expires_at ? day(c.expires_at) : '—'}</td>
                                        <td className="px-3 py-2 align-top text-secondary">{when(c.last_used_at)}</td>
                                        {canManage && (
                                            <td className="px-3 py-2 align-top">
                                                <div className="flex flex-wrap gap-1">
                                                    {live && c.auth_method === 'secret' && (
                                                        <RowButton label="Rotate" onClick={() => open({ kind: 'rotate', credential: c, overlap: String(ROTATION_OVERLAP_HOURS.default), expires: '' })} />
                                                    )}
                                                    {live && c.auth_method !== 'secret' && <RowButton label="Renew" onClick={() => open({ kind: 'renew', credential: c, expires: '' })} />}
                                                    {live && c.state !== 'suspended' && <RowButton label="Suspend" onClick={() => open({ kind: 'suspend', credential: c, reason: '' })} />}
                                                    {live && c.state === 'suspended' && <RowButton label="Reinstate" onClick={() => open({ kind: 'reinstate', credential: c, reason: '' })} />}
                                                    {live && <RowButton label="Revoke" danger onClick={() => open({ kind: 'revoke', credential: c })} />}
                                                </div>
                                            </td>
                                        )}
                                    </tr>
                                );
                            })}
                        </tbody>
                    </table>
                </div>
            )}

            {dialog && dialog.kind === 'revoke' && (
                <ConfirmationDialog
                    title={`Revoke ${dialog.credential.name}?`}
                    message={`${dialog.credential.source_name} can no longer post findings with it. The credential stays listed as revoked; this cannot be undone.${dialogError ? `\n\n${dialogError}` : ''}`}
                    confirmLabel="Revoke"
                    loading={busy}
                    onConfirm={() => runBackground(runDialog(dialog), 'revoke integration credential')}
                    onCancel={() => setDialog(null)}
                />
            )}
            {dialog && dialog.kind !== 'revoke' && (
                <ActionDialog
                    dialog={dialog}
                    error={dialogError}
                    busy={busy}
                    onChange={setDialog}
                    onCancel={() => setDialog(null)}
                    onConfirm={() => runBackground(runDialog(dialog), `${dialog.kind} integration credential`)}
                />
            )}

            {issued && (
                <SecretShownOnceModal
                    title={issued.title}
                    subtitle={`${issued.credential.name} (external:${issued.credential.source_name})`}
                    label="The shared secret"
                    secret={issued.secret}
                    testId="integration-secret"
                    onClose={() => setIssued(null)}
                >
                    <p className="text-sm text-secondary">
                        The partner sends it as <code>Authorization: Bearer &lt;secret&gt;</code> with <code>X-Tenant-ID</code>. It expires on{' '}
                        {issued.credential.expires_at ? day(issued.credential.expires_at) : 'its expiry'}; prefer workload identity or mTLS where the partner supports it.
                    </p>
                </SecretShownOnceModal>
            )}
        </section>
    );
};

const RowButton: React.FC<{ label: string; onClick: () => void; danger?: boolean }> = ({ label, onClick, danger }) => (
    <button
        type="button"
        onClick={onClick}
        className={`px-2 py-0.5 text-xs border rounded ${danger ? 'border-red-300 text-red-700 hover:bg-red-50' : 'border-strong text-secondary hover:bg-surface-alt'}`}
    >
        {label}
    </button>
);

const DIALOG_TEXT: Record<Exclude<Dialog['kind'], 'revoke'>, { title: string; confirm: string; text: (c: IntegrationCredential) => string }> = {
    rotate: {
        title: 'Rotate the shared secret',
        confirm: 'Rotate',
        text: (c) =>
            `A new secret for ${c.name} is shown once. The current one keeps working for the overlap, so ${c.source_name} can switch; the new one expires in at most ${EXPIRY_CEILING_DAYS.secret} days.`,
    },
    renew: {
        title: 'Renew the binding',
        confirm: 'Renew',
        text: (c) => `Review ${c.name}: its ${c.auth_method === 'oidc' ? 'token issuer and subject' : 'SPIFFE ID'} stay as they are, and its expiry counts again from now (at most ${EXPIRY_CEILING_DAYS[c.auth_method]} days).`,
    },
    suspend: {
        title: 'Suspend the credential',
        confirm: 'Suspend',
        text: (c) => `${c.source_name} can no longer post findings with ${c.name} until an administrator reinstates it. Its binding stays. The reason is recorded in the admin audit trail.`,
    },
    reinstate: {
        title: 'Reinstate the credential',
        confirm: 'Reinstate',
        text: (c) => `${c.name} authenticates again, and the abuse counters of the credential start afresh. The reason is recorded in the admin audit trail.`,
    },
};

const ActionDialog: React.FC<{
    dialog: Exclude<Dialog, { kind: 'revoke' }>;
    error: string | null;
    busy: boolean;
    onChange: (d: Dialog) => void;
    onCancel: () => void;
    onConfirm: () => void;
}> = ({ dialog, error, busy, onChange, onCancel, onConfirm }) => {
    const text = DIALOG_TEXT[dialog.kind];
    const overlap = dialog.kind === 'rotate' ? Number(dialog.overlap) : null;
    const overlapProblem =
        overlap !== null && (!Number.isInteger(overlap) || overlap < ROTATION_OVERLAP_HOURS.min || overlap > ROTATION_OVERLAP_HOURS.max)
            ? `Between ${ROTATION_OVERLAP_HOURS.min} and ${ROTATION_OVERLAP_HOURS.max} hours.`
            : null;
    const reasonMissing = (dialog.kind === 'suspend' || dialog.kind === 'reinstate') && dialog.reason.trim() === '';
    const method = dialog.credential.auth_method;
    return (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-[60]" role="dialog" aria-label={text.title}>
            <div className="bg-surface rounded-lg shadow-xl max-w-lg w-full mx-4 p-6 space-y-4">
                <div className="flex items-center gap-2">
                    <KeyRound className="w-5 h-5 text-primary-600" />
                    <h3 className="text-lg font-semibold text-default">{text.title}</h3>
                </div>
                <p className="text-sm text-secondary">{text.text(dialog.credential)}</p>
                {error && (
                    <p className="text-sm text-red-700" data-testid="integration-dialog-error">
                        {error}
                    </p>
                )}
                {dialog.kind === 'rotate' && (
                    <label className="block space-y-1 text-sm">
                        <span className="block text-xs font-medium text-secondary">Overlap (hours)</span>
                        <input
                            type="number"
                            min={ROTATION_OVERLAP_HOURS.min}
                            max={ROTATION_OVERLAP_HOURS.max}
                            value={dialog.overlap}
                            onChange={(e) => onChange({ ...dialog, overlap: e.target.value })}
                            className="w-32 px-2 py-1 border border-strong rounded"
                            aria-label="Overlap (hours)"
                        />
                        {overlapProblem && <span className="block text-xs text-red-700">{overlapProblem}</span>}
                    </label>
                )}
                {(dialog.kind === 'rotate' || dialog.kind === 'renew') && (
                    <label className="block space-y-1 text-sm">
                        <span className="block text-xs font-medium text-secondary">Expires (optional)</span>
                        <input
                            type="date"
                            value={dialog.expires}
                            max={ceilingDate(dialog.kind === 'rotate' ? 'secret' : method)}
                            onChange={(e) => onChange({ ...dialog, expires: e.target.value })}
                            className="px-2 py-1 border border-strong rounded"
                            aria-label="Expires"
                        />
                        <span className="block text-xs text-muted">Empty: in {EXPIRY_CEILING_DAYS[dialog.kind === 'rotate' ? 'secret' : method]} days.</span>
                    </label>
                )}
                {(dialog.kind === 'suspend' || dialog.kind === 'reinstate') && (
                    <label className="block space-y-1 text-sm">
                        <span className="block text-xs font-medium text-secondary">Reason (required, audited)</span>
                        <textarea
                            value={dialog.reason}
                            onChange={(e) => onChange({ ...dialog, reason: e.target.value })}
                            maxLength={1000}
                            rows={2}
                            className="w-full px-2 py-1 border border-strong rounded"
                            aria-label="Reason"
                        />
                    </label>
                )}
                <div className="flex justify-end gap-2">
                    <button type="button" onClick={onCancel} className="px-4 py-2 border border-strong text-secondary rounded-lg text-sm">
                        Cancel
                    </button>
                    <button
                        type="button"
                        disabled={busy || overlapProblem !== null || reasonMissing}
                        onClick={onConfirm}
                        className={`px-4 py-2 text-white rounded-lg text-sm disabled:opacity-50 flex items-center gap-1.5 ${dialog.kind === 'suspend' ? 'bg-red-600 hover:bg-red-700' : 'bg-primary-600 hover:bg-primary-700'}`}
                    >
                        {busy && <Loader2 className="w-4 h-4 animate-spin" />}
                        {text.confirm}
                    </button>
                </div>
            </div>
        </div>
    );
};

export default IntegrationCredentialsPanel;
