/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings → Keys: the installation keyring.
 *
 * Shows the key backends that wrap the keyring's roots (which one new
 * versions go under, how each keeps its key, and its last health check),
 * every key version (its state now, which one seals, when a staged version
 * activates and when a replaced one may be retired) and the re-encryption
 * job's last pass over each sealed column: what is left under each key id.
 * With `keyring:manage` it runs the rotation: stage a new version, record
 * its activation once its time has passed, run the re-encryption job now,
 * retire a version nothing is left under, and re-wrap every root under the
 * active backend's current key. Each
 * irreversible step asks for a confirmation that says what it does. The
 * keying version (`keys_asserted_ids`: the asserted run and session ids are
 * keyed by it) is marked; its retirement offers to split those ids, which
 * the Control Plane refuses without `split_asserted_ids`, and the split is
 * asked again in a danger dialog that says the ids change. Below it,
 * the Control Plane's token issuers and their signing keys
 * (`IssuerKeysSection`). The
 * Control Plane checks every rule again and records each step in the admin
 * audit log; the page shows its refusal as it is.
 */

import React, { useCallback, useId, useMemo, useState } from 'react';
import { AlertCircle, KeyRound, Loader2, RefreshCw, ShieldAlert } from 'lucide-react';

import { useAuth } from '../../hooks/useAuth';
import { useRead } from '../../hooks/useRead';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';
import { asyncHandler } from '../../lib/asyncSafe';
import { getRecord, getString } from '../../lib/narrow';
import { refusalMessage } from '../../lib/serverRefusal';
import type { KeyringChange, KeyringStatus } from '../../lib/gatewayApi/keyring';
import {
    KEYRING_MANAGE,
    KEYRING_READ,
    KEY_MANAGEMENT_URL,
    duration,
    remainingUnder,
    retirable,
} from '../../lib/keyring';
import { useConfirm } from '../common/ConfirmationDialog';
import ReadFailureNotice from '../common/ReadFailureNotice';
import IssuerKeysSection from './IssuerKeysSection';

const STATE_BADGE: Record<string, string> = {
    staged: 'bg-blue-100 text-blue-800',
    active: 'bg-green-100 text-green-800',
    decrypt_only: 'bg-amber-100 text-amber-800',
    retired: 'bg-surface-raised text-secondary',
};

const at = (epoch: number | null | undefined): string =>
    epoch === null || epoch === undefined || epoch === 0 ? '—' : new Date(epoch * 1000).toLocaleString();

/**
 * The confirmation open on the page. A retirement of the keying version
 * (`keying`) carries the split checkbox (`split`), unticked whenever it opens.
 */
type Confirm =
    | { kind: 'activate' }
    | { kind: 'retire'; kid: string; keying: boolean; split: boolean }
    | { kind: 'rewrap'; backend: string }
    | null;

/** The label of the split checkbox, which the refusal of a plain retirement names. */
const SPLIT_LABEL = 'Split the asserted run and session ids';

/** The notice of a retirement: with a split, which version keys the asserted ids now. */
function retiredNotice(kid: string, change: KeyringChange): string {
    const to = getString(getRecord(change.details, 'split_asserted_ids'), 'to');
    return to ? `${kid} is retired. The asserted run and session ids are keyed by ${to} from now on.` : `${kid} is retired.`;
}

const PROTECTION: Record<string, string> = {
    hsm: 'in a hardware security module',
    software: 'a software key in the provider',
    external: 'in an external key manager',
    process: 'derived from ENCRYPTION_KEY in this process',
    unknown: 'unknown (the backend did not answer)',
};

const KeysSettingsTab: React.FC = () => {
    const { hasPermission } = useAuth();
    if (!hasPermission(KEYRING_READ)) {
        return <p className="text-sm text-secondary">Viewing the keyring needs the permission keyring:read.</p>;
    }
    return <Keyring canManage={hasPermission(KEYRING_MANAGE)} />;
};

const Keyring: React.FC<{ canManage: boolean }> = ({ canManage }) => {
    const { gatewayClient } = useAuth();

    const loader = useCallback((): Promise<KeyringStatus> => gatewayClient.getKeyringStatus(), [gatewayClient]);
    const read = useRead<KeyringStatus>('keyring', 'the keyring', loader);
    const status = read.data;
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [notice, setNotice] = useState<string | null>(null);
    const [delay, setDelay] = useState('300');
    const [confirm, setConfirm] = useState<Confirm>(null);
    const askConfirm = useConfirm();
    const splitHintId = useId();

    /**
     * Run one change. `done` is the notice, or reads it from the answer;
     * `refusedHint` follows the Control Plane's reason when it refuses.
     */
    const run = async <T,>(what: () => Promise<T>, done: string | ((answer: T) => string), refusedHint?: string) => {
        setBusy(true);
        setError(null);
        setNotice(null);
        try {
            const answer = await what();
            setNotice(typeof done === 'string' ? done : done(answer));
            setConfirm(null);
            read.reload();
        } catch (err) {
            setConfirm(null);
            const reason = refusalMessage(err, 'The keyring was not changed');
            setError(refusedHint ? `${reason.replace(/\.$/, '')}. ${refusedHint}` : reason);
        } finally {
            setBusy(false);
        }
    };

    /**
     * Retire the version the confirmation names. With the split ticked, the
     * danger dialog asks again and says what changes; only its confirmation
     * sends `split_asserted_ids`. Without it the plain retirement is sent,
     * and a refusal of the keying version says where the split is.
     */
    const retire = async (kid: string, keying: boolean, split: boolean) => {
        if (keying && split) {
            const ok = await askConfirm({
                variant: 'danger',
                title: SPLIT_LABEL,
                message:
                    `This retires ${kid}, the version the asserted run and session ids (X-Brutor-Run-Id, X-Brutor-Session-Id) are keyed by. ` +
                    'The existing asserted run and session ids change: from now on they are keyed by the next version. ' +
                    'A run already under way is split in two: what a client asserts again under the same run id starts a new run. ' +
                    "A session starts anew too: the session's spend starts again from zero, and its ceilings count from the split.",
                note: 'This cannot be undone: the old run and session ids are never matched again.',
                confirmLabel: 'Retire and split',
            });
            if (!ok) return;
            await run(() => gatewayClient.retireKeyVersion(kid, { split_asserted_ids: true }), (change) => retiredNotice(kid, change));
            return;
        }
        await run(
            () => gatewayClient.retireKeyVersion(kid),
            (change) => retiredNotice(kid, change),
            keying ? `To retire it from here, tick "${SPLIT_LABEL}" and confirm the split.` : undefined,
        );
    };

    const staged = useMemo(() => status?.versions.find((v) => v.recorded_state === 'staged') ?? null, [status]);
    const floor = status?.activation_floor_secs ?? 300;
    const delayValid = /^\d+$/.test(delay) && Number(delay) >= floor;

    return (
        <section className="space-y-6 max-w-5xl" data-testid="keys-settings">
            <header className="space-y-1">
                <h2 className="flex items-center gap-2 text-lg font-semibold text-default">
                    <KeyRound className="w-5 h-5" /> Installation keyring
                </h2>
                <p className="text-sm text-secondary">
                    Every stored secret of the installation is sealed under a key version of this keyring, and the Core
                    Gateway and the Control Plane read the same versions. A rotation stages a new version, which seals
                    from its activation time; the re-encryption job then moves every stored value to it, and the old
                    version is retired once nothing is left under it, no record cites it, and it has decrypted only for
                    {status ? duration(status.retirement_wait_secs) : 'the longest lifetime of what its keys made'} (what
                    its keys made outside the database, an approval binding the longest, has expired by then).{' '}
                    <a href={KEY_MANAGEMENT_URL} target="_blank" rel="noreferrer" className="underline">
                        Key management
                    </a>
                </p>
            </header>

            {error && (
                <div className="flex items-start gap-2 p-3 border border-red-300 rounded-lg text-sm text-red-800" role="alert">
                    <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" /> <span>{error}</span>
                </div>
            )}
            {notice && <p className="text-sm text-green-800" data-testid="keys-notice">{notice}</p>}

            {read.failure && <ReadFailureNotice failure={read.failure} onRetry={read.reload} />}
            {read.loading && !status ? (
                <p className="flex items-center gap-2 text-sm text-secondary"><Loader2 className="w-4 h-4 animate-spin" /> Loading…</p>
            ) : status ? (
                <>
                    <div className="space-y-2" data-testid="keys-backends">
                        <h3 className="text-sm font-semibold text-default">Key backends</h3>
                        <p className="text-sm text-secondary">
                            A key backend wraps the root key of each version. New versions and re-wraps go under the
                            active one ({status.active_backend})
                            {status.require_hsm ? '; a provider key outside a hardware security module is refused' : ''}.
                            A backend that is down stops a rotation, never a request.
                        </p>
                        <div className={TABLE_CONTAINER}>
                        <table className="w-full text-sm">
                            <thead className={TABLE_THEAD}>
                                <tr>
                                    <th className={TABLE_TH}>Backend</th>
                                    <th className={TABLE_TH}>Key</th>
                                    <th className={TABLE_TH}>Key protection</th>
                                    <th className={TABLE_TH}>Health</th>
                                    <th className={TABLE_TH}>Checked</th>
                                </tr>
                            </thead>
                            <tbody className={TABLE_TBODY}>
                                {status.backends.map((b) => (
                                    <tr key={b.backend} className="border-t border-default" data-testid={`backend-${b.backend}`}>
                                        <td className="p-2">
                                            {b.backend}
                                            {b.active && <span className="ml-2 px-2 py-0.5 rounded text-xs bg-green-100 text-green-800">active</span>}
                                        </td>
                                        <td className="p-2 font-mono break-all">{b.key_ref ?? '—'}</td>
                                        <td className="p-2">{PROTECTION[b.protection] ?? b.protection}</td>
                                        <td className="p-2">
                                            <span className={`px-2 py-0.5 rounded text-xs ${b.healthy ? 'bg-green-100 text-green-800' : 'bg-red-100 text-red-800'}`}>
                                                {b.healthy ? 'healthy' : 'unhealthy'}
                                            </span>{' '}
                                            <span className="text-xs text-secondary">{b.detail}</span>
                                        </td>
                                        <td className="p-2">{at(b.probed_at)}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                        </div>
                    </div>

                    <p className="text-sm text-default" data-testid="keys-encrypting">
                        Sealing with <code>{status.encrypting_kid}</code>
                        {status.recorded ? '' : ' (the bootstrap version, derived from ENCRYPTION_KEY: this installation has not rotated)'}.
                    </p>
                    <div className={TABLE_CONTAINER}>
                    <table className="w-full text-sm" data-testid="keys-versions">
                        <thead className={TABLE_THEAD}>
                            <tr>
                                <th className={TABLE_TH}>Key id</th>
                                <th className={TABLE_TH}>State</th>
                                <th className={TABLE_TH}>Backend</th>
                                <th className={TABLE_TH}>Created</th>
                                <th className={TABLE_TH}>Activates</th>
                                <th className={TABLE_TH}>Retirable from</th>
                                <th className={TABLE_TH}>Values left</th>
                                <th className={TABLE_TH} />
                            </tr>
                        </thead>
                        <tbody className={TABLE_TBODY}>
                            {status.versions.map((v) => (
                                <tr key={v.kid} className="border-t border-default" data-testid={`key-${v.kid}`}>
                                    <td className="p-2 font-mono">
                                        {v.kid}{v.encrypting ? ' (seals)' : ''}
                                        {v.keys_asserted_ids && (
                                            <span
                                                className="ml-2 px-2 py-0.5 rounded text-xs font-sans bg-blue-100 text-blue-800"
                                                title="The asserted run and session ids are keyed by this version: retiring it splits them"
                                            >
                                                keys asserted ids
                                            </span>
                                        )}
                                    </td>
                                    <td className="p-2">
                                        <span className={`px-2 py-0.5 rounded text-xs ${STATE_BADGE[v.state] ?? ''}`}>{v.state}</span>
                                    </td>
                                    <td className="p-2">{v.origin === 'bootstrap' ? 'bootstrap' : `${v.backend ?? ''} ${v.key_ref}`}</td>
                                    <td className="p-2">{at(v.created_at)}</td>
                                    <td className="p-2">{at(v.activate_at)}</td>
                                    <td className="p-2">{at(v.retirable_at)}</td>
                                    <td className="p-2">{v.encrypting ? '—' : remainingUnder(status, v.kid)}</td>
                                    <td className="p-2 text-right">
                                        {canManage && v.recorded_state === 'decrypt_only' && (
                                            <button
                                                type="button"
                                                disabled={busy || !(status !== null && retirable(status, v))}
                                                title={(status !== null && retirable(status, v)) ? '' : 'Retirable once its time has come and no value is left under it'}
                                                onClick={() => setConfirm({ kind: 'retire', kid: v.kid, keying: v.keys_asserted_ids, split: false })}
                                                className="px-2 py-1 text-xs border border-strong rounded disabled:opacity-50"
                                            >
                                                Retire
                                            </button>
                                        )}
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                    </div>

                    <div className="space-y-2">
                        <h3 className="text-sm font-semibold text-default">Re-encryption</h3>
                        {status.reencryption.length === 0 ? (
                            <p className="text-sm text-secondary">No pass has run yet.</p>
                        ) : (
                            <div className={TABLE_CONTAINER}>
                            <table className="w-full text-xs" data-testid="keys-reencryption">
                                <thead className={TABLE_THEAD}>
                                    <tr>
                                        <th className={TABLE_TH}>Column</th>
                                        <th className={TABLE_TH}>Last pass</th>
                                        <th className={TABLE_TH}>Scanned</th>
                                        <th className={TABLE_TH}>Re-encrypted</th>
                                        <th className={TABLE_TH}>Changed meanwhile</th>
                                        <th className={TABLE_TH}>Did not open</th>
                                        <th className={TABLE_TH}>Left, by key id</th>
                                    </tr>
                                </thead>
                                <tbody className={TABLE_TBODY}>
                                    {status.reencryption.map((p) => (
                                        <tr key={p.store} className="border-t border-default">
                                            <td className="p-2 font-mono">{p.store}</td>
                                            <td className="p-2">{String(p.finished_at)}</td>
                                            <td className="p-2">{p.scanned}</td>
                                            <td className="p-2">{p.rewrapped}</td>
                                            <td className="p-2">{p.conflicts}</td>
                                            <td className={`p-2 ${p.failed > 0 ? 'text-red-800 font-semibold' : ''}`}>{p.failed}</td>
                                            <td className="p-2 font-mono">
                                                {Object.entries(p.remaining).map(([kid, n]) => `${kid}: ${n}`).join(', ') || '—'}
                                            </td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                            </div>
                        )}
                    </div>

                    {canManage && (
                        <div className="space-y-3 border-t border-default pt-4" data-testid="keys-rotation">
                            <h3 className="text-sm font-semibold text-default">Rotate</h3>
                            {staged ? (
                                <p className="text-sm text-secondary">
                                    <code>{staged.kid}</code> is staged and seals from {at(staged.activate_at)}.
                                </p>
                            ) : (
                                <div className="flex items-end gap-2">
                                    <div>
                                        <label htmlFor="keys-delay" className="block text-xs font-medium text-secondary mb-1">
                                            Activation delay (seconds, at least {floor})
                                        </label>
                                        <input
                                            id="keys-delay"
                                            type="number"
                                            min={floor}
                                            value={delay}
                                            onChange={(e) => setDelay(e.target.value)}
                                            className="w-28 px-2 py-1 text-sm border border-strong rounded"
                                        />
                                    </div>
                                    <button
                                        type="button"
                                        disabled={busy || !delayValid}
                                        onClick={asyncHandler(() =>
                                            run(
                                                () => gatewayClient.stageKeyVersion({ activation_delay_secs: Number(delay) }),
                                                'A new key version is staged.',
                                            ),
                                        'stage a key version')}
                                        className="px-3 py-1.5 text-sm rounded bg-primary-600 text-white disabled:opacity-50"
                                    >
                                        Stage a new version
                                    </button>
                                </div>
                            )}
                            <div className="flex gap-2">
                                <button
                                    type="button"
                                    disabled={busy || !staged || (staged.activate_at ?? Infinity) > status.now}
                                    onClick={() => setConfirm({ kind: 'activate' })}
                                    className="px-3 py-1.5 text-sm border border-strong rounded disabled:opacity-50"
                                >
                                    Record the activation
                                </button>
                                <button
                                    type="button"
                                    disabled={busy}
                                    onClick={asyncHandler(() => run(() => gatewayClient.reencryptNow(), 'The re-encryption job ran.'), 're-encrypt now')}
                                    className="flex items-center gap-1 px-3 py-1.5 text-sm border border-strong rounded disabled:opacity-50"
                                >
                                    <RefreshCw className="w-4 h-4" /> Re-encrypt now
                                </button>
                                <button
                                    type="button"
                                    disabled={busy || !status.recorded}
                                    title={status.recorded ? '' : 'Stage a version first: the bootstrap version is derived, not wrapped'}
                                    onClick={() => setConfirm({ kind: 'rewrap', backend: status.active_backend })}
                                    className="px-3 py-1.5 text-sm border border-strong rounded disabled:opacity-50"
                                >
                                    Re-wrap under {status.active_backend}
                                </button>
                            </div>
                        </div>
                    )}

                    {confirm && (
                        <div className="flex items-start gap-2 p-3 border border-amber-300 rounded-lg bg-surface-alt text-sm text-amber-900" role="dialog" data-testid="keys-confirm">
                            <ShieldAlert className="w-4 h-4 mt-0.5 shrink-0" />
                            <div className="space-y-2">
                                <p>
                                    {confirm.kind === 'retire'
                                        ? `Retire ${confirm.kid}? It never decrypts again: a value still under it anywhere is lost. ${
                                              confirm.kid.startsWith('boot-')
                                                  ? 'Its key is derived from ENCRYPTION_KEY, not stored: a backup made under it still opens with that ENCRYPTION_KEY until you change it.'
                                                  : 'Its key is erased from the key table; a backup taken before the retirement still opens with the key that wrapped it (ENCRYPTION_KEY, or the key backend\'s key) until that key is changed or destroyed.'
                                          } This cannot be undone.${
                                              confirm.keying
                                                  ? ' It keys the asserted run and session ids (X-Brutor-Run-Id, X-Brutor-Session-Id): the Control Plane retires it only with the split below.'
                                                  : ''
                                          }`
                                        : confirm.kind === 'rewrap'
                                          ? `Re-wrap the root of every version that is not retired under the current key of ${confirm.backend}? Each root is unwrapped by the backend that wrapped it and wrapped again; no stored value changes. Do it after a rotation of the wrapping key in its provider, or to move the keyring to another backend. Keep the old key until the re-wrap is done.`
                                          : 'Record the activation? The staged version becomes the active one, and the one it replaces decrypts only until it is retired.'}
                                </p>
                                {confirm.kind === 'retire' && confirm.keying && (
                                    <div className="space-y-1">
                                        <label className="flex items-center gap-2 font-medium">
                                            <input
                                                type="checkbox"
                                                checked={confirm.split}
                                                aria-describedby={splitHintId}
                                                onChange={(e) => setConfirm({ ...confirm, split: e.target.checked })}
                                            />
                                            {SPLIT_LABEL}
                                        </label>
                                        <p id={splitHintId} className="text-xs">
                                            Every run and session a client asserts again then starts anew under the next
                                            version's key, its spend and ceilings with it. You are asked again before
                                            anything is sent.
                                        </p>
                                    </div>
                                )}
                                <div className="flex gap-2">
                                    <button
                                        type="button"
                                        disabled={busy}
                                        onClick={asyncHandler(() =>
                                            confirm.kind === 'retire'
                                                ? retire(confirm.kid, confirm.keying, confirm.split)
                                                : confirm.kind === 'rewrap'
                                                  ? run(() => gatewayClient.rewrapRoots({ backend: confirm.backend }), `Every root is wrapped under ${confirm.backend}.`)
                                                  : run(() => gatewayClient.activateKeyVersion(), 'The activation is recorded.'),
                                        'change the keyring')}
                                        className="px-3 py-1 text-sm rounded bg-amber-700 text-white disabled:opacity-50"
                                    >
                                        {confirm.kind === 'retire' ? 'Retire' : confirm.kind === 'rewrap' ? 'Re-wrap' : 'Record'}
                                    </button>
                                    <button type="button" onClick={() => setConfirm(null)} className="px-3 py-1 text-sm border border-strong rounded">
                                        Cancel
                                    </button>
                                </div>
                            </div>
                        </div>
                    )}
                </>
            ) : null}

            <IssuerKeysSection canManage={canManage} />
        </section>
    );
};

export default KeysSettingsTab;
