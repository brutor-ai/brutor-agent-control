/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Inspect a run handle: paste the handle a caller sent or received, and read
 * what the Control Plane decrypts from it.
 *
 * A run handle is encrypted, so nobody can read one by hand; support reads
 * it here. Each inspection is recorded in the admin audit (who, when, the
 * run and the principal, never the handle itself), and the panel says so
 * before the button is pressed. A handle that does not decrypt shows only
 * which check it failed: nothing of its content is ever shown. An expired
 * handle still reads, because the expired ones are the ones support is asked
 * about.
 */

import { useState } from 'react';
import { ChevronDown, ChevronRight, Loader, Search } from 'lucide-react';

import { asyncHandler } from '../../lib/asyncSafe';
import { refusalMessage } from '../../lib/serverRefusal';
import { RUN_HANDLE_MAX_BYTES, handleFailureText, openerLabel, type HandleInspection } from '../../lib/runContinuity';

/** The permission that inspects a run handle. */
export const RUN_INSPECT_HANDLE = 'run:inspect_handle';

interface RunHandleInspectorProps {
    inspect: (handle: string) => Promise<HandleInspection>;
    /** Open the run the handle names. */
    onOpenRun?: (rootTaskId: string) => void;
}

const byteLength = (text: string): number => new TextEncoder().encode(text).length;

function when(iso: string | null): string {
    if (!iso) return '—';
    const d = new Date(iso);
    return Number.isNaN(d.getTime()) ? iso : `${d.toLocaleString()} (${iso})`;
}

const KEY_STATE_LABELS: Record<string, string> = {
    active: 'active (issues and reads handles)',
    decrypt_only: 'reads handles only (being rotated out)',
    retired: 'retired',
};

export function RunHandleInspector({ inspect, onOpenRun }: RunHandleInspectorProps) {
    const [open, setOpen] = useState(false);
    const [handle, setHandle] = useState('');
    const [busy, setBusy] = useState(false);
    const [error, setError] = useState('');
    const [result, setResult] = useState<HandleInspection | null>(null);

    const trimmed = handle.trim();
    const tooLong = byteLength(trimmed) > RUN_HANDLE_MAX_BYTES;
    const canInspect = trimmed.length > 0 && !tooLong && !busy;

    const submit = async () => {
        if (!canInspect) return;
        setBusy(true);
        setError('');
        setResult(null);
        try {
            setResult(await inspect(trimmed));
        } catch (err: unknown) {
            setError(refusalMessage(err, 'Failed to inspect the run handle'));
        } finally {
            setBusy(false);
        }
    };

    return (
        <section className="mb-4 rounded-lg border border-default bg-surface" data-testid="run-handle-inspector">
            <button
                type="button"
                onClick={() => setOpen((o) => !o)}
                aria-expanded={open}
                className="flex w-full items-center gap-2 px-4 py-2 text-left text-sm font-medium text-default hover:bg-surface-hover"
                data-testid="run-handle-inspector-toggle"
            >
                {open ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
                Inspect a run handle
            </button>
            {open && (
                <div className="space-y-3 border-t border-default px-4 py-3">
                    <p className="text-xs text-secondary">
                        A run handle is encrypted: it cannot be read by hand. Paste one here to see the run and the principal it
                        was issued for. Each inspection is recorded in the admin audit; the handle itself is not stored.
                    </p>
                    <label htmlFor="run-handle-input" className="sr-only">
                        Run handle
                    </label>
                    <textarea
                        id="run-handle-input"
                        value={handle}
                        onChange={(e) => setHandle(e.target.value)}
                        rows={3}
                        spellCheck={false}
                        autoComplete="off"
                        placeholder="brr_v1.…"
                        className="w-full rounded-md border border-strong bg-surface px-3 py-2 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-primary-500"
                        data-testid="run-handle-input"
                    />
                    {tooLong && (
                        <p className="text-xs text-red-700" data-testid="run-handle-too-long">
                            A run handle is at most {RUN_HANDLE_MAX_BYTES} bytes; this text is longer, so it is not one.
                        </p>
                    )}
                    <button
                        type="button"
                        onClick={asyncHandler(submit, 'click')}
                        disabled={!canInspect}
                        className="inline-flex items-center gap-2 rounded-lg border border-strong px-3 py-1.5 text-sm hover:bg-surface-hover disabled:opacity-50"
                        data-testid="run-handle-inspect"
                    >
                        {busy ? <Loader className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
                        Inspect
                    </button>
                    {error && (
                        <p className="text-sm text-red-700" data-testid="run-handle-error">
                            {error}
                        </p>
                    )}
                    {result && !result.valid && (
                        <div className="rounded-md border border-red-200 bg-red-50 p-3 text-sm text-red-800" data-testid="run-handle-invalid">
                            <p className="font-medium">Not a valid run handle for this tenant</p>
                            <p className="mt-1 text-xs">{handleFailureText(result.failedStep)}</p>
                            {result.kid && (
                                <p className="mt-1 text-xs">
                                    Key named: <code className="font-mono">{result.kid}</code>
                                </p>
                            )}
                        </div>
                    )}
                    {result?.valid && (
                        <div className="space-y-2" data-testid="run-handle-valid">
                            <p className="text-sm font-medium text-default">
                                {result.expired ? 'A valid run handle, expired' : 'A valid run handle'}
                            </p>
                            {result.expired && (
                                <p className="text-xs text-amber-700" data-testid="run-handle-expired">
                                    The gateway no longer accepts it: a step that sends it starts a new run.
                                </p>
                            )}
                            <dl className="grid grid-cols-[minmax(140px,1fr)_2fr] gap-x-4 gap-y-1 text-xs">
                                <dt className="text-muted">Run</dt>
                                <dd className="break-all font-mono text-default" data-testid="run-handle-root">
                                    {result.rootTaskId}
                                </dd>
                                <dt className="text-muted">Principal</dt>
                                <dd className="break-all font-mono text-default" data-testid="run-handle-principal">
                                    {result.principalRef ?? '—'}
                                </dd>
                                <dt className="text-muted">AI System</dt>
                                <dd className="break-all font-mono text-default">{result.aiSystemId ?? '—'}</dd>
                                <dt className="text-muted">Delegation depth</dt>
                                <dd className="text-default">{result.delegationDepth ?? '—'}</dd>
                                <dt className="text-muted">Opened by</dt>
                                <dd className="text-default" data-testid="run-handle-opened-by">
                                    {result.openedBy === 'first_call' ? 'its first step' : (openerLabel(result.openedBy) ?? '—')}
                                </dd>
                                <dt className="text-muted">Issued</dt>
                                <dd className="text-default">{when(result.issuedAt)}</dd>
                                <dt className="text-muted">Expires</dt>
                                <dd className="text-default">{when(result.expiresAt)}</dd>
                                <dt className="text-muted">Key</dt>
                                <dd className="text-default">
                                    {result.kid ? <code className="font-mono">{result.kid}</code> : '—'}
                                    {result.keyState && ` · ${KEY_STATE_LABELS[result.keyState] ?? result.keyState}`}
                                </dd>
                            </dl>
                            {onOpenRun && (
                                <button
                                    type="button"
                                    onClick={() => onOpenRun(result.rootTaskId)}
                                    className="rounded-lg border border-strong px-2.5 py-1 text-xs hover:bg-surface-hover"
                                    data-testid="run-handle-open-run"
                                >
                                    Show run details
                                </button>
                            )}
                        </div>
                    )}
                </div>
            )}
        </section>
    );
}

export default RunHandleInspector;
