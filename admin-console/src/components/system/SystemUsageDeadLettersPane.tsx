/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, CheckCircle2, Lock, RefreshCw, RotateCcw } from 'lucide-react';

import { useAuth } from '../../hooks/useAuth';
import { useGateway } from '../../hooks/useGateway';
import { useInstallationOperator } from './useInstallationOperator';
import { PERM_OPERATE } from './systemPermissions';
import { TABLE_TH_TYPE, TABLE_THEAD, TABLE_TBODY } from '../ui/tableStyles';
import { Pagination } from '../ui/Pagination';
import type {
    UsageDeadLetterDetail,
    UsageDeadLetterListResponse,
    UsageDeadLetterReinsertResponse,
    UsageDeadLetterStatus,
    UsageDeadLetterSummary,
} from '../../lib/systemOpsTypes';
import { errorMessage } from '../../lib/narrow';
import { asyncHandler } from '../../lib/asyncSafe';

/**
 * SystemUsageDeadLettersPane.
 *
 * Usage records the database kept refusing. The Core Gateway retries a
 * refused usage record with a growing interval; one still refused after its
 * last try is set aside in `usage_log_dead_letters`, outside the usage
 * ledger, and raised in the tenant's Inbox. Here an operator lists them,
 * reads the record and the database's refusal, corrects what is wrong and
 * re-inserts it.
 *
 * A re-insert is idempotent (a record already in the ledger, or a dead
 * letter already resolved, inserts nothing) and every attempt is in the
 * System audit with its reason. Re-inserting needs `system:operate`; records
 * of no known tenant are the installation operator's.
 */

const NEEDS_PERMISSION = 'Requires the system:operate permission';

const OUTCOME_TEXT: Record<UsageDeadLetterReinsertResponse['outcome'], string> = {
    reinserted: 'Re-inserted: the record is in the usage ledger.',
    already_in_ledger: 'The usage ledger already held this request; nothing was inserted. Resolved.',
    already_resolved: 'This record was already resolved; nothing was inserted.',
    refused: 'The database refused the record again. It stays open.',
};

function when(iso: string | null): string {
    return iso ? new Date(iso).toLocaleString() : '—';
}

function parseCorrections(text: string): Record<string, unknown> | string {
    const trimmed = text.trim();
    if (!trimmed) return {};
    try {
        const parsed: unknown = JSON.parse(trimmed);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
            return parsed as Record<string, unknown>;
        }
        return 'Corrections are a JSON object of usage record columns, e.g. {"resource_id": "gpt-4o"}.';
    } catch (e) {
        return `Corrections are not valid JSON: ${errorMessage(e)}`;
    }
}

/** One page of the list; the route's own default (`limit` 50, at most 500). */
const PAGE_SIZE = 50;

const SystemUsageDeadLettersPane: React.FC = () => {
    const { hasPermission } = useAuth();
    const { gatewayClient } = useGateway();
    const canOperate = hasPermission(PERM_OPERATE);
    const isInstallationOperator = useInstallationOperator();

    const [status, setStatusState] = useState<UsageDeadLetterStatus>('open');
    const [unattributed, setUnattributedState] = useState(false);
    // A filter change starts again at the first page.
    const [offset, setOffset] = useState(0);
    const setStatus = (next: UsageDeadLetterStatus) => { setStatusState(next); setOffset(0); };
    const setUnattributed = (next: boolean) => { setUnattributedState(next); setOffset(0); };
    const [items, setItems] = useState<UsageDeadLetterSummary[]>([]);
    const [total, setTotal] = useState(0);
    const [openCount, setOpenCount] = useState(0);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);

    const [selected, setSelected] = useState<UsageDeadLetterDetail | null>(null);
    const [detailError, setDetailError] = useState<string | null>(null);
    const [corrections, setCorrections] = useState('');
    const [reason, setReason] = useState('');
    const [submitting, setSubmitting] = useState(false);
    const [result, setResult] = useState<UsageDeadLetterReinsertResponse | null>(null);
    const [formError, setFormError] = useState<string | null>(null);

    const load = useCallback(
        () => gatewayClient.listUsageDeadLetters({ status, unattributed, limit: PAGE_SIZE, offset }),
        [gatewayClient, status, unattributed, offset],
    );
    const showList = (resp: UsageDeadLetterListResponse) => {
        // A page left empty (its rows re-inserted out of an "open" list)
        // steps back to the last page that has rows.
        if (resp.items.length === 0 && offset > 0) {
            setOffset(Math.max(0, Math.ceil(resp.total / PAGE_SIZE) - 1) * PAGE_SIZE);
        }
        setItems(resp.items);
        setTotal(resp.total);
        setOpenCount(resp.open);
        setError(null);
        setLoading(false);
    };
    const showListError = (e: unknown) => {
        setError(errorMessage(e) || String(e));
        setLoading(false);
    };
    const fetchList = async () => {
        try {
            showList(await load());
        } catch (e) {
            showListError(e);
        }
    };

    // Loaded again whenever a filter changes; an answer for filters since
    // changed is dropped.
    useEffect(() => {
        let current = true;
        load().then(
            resp => { if (current) showList(resp); },
            (e: unknown) => { if (current) showListError(e); },
        );
        return () => { current = false; };
    }, [load]);

    const openDetail = async (id: string) => {
        setResult(null);
        setFormError(null);
        setDetailError(null);
        setCorrections('');
        setReason('');
        try {
            setSelected(await gatewayClient.getUsageDeadLetter(id));
        } catch (e) {
            setSelected(null);
            setDetailError(errorMessage(e) || String(e));
        }
    };

    const submit = async () => {
        if (!selected) return;
        const parsed = parseCorrections(corrections);
        if (typeof parsed === 'string') {
            setFormError(parsed);
            return;
        }
        if (reason.trim().length < 3) {
            setFormError('Say why the record is re-inserted (kept in the System audit).');
            return;
        }
        setSubmitting(true);
        setFormError(null);
        try {
            const resp = await gatewayClient.reinsertUsageDeadLetter(selected.id, {
                reason: reason.trim(),
                corrections: parsed,
            });
            setResult(resp);
            setSelected(resp.dead_letter);
            await fetchList();
        } catch (e) {
            setFormError(errorMessage(e) || String(e));
        } finally {
            setSubmitting(false);
        }
    };

    return (
        <div className="space-y-4 max-w-6xl" data-testid="system-usage-dead-letters">
            <header className="flex items-center justify-between flex-wrap gap-3">
                <div>
                    <h2 className="text-base font-semibold text-default">Usage dead letters</h2>
                    <p className="text-xs text-secondary">
                        Usage records the database kept refusing, set aside outside the usage ledger.{' '}
                        <span data-testid="udl-open-count">{openCount} open</span>.
                    </p>
                </div>
                <div className="flex items-center gap-2">
                    <select
                        data-testid="udl-status"
                        value={status}
                        onChange={e => setStatus(e.target.value as UsageDeadLetterStatus)}
                        className="text-sm border border-default rounded-md px-2 py-1.5 bg-surface"
                    >
                        <option value="open">Open</option>
                        <option value="resolved">Resolved</option>
                        <option value="all">All</option>
                    </select>
                    {isInstallationOperator && (
                        <label className="text-sm text-secondary flex items-center gap-1">
                            <input
                                type="checkbox"
                                data-testid="udl-unattributed"
                                checked={unattributed}
                                onChange={e => setUnattributed(e.target.checked)}
                            />
                            No known tenant
                        </label>
                    )}
                    <button
                        data-testid="udl-refresh"
                        onClick={asyncHandler(fetchList, 'usage-dead-letters refresh')}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-sm rounded-md border border-default hover:bg-surface-muted"
                    >
                        <RefreshCw className="w-4 h-4" />
                        Refresh
                    </button>
                </div>
            </header>

            {error && (
                <div data-testid="udl-error" className="bg-red-50 border border-red-200 text-red-800 p-3 rounded-md text-sm">
                    Couldn't load the usage dead letters: {error}
                </div>
            )}

            <div className="overflow-x-auto border border-default rounded-md">
                <table data-testid="udl-table" className="min-w-full text-sm">
                    <thead className={`${TABLE_THEAD} text-left`}>
                        <tr>
                            <th className={`px-3 py-2 ${TABLE_TH_TYPE}`}>Set aside</th>
                            <th className={`px-3 py-2 ${TABLE_TH_TYPE}`}>Request</th>
                            <th className={`px-3 py-2 ${TABLE_TH_TYPE}`}>Resource</th>
                            <th className={`px-3 py-2 ${TABLE_TH_TYPE}`}>Tries</th>
                            <th className={`px-3 py-2 ${TABLE_TH_TYPE}`}>Refusal</th>
                            <th className={`px-3 py-2 ${TABLE_TH_TYPE}`}>State</th>
                        </tr>
                    </thead>
                    <tbody className={TABLE_TBODY}>
                        {!loading && items.length === 0 && (
                            <tr>
                                <td colSpan={6} data-testid="udl-empty" className="px-3 py-6 text-center text-tertiary italic">
                                    {status === 'open'
                                        ? 'No usage record is waiting: every one the gateway took is in the usage ledger.'
                                        : 'No usage dead letters.'}
                                </td>
                            </tr>
                        )}
                        {items.map(item => (
                            <tr
                                key={item.id}
                                data-testid={`udl-row-${item.id}`}
                                onClick={asyncHandler(() => openDetail(item.id), 'usage-dead-letter open')}
                                className={`cursor-pointer hover:bg-surface-alt ${selected?.id === item.id ? 'bg-surface-alt' : ''}`}
                            >
                                <td className="px-3 py-2 whitespace-nowrap">{when(item.recorded_at)}</td>
                                <td className="px-3 py-2 font-mono text-xs">{item.request_id ?? '—'}</td>
                                <td className="px-3 py-2">
                                    {item.decodes ? `${item.resource_type ?? ''} ${item.model_name ?? item.resource_id ?? ''}` : <em>does not decode</em>}
                                </td>
                                <td className="px-3 py-2">{item.attempts}</td>
                                <td className="px-3 py-2 max-w-xs truncate" title={item.error}>{item.error}</td>
                                <td className="px-3 py-2">
                                    {item.resolution ? (
                                        <span className="text-emerald-700">{item.resolution === 'reinserted' ? 'Re-inserted' : 'Already in ledger'}</span>
                                    ) : (
                                        <span className="text-amber-700">Open</span>
                                    )}
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
            {total > PAGE_SIZE && (
                <Pagination
                    offset={offset}
                    pageSize={PAGE_SIZE}
                    total={total}
                    onChange={setOffset}
                    testIdPrefix="udl-pager"
                    noun="dead letters"
                />
            )}

            {detailError && (
                <div data-testid="udl-detail-error" className="bg-red-50 border border-red-200 text-red-800 p-3 rounded-md text-sm">
                    {detailError}
                </div>
            )}

            {selected && (
                <section data-testid="udl-detail" className="border border-default rounded-md p-4 space-y-3 bg-surface">
                    <div className="flex items-start justify-between gap-4 flex-wrap">
                        <div className="text-sm space-y-1">
                            <div className="font-semibold text-default">{selected.id}</div>
                            <div className="text-secondary">
                                First refused {when(selected.first_failed_at)}, {selected.attempts} tries, set aside {when(selected.recorded_at)}.
                            </div>
                            <div className="text-secondary" data-testid="udl-in-ledger">
                                {selected.in_ledger ? 'The usage ledger holds this request.' : 'The usage ledger does not hold this request.'}
                            </div>
                            {selected.resolution && (
                                <div className="text-emerald-700">
                                    Resolved ({selected.resolution}) by {selected.resolved_by ?? '—'} at {when(selected.resolved_at)}.
                                </div>
                            )}
                        </div>
                    </div>
                    <div>
                        <div className="text-xs font-medium text-muted uppercase mb-1">The database's refusal</div>
                        <pre className="text-xs bg-surface-alt p-2 rounded whitespace-pre-wrap">{selected.last_reinsert_error ?? selected.error}</pre>
                    </div>
                    <div>
                        <div className="text-xs font-medium text-muted uppercase mb-1">The record as the gateway spooled it</div>
                        <pre data-testid="udl-row-json" className="text-xs bg-surface-alt p-2 rounded overflow-x-auto max-h-64">
                            {typeof selected.usage_row === 'string' ? selected.usage_row : JSON.stringify(selected.usage_row, null, 2)}
                        </pre>
                    </div>

                    {result && (
                        <div
                            data-testid="udl-result"
                            className={`flex items-start gap-2 p-3 rounded-md text-sm border ${
                                result.outcome === 'refused'
                                    ? 'bg-red-50 border-red-200 text-red-800'
                                    : 'bg-emerald-50 border-emerald-200 text-emerald-800'
                            }`}
                        >
                            {result.outcome === 'refused' ? <AlertCircle className="w-4 h-4 mt-0.5" /> : <CheckCircle2 className="w-4 h-4 mt-0.5" />}
                            <div>
                                {OUTCOME_TEXT[result.outcome]}
                                {result.error && <div className="font-mono text-xs mt-1">{result.error}</div>}
                            </div>
                        </div>
                    )}

                    {!selected.resolution && (
                        <div className="space-y-2" data-testid="udl-reinsert-form">
                            <label className="block text-sm">
                                <span className="text-secondary">Corrections (JSON object of usage record columns; empty to re-insert as it is)</span>
                                <textarea
                                    data-testid="udl-corrections"
                                    value={corrections}
                                    onChange={e => setCorrections(e.target.value)}
                                    rows={3}
                                    placeholder='{"resource_id": "gpt-4o"}'
                                    className="mt-1 w-full font-mono text-xs border border-default rounded-md p-2 bg-surface"
                                />
                            </label>
                            <label className="block text-sm">
                                <span className="text-secondary">Reason (kept in the System audit)</span>
                                <input
                                    data-testid="udl-reason"
                                    value={reason}
                                    onChange={e => setReason(e.target.value)}
                                    className="mt-1 w-full text-sm border border-default rounded-md p-2 bg-surface"
                                />
                            </label>
                            {formError && (
                                <div data-testid="udl-form-error" className="text-sm text-red-700">{formError}</div>
                            )}
                            <button
                                data-testid="udl-reinsert"
                                disabled={!canOperate || submitting}
                                title={canOperate ? undefined : NEEDS_PERMISSION}
                                onClick={asyncHandler(submit, 'usage-dead-letter reinsert')}
                                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-sm rounded-md bg-primary-600 text-white disabled:opacity-50"
                            >
                                {canOperate ? <RotateCcw className="w-4 h-4" /> : <Lock className="w-4 h-4" />}
                                {submitting ? 'Re-inserting…' : 'Re-insert into the usage ledger'}
                            </button>
                        </div>
                    )}
                </section>
            )}
        </div>
    );
};

export default SystemUsageDeadLettersPane;
