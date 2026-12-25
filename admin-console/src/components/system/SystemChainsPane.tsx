/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useCallback, useEffect, useState } from 'react';
import { ShieldCheck, ShieldAlert, ShieldQuestion, Loader2 } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import InstallationOnlyNotice from './InstallationOnlyNotice';
import { useInstallationOperator } from './useInstallationOperator';
import type { AuditChainReport } from '../../lib/types';
import { displayVerdict, type DisplayVerdict } from './chainVerdict';
import { Pagination } from '../ui/Pagination';

/**
 * Audit hash-chain verification.
 *
 * Every `proxy_logs` row is hash-chained to its predecessor and batches are
 * signed into `audit_chain_checkpoints`. That makes the records tamper-
 * *resistant*; this pane is what makes them tamper-**evident** — without
 * something an operator can run, the property exists but nobody can
 * demonstrate it, which is the half that closes an audit.
 *
 * The check runs in the Rust proxy, because it recomputes the canonical row
 * bytes and a second implementation of that format would drift.
 */

/** How each verdict should read. `verified` is the only one asserting integrity. */
const VERDICTS: Record<
    DisplayVerdict,
    { label: string; tone: string; icon: React.ElementType; blurb: string }
> = {
    verified: {
        label: 'Verified',
        tone: 'text-green-700 bg-green-50 border-green-200',
        icon: ShieldCheck,
        blurb: 'Every hash links, and a checkpoint signed by a trusted key covers them.',
    },
    unattested: {
        label: 'Unattested',
        tone: 'text-yellow-700 bg-yellow-50 border-yellow-200',
        icon: ShieldQuestion,
        blurb:
            'Hashes link, but nothing signed them — so the records are internally ' +
            'consistent and could still have been rewritten wholesale. Configure ' +
            'BRUTOR_AUDIT_SIGNING_KEY on the proxy to close this.',
    },
    pruned: {
        label: 'Pruned by retention',
        tone: 'text-secondary bg-surface border-default',
        icon: ShieldQuestion,
        blurb:
            'Rows are missing, and every missing row was removed by the retention sweep or ' +
            'an erasure, which declared it. The rows that remain still link.',
    },
    interrupted: {
        label: 'Interrupted calls',
        tone: 'text-yellow-700 bg-yellow-50 border-yellow-200',
        icon: ShieldAlert,
        blurb:
            'Some rows record calls that were in flight when a gateway process stopped: the ' +
            'call was admitted and may have reached its upstream, and its outcome was not ' +
            'recorded. Nothing is missing from the chain.',
    },
    unwritten: {
        label: 'Declared unwritten',
        tone: 'text-orange-700 bg-orange-50 border-orange-200',
        icon: ShieldAlert,
        blurb:
            'Rows are missing that the gateway declared it could not write (the database ' +
            'refused them, or they were lost). Nothing was deleted, but this evidence is not ' +
            'in the chain.',
    },
    deleted: {
        label: 'Rows deleted',
        tone: 'text-orange-700 bg-orange-50 border-orange-200',
        icon: ShieldAlert,
        blurb:
            'Sequence numbers are missing that nobody declared: rows that were written are ' +
            'no longer present, and no policy removed them.',
    },
    broken: {
        label: 'Tampered',
        tone: 'text-red-700 bg-red-50 border-red-200',
        icon: ShieldAlert,
        blurb: 'A row no longer hashes to its stored value. Its contents changed after it was written.',
    },
    forged: {
        label: 'Forged attestation',
        tone: 'text-red-800 bg-red-100 border-red-300',
        icon: ShieldAlert,
        blurb:
            'A checkpoint signature is valid but was made with a key this deployment ' +
            'never trusted. Someone produced an attestation we did not authorise.',
    },
    unchained: {
        label: 'Not chained',
        tone: 'text-secondary bg-surface border-default',
        icon: ShieldQuestion,
        blurb:
            'No rows carry chain columns here. Records written before tamper-evidence ' +
            'was enabled cannot be verified — which is not the same as failing.',
    },
};

/**
 * The same table, read as what it is at run time: a newer core can answer a
 * verdict this console was built without.
 */
const KNOWN: Partial<Record<string, (typeof VERDICTS)[DisplayVerdict]>> = VERDICTS;

/** How a verdict this console has no words for reads: as it is, never as nothing. */
const unknownVerdict = (verdict: string) => ({
    label: `Verdict: ${verdict}`,
    tone: 'text-secondary bg-surface border-default',
    icon: ShieldQuestion,
    blurb: 'This console does not know this verdict. Read the verify answer for what it means.',
});

const pairs = (g: Array<[number, number]>) => g.map(([a, b]) => `${a}→${b}`).join(', ');

/** Chains per page; the server pages the list (`limit` + `offset` against `total`). */
const PAGE_SIZE = 50;

/** The chains, for who operates the installation: they hold every tenant's calls. */
const SystemChainsPane: React.FC = () => {
    if (!useInstallationOperator()) {
        return (
            <InstallationOnlyNotice section="system-chains" title="The audit chains belong to the installation">
                A chain holds the calls of every tenant in the order they were made, so listing and verifying chains is
                for the system administrator. Your tenant's own evidence log is below.
            </InstallationOnlyNotice>
        );
    }
    return <AuditChains />;
};

const AuditChains: React.FC = () => {
    const { gatewayClient } = useGateway();

    const [chains, setChains] = useState<string[] | null>(null);
    const [offset, setOffset] = useState(0);
    const [total, setTotal] = useState(0);
    const [listError, setListError] = useState<string | null>(null);
    const [busy, setBusy] = useState<string | null>(null);
    const [reports, setReports] = useState<Record<string, AuditChainReport>>({});
    const [errors, setErrors] = useState<Record<string, string>>({});

    const load = useCallback(async (at: number) => {
        try {
            const res = await gatewayClient.listAuditChains(at, PAGE_SIZE);
            setChains(res.chains);
            setTotal(res.total);
            setListError(null);
        } catch (e) {
            setListError(e instanceof Error ? e.message : String(e));
            setChains([]);
        }
    }, [gatewayClient]);

    useEffect(() => {
        void load(offset);
        // On mount and on a page change, matching the other System panes. The
        // chain list is otherwise refreshed by explicit operator action, and
        // `gatewayClient` identity is not guaranteed stable across renders —
        // depending on it here would re-fetch on every render.
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [offset]);

    const verify = async (chainId: string) => {
        setBusy(chainId);
        setErrors(prev => {
            const next = { ...prev };
            delete next[chainId];
            return next;
        });
        try {
            const report = await gatewayClient.verifyAuditChain(chainId);
            setReports(prev => ({ ...prev, [chainId]: report }));
        } catch (e) {
            // A failure to check is never a clean bill of health, so it is
            // shown as its own state rather than leaving the last verdict up.
            setErrors(prev => ({
                ...prev,
                [chainId]: e instanceof Error ? e.message : String(e),
            }));
            setReports(prev => {
                const next = { ...prev };
                delete next[chainId];
                return next;
            });
        } finally {
            setBusy(null);
        }
    };

    return (
        <div className="space-y-4" data-testid="system-chains-pane">
            <div>
                <h3 className="text-lg font-semibold text-default">Audit Chains</h3>
                <p className="text-sm text-secondary mt-1 max-w-3xl">
                    Each proxy process writes its audit records as a hash chain and signs
                    batches of them. Verifying recomputes every row&apos;s hash, checks it
                    against its predecessor, reports missing sequence numbers, and validates
                    the signatures — so a change to the records after the fact is detectable
                    rather than invisible.
                </p>
            </div>

            {listError && (
                <div className="p-3 rounded border border-red-200 bg-red-50 text-sm text-red-700">
                    Could not list chains: {listError}
                    <div className="text-xs mt-1 text-red-600">
                        This says nothing about the integrity of the records — no check ran.
                    </div>
                </div>
            )}

            {chains === null && (
                <div className="text-sm text-muted flex items-center gap-2">
                    <Loader2 className="w-4 h-4 animate-spin" /> Loading chains…
                </div>
            )}

            {chains?.length === 0 && !listError && (
                <div className="text-sm text-muted">
                    No chained records yet. Chains appear once the proxy has written audit
                    rows; a restart begins a new one, which is expected.
                </div>
            )}

            <div className="space-y-3">
                {chains?.map(chainId => {
                    const report = reports[chainId];
                    const err = errors[chainId];
                    const meta = report
                        ? (KNOWN[displayVerdict(report)] ?? unknownVerdict(report.verdict))
                        : null;
                    const Icon = meta?.icon;

                    return (
                        <div
                            key={chainId}
                            className="border border-default rounded-lg p-3 bg-surface"
                            data-testid={`chain-${chainId}`}
                        >
                            <div className="flex items-center justify-between gap-3">
                                <span className="font-mono text-xs break-all">{chainId}</span>
                                <button
                                    onClick={() => void verify(chainId)}
                                    disabled={busy === chainId}
                                    className="px-3 py-1 text-xs rounded border border-strong hover:bg-surface-alt disabled:opacity-50 shrink-0"
                                >
                                    {busy === chainId ? 'Verifying…' : 'Verify'}
                                </button>
                            </div>

                            {err && (
                                <div className="mt-2 text-xs text-red-700">
                                    Verification could not run: {err}
                                </div>
                            )}

                            {report && meta && (
                                <div className={`mt-2 p-2 rounded border text-xs ${meta.tone}`}>
                                    <div className="flex items-center gap-1.5 font-semibold">
                                        {Icon && <Icon className="w-4 h-4" />}
                                        {meta.label}
                                    </div>
                                    <div className="mt-1">{meta.blurb}</div>

                                    <div className="mt-2 grid grid-cols-2 gap-x-4 gap-y-0.5 font-mono text-[11px]">
                                        <span>rows checked</span>
                                        <span className="text-right">{report.rows_checked}</span>
                                        {report.seq_start !== null && (
                                            <>
                                                <span>sequence</span>
                                                <span className="text-right">
                                                    {report.seq_start}–{report.seq_end}
                                                </span>
                                            </>
                                        )}
                                        <span>checkpoints valid</span>
                                        <span className="text-right">
                                            {report.checkpoints_valid} / {report.checkpoints_checked}
                                        </span>
                                        {report.checkpoints_untrusted > 0 && (
                                            <>
                                                <span className="text-red-800">untrusted keys</span>
                                                <span className="text-right text-red-800">
                                                    {report.checkpoints_untrusted}
                                                </span>
                                            </>
                                        )}
                                        {report.first_bad_seq !== null && (
                                            <>
                                                <span>first bad row</span>
                                                <span className="text-right">
                                                    #{report.first_bad_seq}
                                                </span>
                                            </>
                                        )}
                                        {(report.undeclared_gaps?.length ?? 0) > 0 && (
                                            <>
                                                <span>deleted</span>
                                                <span className="text-right">
                                                    {pairs(report.undeclared_gaps ?? [])}
                                                </span>
                                            </>
                                        )}
                                        {(report.unwritten_gaps?.length ?? 0) > 0 && (
                                            <>
                                                <span>declared unwritten</span>
                                                <span className="text-right">
                                                    {pairs(report.unwritten_gaps ?? [])}
                                                </span>
                                            </>
                                        )}
                                        {(report.pruned_rows ?? 0) > 0 && (
                                            <>
                                                <span>pruned rows</span>
                                                <span className="text-right">{report.pruned_rows}</span>
                                            </>
                                        )}
                                        {(report.interrupted_rows ?? 0) > 0 && (
                                            <>
                                                <span>interrupted calls</span>
                                                <span className="text-right">
                                                    {report.interrupted_rows}
                                                </span>
                                            </>
                                        )}
                                        {report.gaps.length > 0 && (
                                            <>
                                                <span>gaps</span>
                                                <span className="text-right">{pairs(report.gaps)}</span>
                                            </>
                                        )}
                                    </div>

                                    {report.truncated && (
                                        <div className="mt-2 pt-2 border-t border-current/20">
                                            Scan stopped at the row limit — this verdict describes
                                            the range examined, not the whole chain.
                                        </div>
                                    )}
                                </div>
                            )}
                        </div>
                    );
                })}
            </div>

            {chains !== null && total > 0 && (
                <Pagination
                    offset={offset}
                    pageSize={PAGE_SIZE}
                    total={total}
                    onChange={setOffset}
                    testIdPrefix="chains"
                    noun="chains"
                />
            )}
        </div>
    );
};

export default SystemChainsPane;
