/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Exchange rates: what a price declared in another currency is converted at.
 *
 * Every price is charged in US dollars. A table declared in another
 * currency is converted when it is saved, at the rate in effect for that
 * currency, and converted again, in one step, whenever a new rate is set.
 * This page lists the rate in effect per currency with every rate set before
 * it, and sets a new one: what it converts again is said before saving, and
 * a rate that would break a table's prices is refused where its currency is
 * listed, naming the table and the field. No rate is fetched from outside:
 * a rate is what an administrator set. Seeing the page needs
 * `currency_rate:read`; setting a rate needs `currency_rate:manage`.
 */

import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { AlertCircle, ArrowLeftRight, ChevronDown, ChevronRight } from 'lucide-react';

import { useAuth } from '../../hooks/useAuth';
import { useGateway } from '../../hooks/useGateway';
import { useRead } from '../../hooks/useRead';
import {
    PERM_CURRENCY_RATE_MANAGE,
    PERM_CURRENCY_RATE_READ,
    TABLE_KIND_LABEL,
    dryRunText,
    parseRateText,
    priceChanges,
    rateChangeText,
    rateRefusalOf,
    tablesIn,
    type CurrencyRateItem,
    type CurrencyRateSetResponse,
    type CurrencyRatesResponse,
    type RateDryRunResponse,
    type RateDryRunTable,
    type RateRefusal,
} from '../../lib/currencyRates';
import { CHARGE_CURRENCY } from '../../lib/declaredPrices';
import { refusalMessage } from '../../lib/serverRefusal';
import { TABLE_TH_TYPE, TABLE_THEAD } from '../ui/tableStyles';
import { asyncHandler, runBackground } from '../../lib/asyncSafe';

const INPUT =
    'px-2.5 py-1.5 text-sm bg-surface border border-default rounded-lg focus:outline-none focus:ring-2 focus:ring-primary-500';

const tablesText = (n: number): string => `${n} price table${n === 1 ? '' : 's'}`;

/** How long a rate stays typed before the Control Plane is asked what it would do. */
const PREVIEW_DELAY_MS = 300;
/** The prices of one table shown before "and N more". */
const CHANGES_SHOWN = 4;

/** What the Control Plane's dry run said of one price table: the prices it moves, or why it would refuse. */
const DryRunTableLine: React.FC<{ table: RateDryRunTable }> = ({ table }) => {
    const changes = priceChanges(table.before, table.after);
    return (
        <li data-testid={`rate-impact-table-${table.id}`} className="mt-1">
            {TABLE_KIND_LABEL[table.kind] ?? table.kind} <span className="font-medium text-default">{table.name ?? table.id}</span>:{' '}
            {table.status === 'refused' ? (
                <span className="text-red-700">
                    would be refused
                    {table.refusal?.field && (
                        <>
                            , field <span className="font-mono">{table.refusal.field}</span>
                        </>
                    )}
                    {table.refusal?.message && <>. {table.refusal.message}</>}
                </span>
            ) : changes.length === 0 ? (
                <span>no price changes</span>
            ) : (
                <>
                    {changes.slice(0, CHANGES_SHOWN).map((c, i) => (
                        <span key={c.path}>
                            {i > 0 && '; '}
                            <span className="font-mono">{c.path}</span> {c.before ?? 'none'} → {c.after ?? 'none'}
                        </span>
                    ))}
                    {changes.length > CHANGES_SHOWN && <> and {changes.length - CHANGES_SHOWN} more</>}
                    {' '}USD
                </>
            )}
        </li>
    );
};

/** A rate refused at its currency's row: the sentence, then the table and field it would break. */
const RefusalAlert: React.FC<{ refusal: RateRefusal; currency: string }> = ({ refusal, currency }) => (
    <div
        role="alert"
        data-testid={`rate-refusal-${currency}`}
        className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-md p-2 flex gap-2"
    >
        <AlertCircle className="w-4 h-4 mt-0.5 flex-shrink-0" />
        <div>
            <div>{refusal.message}</div>
            {refusal.table && (
                <div className="text-xs mt-1">
                    {TABLE_KIND_LABEL[refusal.table.kind] ?? refusal.table.kind}{' '}
                    <span className="font-medium">{refusal.table.name ?? refusal.table.id}</span>
                    {refusal.field && (
                        <>
                            , field <span className="font-mono">{refusal.field}</span>
                        </>
                    )}
                    . Nothing was changed.
                </div>
            )}
        </div>
    </div>
);

const HistoryTable: React.FC<{ currency: string }> = ({ currency }) => {
    const { gatewayClient } = useGateway();
    const [rates, setRates] = useState<CurrencyRateItem[] | null>(null);
    const [problem, setProblem] = useState<string | null>(null);

    useEffect(() => {
        let live = true;
        runBackground(
            (async () => {
                try {
                    const answer = await gatewayClient.getCurrencyRateHistory(currency);
                    if (live) setRates(answer.rates);
                } catch (error: unknown) {
                    if (live) setProblem(refusalMessage(error, 'The history could not be read'));
                }
            })(),
            'exchange rate history',
        );
        return () => {
            live = false;
        };
    }, [gatewayClient, currency]);

    if (problem) return <p role="alert" className="text-sm text-red-700">{problem}</p>;
    if (!rates) return <p className="text-sm text-muted">Loading the history…</p>;
    return (
        <table data-testid={`rate-history-${currency}`} className="w-full text-sm">
            <thead className={TABLE_THEAD}>
                <tr>
                    <th className={`${TABLE_TH_TYPE} text-left px-3 py-2`}>1 {currency} in USD</th>
                    <th className={`${TABLE_TH_TYPE} text-left px-3 py-2`}>Effective from</th>
                    <th className={`${TABLE_TH_TYPE} text-left px-3 py-2`}>Set by</th>
                    <th className={`${TABLE_TH_TYPE} text-left px-3 py-2`}>Source</th>
                </tr>
            </thead>
            <tbody>
                {rates.map((r, index) => (
                    <tr key={r.id} className="border-b border-default last:border-b-0">
                        <td className="px-3 py-2 font-mono">
                            {r.usd_per_unit}
                            {index === 0 && <span className="ml-2 text-xs text-muted">in effect</span>}
                        </td>
                        <td className="px-3 py-2">{r.effective_at}</td>
                        <td className="px-3 py-2">{r.created_by}</td>
                        <td className="px-3 py-2 text-secondary">{r.source ?? ''}</td>
                    </tr>
                ))}
            </tbody>
        </table>
    );
};

const ExchangeRatesTab: React.FC = () => {
    const { hasPermission } = useAuth();
    const { gatewayClient } = useGateway();
    const canRead = hasPermission(PERM_CURRENCY_RATE_READ);
    const canManage = hasPermission(PERM_CURRENCY_RATE_MANAGE);

    const [expanded, setExpanded] = useState<string | null>(null);

    const [currency, setCurrency] = useState('');
    const [rateText, setRateText] = useState('');
    const [source, setSource] = useState('');
    const [saving, setSaving] = useState(false);
    const [refusal, setRefusal] = useState<RateRefusal | null>(null);
    const [otherProblem, setOtherProblem] = useState<string | null>(null);
    const [result, setResult] = useState<CurrencyRateSetResponse | null>(null);

    // What the rate typed would do, as the Control Plane works it out (a dry run: nothing is written).
    const typedRate = parseRateText(rateText);
    const previewKey = canManage && currency !== '' && typedRate.ok ? `${currency}:${typedRate.value}` : null;
    const [preview, setPreview] = useState<{ key: string; run: RateDryRunResponse | null; problem: string | null } | null>(null);
    useEffect(() => {
        // Without a rate to preview, `shown` below is null: an answer is only shown for the key it was asked for.
        if (previewKey === null || !typedRate.ok) return undefined;
        let live = true;
        const value = typedRate.value;
        const timer = setTimeout(() => {
            gatewayClient.previewCurrencyRate(currency, { usd_per_unit: value }).then(
                (run) => {
                    if (live) setPreview({ key: previewKey, run, problem: null });
                },
                (error: unknown) => {
                    if (live) setPreview({ key: previewKey, run: null, problem: rateRefusalOf(error)?.message ?? refusalMessage(error, 'The preview could not be made') });
                },
            );
        }, PREVIEW_DELAY_MS);
        return () => {
            live = false;
            clearTimeout(timer);
        };
        // eslint-disable-next-line react-hooks/exhaustive-deps -- the key says which rate; `typedRate` is derived from it
    }, [previewKey, gatewayClient]);
    const shown = preview !== null && preview.key === previewKey ? preview : null;

    const loader = useCallback(async () => {
        if (!canRead) return null;
        const [rates, listed] = await Promise.all([gatewayClient.listCurrencyRates(), gatewayClient.listPriceCurrencies()]);
        return { rates, currencies: listed.currencies };
    }, [canRead, gatewayClient]);
    const read = useRead(`rates:${canRead}`, 'The exchange rates', loader);
    const book: CurrencyRatesResponse | null = read.data?.rates ?? null;
    const listed = read.data?.currencies;
    const readProblem = read.failed ? read.sentence : null;

    const settable = useMemo(() => (listed ?? []).filter((c) => c.code !== CHARGE_CURRENCY), [listed]);
    const current = useMemo(() => new Map((book?.rates ?? []).map((r) => [r.currency, r])), [book]);

    if (!canRead) {
        return (
            <div className="app-column h-full">
                <div className="px-6 pt-6">
                    <h1 className="text-2xl font-bold text-default">Exchange rates</h1>
                    <div data-testid="rates-permission-denied" className="mt-4 max-w-2xl bg-surface rounded-lg border border-default p-6 text-secondary">
                        Seeing exchange rates needs the <span className="font-mono">{PERM_CURRENCY_RATE_READ}</span> permission. Ask an
                        administrator who can change your role.
                    </div>
                </div>
            </div>
        );
    }

    const parsed = typedRate;
    const typed = rateText.trim() !== '';
    const rateProblem = typed && !parsed.ok ? parsed.problem : null;
    const inEffect = current.get(currency)?.usd_per_unit ?? null;
    // A rate the dry run says would be refused is not offered; a preview that failed does not stop the Control Plane deciding.
    const ready = currency !== '' && parsed.ok && !saving && !(shown?.run && !shown.run.would_apply);

    const save = async () => {
        if (!parsed.ok || currency === '') return;
        setSaving(true);
        setRefusal(null);
        setOtherProblem(null);
        setResult(null);
        try {
            const body = source.trim() === '' ? { usd_per_unit: parsed.value } : { usd_per_unit: parsed.value, source: source.trim() };
            const set = await gatewayClient.setCurrencyRate(currency, body);
            setResult(set);
            setRateText('');
            setSource('');
            read.reload();
        } catch (error: unknown) {
            const refused = rateRefusalOf(error);
            if (refused) setRefusal(refused);
            else setOtherProblem(refusalMessage(error, 'The rate could not be set'));
        } finally {
            setSaving(false);
        }
    };

    const refusedCurrency = refusal?.currency ?? currency;
    const refusalAtRow = refusal !== null && current.has(refusedCurrency);

    return (
        <div className="app-column h-full">
            <div className="px-6 pt-6 pb-4">
                <div className="flex items-center space-x-3 mb-2">
                    <ArrowLeftRight className="w-7 h-7 text-primary" />
                    <h1 className="text-2xl font-bold text-default">Exchange rates</h1>
                </div>
                <p className="text-secondary max-w-3xl">
                    Every price is charged in US dollars. A price declared in another currency is converted when it is saved, at the
                    rate in effect for that currency, and converted again whenever a new rate is set. Rates are never fetched from
                    outside: a rate is what you set here, and the ones before it are kept.
                </p>
            </div>

            <div className="scroll-region px-6 pb-6 space-y-6">
                {readProblem && (
                    <p role="alert" className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-md p-2">
                        {readProblem}
                    </p>
                )}

                {book && (
                    <div data-testid="billing-currency" className="text-sm text-secondary">
                        Charged in <span className="font-medium text-default">{book.billing_currency}</span> (rate always 1);{' '}
                        {tablesText(tablesIn(book.in_use, book.billing_currency))} declared in it.
                    </div>
                )}

                {book && book.rates.length === 0 && (
                    <p data-testid="no-rates" className="text-sm text-muted">
                        No exchange rate is set: prices can only be declared in US dollars until one is.
                    </p>
                )}

                {book && book.rates.length > 0 && (
                    <div className="bg-surface rounded-lg border border-default overflow-x-auto">
                        <table className="w-full text-sm">
                            <thead className={TABLE_THEAD}>
                                <tr>
                                    <th className="w-8" />
                                    <th className={`${TABLE_TH_TYPE} text-left px-4 py-2`}>Currency</th>
                                    <th className={`${TABLE_TH_TYPE} text-left px-4 py-2`}>1 unit in USD</th>
                                    <th className={`${TABLE_TH_TYPE} text-left px-4 py-2`}>In effect since</th>
                                    <th className={`${TABLE_TH_TYPE} text-left px-4 py-2`}>Set by</th>
                                    <th className={`${TABLE_TH_TYPE} text-left px-4 py-2`}>Source</th>
                                    <th className={`${TABLE_TH_TYPE} text-left px-4 py-2`}>Declared in it</th>
                                </tr>
                            </thead>
                            {book.rates.map((r) => {
                                const open = expanded === r.currency;
                                return (
                                    <tbody key={r.currency} data-testid={`rate-row-${r.currency}`} className="border-b border-default last:border-b-0">
                                        <tr>
                                            <td className="pl-2">
                                                <button
                                                    type="button"
                                                    aria-label={`History of ${r.currency}`}
                                                    aria-expanded={open}
                                                    onClick={() => setExpanded(open ? null : r.currency)}
                                                    className="p-1 text-muted hover:text-default"
                                                >
                                                    {open ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
                                                </button>
                                            </td>
                                            <td className="px-4 py-2 font-medium">{r.currency}</td>
                                            <td className="px-4 py-2 font-mono">{r.usd_per_unit}</td>
                                            <td className="px-4 py-2">{r.effective_at}</td>
                                            <td className="px-4 py-2">{r.created_by}</td>
                                            <td className="px-4 py-2 text-secondary">{r.source ?? ''}</td>
                                            <td className="px-4 py-2">{tablesText(tablesIn(book.in_use, r.currency))}</td>
                                        </tr>
                                        {refusalAtRow && refusal && refusedCurrency === r.currency && (
                                            <tr>
                                                <td colSpan={7} className="px-4 pb-3">
                                                    <RefusalAlert refusal={refusal} currency={r.currency} />
                                                </td>
                                            </tr>
                                        )}
                                        {open && (
                                            <tr>
                                                <td colSpan={7} className="px-4 pb-3 bg-surface-alt">
                                                    <HistoryTable currency={r.currency} />
                                                </td>
                                            </tr>
                                        )}
                                    </tbody>
                                );
                            })}
                        </table>
                    </div>
                )}

                {!canManage && (
                    <p data-testid="rates-read-only" className="text-sm text-muted">
                        Setting a rate needs the <span className="font-mono">{PERM_CURRENCY_RATE_MANAGE}</span> permission.
                    </p>
                )}

                {canManage && (
                    <form
                        data-testid="set-rate-form"
                        onSubmit={asyncHandler(async (event) => {
                            event.preventDefault();
                            await save();
                        }, 'set exchange rate')}
                        className="bg-surface rounded-lg border border-default p-4 space-y-3 max-w-3xl"
                    >
                        <h2 className="text-lg font-semibold text-default">Set a rate</h2>
                        <p className="text-xs text-muted">
                            The new rate takes effect when it is saved; the ones before it are kept. Price tables declared in the
                            currency are converted again in the same step.
                        </p>
                        <div className="flex flex-wrap items-end gap-3">
                            <div>
                                <label htmlFor="rate-currency" className="block text-xs font-medium text-secondary mb-1">
                                    Currency
                                </label>
                                <select
                                    id="rate-currency"
                                    value={currency}
                                    onChange={(e) => {
                                        setCurrency(e.target.value);
                                        setRefusal(null);
                                        setResult(null);
                                    }}
                                    className={INPUT}
                                >
                                    <option value="">Choose…</option>
                                    {settable.map((c) => (
                                        <option key={c.code} value={c.code}>
                                            {c.code}
                                        </option>
                                    ))}
                                </select>
                            </div>
                            <div>
                                <label htmlFor="rate-value" className="block text-xs font-medium text-secondary mb-1">
                                    Rate: US dollars per 1 {currency || 'unit'}
                                </label>
                                <input
                                    id="rate-value"
                                    type="text"
                                    inputMode="decimal"
                                    value={rateText}
                                    onChange={(e) => {
                                        setRateText(e.target.value);
                                        setRefusal(null);
                                    }}
                                    placeholder="1.0823"
                                    className={`${INPUT} w-40 font-mono`}
                                />
                            </div>
                            <div className="flex-1 min-w-[12rem]">
                                <label htmlFor="rate-source" className="block text-xs font-medium text-secondary mb-1">
                                    Source (optional)
                                </label>
                                <input
                                    id="rate-source"
                                    type="text"
                                    maxLength={500}
                                    value={source}
                                    onChange={(e) => setSource(e.target.value)}
                                    placeholder="e.g. a reference rate and where you read it"
                                    className={`${INPUT} w-full`}
                                />
                            </div>
                        </div>
                        {rateProblem && (
                            <p role="alert" className="text-xs text-red-600">
                                {rateProblem}
                            </p>
                        )}
                        {currency !== '' && parsed.ok && (
                            <div data-testid="rate-impact" className="text-sm text-secondary bg-surface-alt border border-default rounded-md p-2">
                                {shown === null && <>Checking what this rate converts…</>}
                                {shown?.run && dryRunText(shown.run)}
                                {rateChangeText(inEffect, parsed.value) && <> Rate change: {rateChangeText(inEffect, parsed.value)}.</>}
                                {inEffect === null && <> This is the first rate for {currency}.</>}
                                {shown?.problem && (
                                    <p data-testid="rate-impact-problem" className="mt-1 text-amber-800">
                                        What this rate converts could not be previewed: {shown.problem}
                                    </p>
                                )}
                                {shown?.run && shown.run.tables.length > 0 && (
                                    <ul className="mt-1 list-none">
                                        {shown.run.tables.map((t) => (
                                            <DryRunTableLine key={`${t.kind}:${t.id}`} table={t} />
                                        ))}
                                    </ul>
                                )}
                            </div>
                        )}
                        {refusal && !refusalAtRow && refusal.table === null && (
                            <p role="alert" data-testid="set-rate-problem" className="text-sm text-red-700">
                                {refusal.message}
                            </p>
                        )}
                        {refusal && !refusalAtRow && refusal.table !== null && <RefusalAlert refusal={refusal} currency={refusedCurrency} />}
                        {otherProblem && (
                            <p role="alert" data-testid="set-rate-problem" className="text-sm text-red-700">
                                {otherProblem}
                            </p>
                        )}
                        {result && (
                            <div data-testid="rate-set-result" className="text-sm text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-md p-2">
                                1 {result.rate.currency} = {result.rate.usd_per_unit} USD is in effect.{' '}
                                {result.renormalised.length === 0
                                    ? 'No price table was declared in it.'
                                    : `Converted again: ${result.renormalised
                                          .map((t) => `${TABLE_KIND_LABEL[t.kind] ?? t.kind} ${t.name ?? t.id}`)
                                          .join(', ')}.`}
                            </div>
                        )}
                        <button
                            type="submit"
                            disabled={!ready}
                            className="px-4 py-2 text-sm font-medium rounded-lg bg-primary-600 text-white disabled:opacity-50"
                        >
                            {saving ? 'Setting…' : 'Set rate'}
                        </button>
                    </form>
                )}
            </div>
        </div>
    );
};

export default ExchangeRatesTab;
