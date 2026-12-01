/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The fields every declared-price form is made of: the currency a table is
 * declared in, a part's default price, one row's price (the default,
 * unpriced, free or a price, charged on dispatch or only on success), and
 * the note on where the prices come from. Used by an MCP server's Pricing
 * tab, a skill's Price tab and an agent card's Task pricing.
 */

import React from 'react';
import { AlertCircle, X } from 'lucide-react';

import {
    CHARGE_CURRENCY,
    formatChargedUsd,
    formatMoney,
    type DeclaredRate,
    type PricingRefusal,
    type PriceUnit,
} from '../../../lib/declaredPrices';
import { convertToUsd, rateMissingCurrency } from '../../../lib/currencyRates';
import type { PriceChoice, PriceRow } from '../../../lib/priceTableModel';
import { usePriceCurrencies } from '../../../hooks/usePriceCurrencies';
import { useOpenTab } from '../../../context/TabNavigationContext';

/** The tab of the Exchange rates page. */
export const EXCHANGE_RATES_TAB = 'exchange-rates';

/**
 * The US dollar amount of a typed declared amount at the rate in effect,
 * written beside it ("≈ $0.400451"); nothing for US dollars, a currency
 * without a rate, or text that is not an amount.
 */
export const UsdBeside: React.FC<{ amount: string; currency: string; testId: string }> = ({
    amount, currency, testId,
}) => {
    const book = usePriceCurrencies();
    if (currency === CHARGE_CURRENCY) return null;
    const usd = convertToUsd(amount, book.rateOf(currency));
    if (usd === null) return null;
    return (
        <span data-testid={testId} className="text-xs text-muted whitespace-nowrap">
            ≈ {formatChargedUsd(Number(usd))} charged
        </span>
    );
};

/**
 * A price table refused because the tenant has no exchange rate for its
 * currency: says so, and links to the Exchange rates page where there is a
 * link to give. Edits not saved are lost on the way, and the text says so.
 */
export const RateMissingNotice: React.FC<{ currency: string }> = ({ currency }) => {
    const openTab = useOpenTab();
    return (
        <p role="alert" className="text-xs text-red-600 mt-1 flex items-start gap-1">
            <AlertCircle className="w-3.5 h-3.5 mt-px flex-shrink-0" />
            <span>
                This tenant has no exchange rate for {currency}, so the price cannot be saved in it.{' '}
                {openTab ? (
                    <button type="button" onClick={() => openTab(EXCHANGE_RATES_TAB)} className="underline font-medium">
                        Set it on the Exchange rates page
                    </button>
                ) : (
                    <>Set it on the Exchange rates page</>
                )}{' '}
                (edits not saved here are lost on the way).
            </span>
        </p>
    );
};

const INPUT =
    'px-2.5 py-1.5 text-sm bg-surface border border-default rounded-lg focus:outline-none focus:ring-2 focus:ring-primary-500';

/** A problem shown under its field. */
export const FieldProblem: React.FC<{ problem?: string | null; testId?: string }> = ({ problem, testId }) =>
    problem ? (
        <p role="alert" data-testid={testId} className="text-xs text-red-600 mt-1 flex items-start gap-1">
            <AlertCircle className="w-3.5 h-3.5 mt-px flex-shrink-0" />
            <span>{problem}</span>
        </p>
    ) : null;

/**
 * The currency a table is declared in. The list is the currencies a table
 * may be declared in; a stored table's own currency is offered even when
 * the list no longer has it, so the form never shows another one.
 */
export const CurrencyField: React.FC<{
    value: string;
    onChange: (currency: string) => void;
    /** The exchange rate the stored table was converted with, when it was declared in another currency. */
    rate?: DeclaredRate | null;
    /** The currency the stored table was declared in. */
    storedCurrency?: string;
    problem?: string | null;
    /** The save's refusal: one for want of a rate shows the way to the rates page instead of `problem`. */
    refusal?: PricingRefusal | null;
    id: string;
}> = ({ value, onChange, rate, storedCurrency, problem, refusal, id }) => {
    const missing = rateMissingCurrency(refusal ?? null, value);
    const book = usePriceCurrencies();
    const options = book.codes.includes(value) ? book.codes : [value, ...book.codes];
    const isUsd = value === CHARGE_CURRENCY;
    const unrated = !isUsd && book.status === 'ready' && book.rateOf(value) === null;
    return (
        <div>
            <label htmlFor={id} className="block text-xs font-medium text-secondary mb-1">
                Currency
            </label>
            <select id={id} value={value} onChange={(e) => onChange(e.target.value)} className={INPUT}>
                {options.map((code) => (
                    <option key={code} value={code}>
                        {code}
                    </option>
                ))}
            </select>
            <p className="text-xs text-muted mt-1" data-testid={`${id}-note`}>
                {isUsd
                    ? 'The gateway charges declared prices in US dollars.'
                    : unrated && !(rate && storedCurrency === value)
                      ? `This tenant has no exchange rate for ${value} yet: set one on the Exchange rates page before a price can be saved in it.`
                    : rate && storedCurrency === value
                      ? `Converted to US dollars when saved, at 1 ${value} = ${formatMoney(Number(rate.usd_per_unit), CHARGE_CURRENCY)} (the rate in effect since ${rate.effective_at}). The gateway charges the US dollar amount.`
                      : `Converted to US dollars when saved, at the tenant's exchange rate for ${value}. The gateway charges the US dollar amount.`}
            </p>
            {book.status === 'unavailable' && (
                <p className="text-xs text-muted mt-1" data-testid={`${id}-list-note`}>
                    Only US dollars are offered: listing the other currencies needs the currency_rate:read permission.
                </p>
            )}
            {missing ? <RateMissingNotice currency={missing} /> : <FieldProblem problem={problem} />}
        </div>
    );
};

/** A part's default price: what an item without its own entry is charged. Empty for none. */
export const DefaultPriceField: React.FC<{
    id: string;
    label: string;
    value: string;
    onChange: (text: string) => void;
    currency: string;
    unit: PriceUnit;
    problem?: string | null;
}> = ({ id, label, value, onChange, currency, unit, problem }) => {
    return (
    <div>
        <label htmlFor={id} className="block text-xs font-medium text-secondary mb-1">
            {label}
        </label>
        <div className="flex items-center gap-2">
            <input
                id={id}
                type="text"
                inputMode="decimal"
                value={value}
                onChange={(e) => onChange(e.target.value)}
                placeholder="none"
                className={`${INPUT} w-32 font-mono`}
            />
            <span className="text-xs text-muted">
                {currency} per {unit}. Empty: an item without its own price is unpriced. A default is charged on dispatch.
            </span>
            <UsdBeside amount={value} currency={currency} testId={`${id}-usd`} />
        </div>
        <FieldProblem problem={problem} />
    </div>
    );
};

/**
 * One row: its name (fixed for a discovered item, typed for another), its
 * choice, its amount, and whether it is charged only on success.
 */
export const PriceRowField: React.FC<{
    row: PriceRow;
    /** What the name is, for its label ("Tool name", "URI pattern"). */
    nameLabel: string;
    /** The part's default, as its choice reads, or null when the part has none. */
    defaultLabel: string | null;
    currency: string;
    unit: PriceUnit;
    problem?: string | null;
    onChange: (row: PriceRow) => void;
    onRemove?: () => void;
}> =({ row, nameLabel, defaultLabel, currency, unit, problem, onChange, onRemove }) => {
    const shown = row.name;
    const priced = row.choice === 'free' || row.choice === 'price';
    const choices: Array<[PriceChoice, string]> = [
        ['default', defaultLabel ?? 'Unpriced'],
        ...(defaultLabel !== null ? [['unpriced', 'Unpriced'] as [PriceChoice, string]] : []),
        ['free', 'Free'],
        ['price', 'Price'],
    ];
    return (
        <div data-testid={`price-row-${shown}`} className="py-2 border-b border-default last:border-b-0">
            <div className="flex flex-wrap items-center gap-2">
                <div className="flex-1 min-w-[12rem] min-h-0">
                    {row.discovered ? (
                        <span className="text-sm font-mono text-default break-all">{row.name}</span>
                    ) : (
                        <input
                            type="text"
                            aria-label={nameLabel}
                            value={row.name}
                            onChange={(e) => onChange({ ...row, name: e.target.value })}
                            placeholder={nameLabel}
                            className={`${INPUT} w-full font-mono`}
                        />
                    )}
                    {!row.discovered && row.name.trim() !== '' && (
                        <span className="ml-2 text-[10px] px-1.5 py-0.5 rounded-full bg-amber-100 text-amber-700 font-medium">
                            not discovered
                        </span>
                    )}
                </div>
                <select
                    aria-label={`Price of ${shown}`}
                    value={row.choice === 'unpriced' && defaultLabel === null ? 'default' : row.choice}
                    onChange={(e) => onChange({ ...row, choice: e.target.value as PriceChoice })}
                    className={INPUT}
                >
                    {choices.map(([value, label]) => (
                        <option key={value} value={value}>
                            {label}
                        </option>
                    ))}
                </select>
                {row.choice === 'price' && (
                    <span className="flex items-center gap-1">
                        <input
                            type="text"
                            inputMode="decimal"
                            aria-label={`Amount for ${shown}`}
                            value={row.amount}
                            onChange={(e) => onChange({ ...row, amount: e.target.value })}
                            placeholder="0.00"
                            className={`${INPUT} w-28 font-mono`}
                        />
                        <span className="text-xs text-muted whitespace-nowrap">
                            {currency} / {unit}
                        </span>
                        <UsdBeside amount={row.amount} currency={currency} testId={`usd-${shown}`} />
                    </span>
                )}
                <label className={`flex items-center gap-1 text-xs ${priced ? 'text-secondary' : 'text-muted'}`}>
                    <input
                        type="checkbox"
                        checked={priced && row.onSuccess}
                        disabled={!priced}
                        onChange={(e) => onChange({ ...row, onSuccess: e.target.checked })}
                    />
                    Charge only on success
                </label>
                {onRemove && (
                    <button
                        type="button"
                        aria-label={`Remove ${shown}`}
                        onClick={onRemove}
                        className="p-1 text-muted hover:text-red-600"
                    >
                        <X className="w-4 h-4" />
                    </button>
                )}
            </div>
            <FieldProblem problem={problem} />
        </div>
    );
};

/** The operator's note on where the prices come from (an order form, a list price); never shown to agents. */
export const PriceSourceField: React.FC<{
    id: string;
    value: string;
    onChange: (text: string) => void;
    problem?: string | null;
}> = ({ id, value, onChange, problem }) => (
    <div>
        <label htmlFor={id} className="block text-xs font-medium text-secondary mb-1">
            Source of these prices
        </label>
        <input
            id={id}
            type="text"
            value={value}
            maxLength={500}
            onChange={(e) => onChange(e.target.value)}
            placeholder="e.g. Vendor order form FC-2026-114, list price"
            className={`${INPUT} w-full`}
        />
        <p className="text-xs text-muted mt-1">Your note, kept with the prices and in the audit log; never shown to agents.</p>
        <FieldProblem problem={problem} />
    </div>
);
