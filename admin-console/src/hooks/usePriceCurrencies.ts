/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useState } from 'react';

import { reportAsyncError } from '../lib/asyncSafe';
import { CHARGE_CURRENCY } from '../lib/declaredPrices';
import type { CurrencyItem, CurrencyRateItem } from '../lib/currencyRates';
import { useGateway } from './useGateway';

/**
 * The currencies a price may be declared in and the rate in effect for
 * each, as the Control Plane serves them: the one list the price editors
 * offer. US dollars are always there (a rate of 1). When the list cannot be
 * read (the administrator lacks `currency_rate:read`), `unavailable` is true
 * and only US dollars are offered.
 */
export interface PriceCurrencyBook {
    codes: readonly string[];
    status: 'loading' | 'ready' | 'unavailable';
    /** US dollars per unit in effect for `code`: "1" for US dollars, null without a rate. */
    rateOf: (code: string) => string | null;
}

interface Loaded {
    status: 'ready' | 'unavailable';
    codes: readonly string[];
    rates: Readonly<Record<string, string>>;
}

/** What one client last read, shared by every field on the screen, and for how long. */
const CACHE_MS = 30_000;
const cache = new WeakMap<object, { at: number; generation: number; loaded: Promise<Loaded> }>();
let generation = 0;

/** Forget what was read (a test, or after a rate is set). */
export function clearPriceCurrencyCache(): void {
    // A WeakMap cannot be cleared: an entry of an earlier generation is not used.
    generation += 1;
}

type Client = ReturnType<typeof useGateway>['gatewayClient'];

function load(client: Client): Promise<Loaded> {
    const held = cache.get(client);
    if (held && Date.now() - held.at < CACHE_MS && held.generation === generation) return held.loaded;
    const loaded = (async (): Promise<Loaded> => {
        try {
            const listed = await client.listPriceCurrencies();
            const codes = listed.currencies.map((c: CurrencyItem) => c.code);
            let rates: Record<string, string> = {};
            try {
                const answer = await client.listCurrencyRates();
                rates = Object.fromEntries(answer.rates.map((r: CurrencyRateItem) => [r.currency, r.usd_per_unit]));
            } catch (error: unknown) {
                // Without the rates the amounts are shown without their US dollar figure.
                reportAsyncError(error, 'exchange rates of the price fields');
            }
            return { status: 'ready', codes: codes.includes(CHARGE_CURRENCY) ? codes : [CHARGE_CURRENCY, ...codes], rates };
        } catch (error: unknown) {
            reportAsyncError(error, 'currencies of the price fields');
            return { status: 'unavailable', codes: [CHARGE_CURRENCY], rates: {} };
        }
    })();
    cache.set(client, { at: Date.now(), generation, loaded });
    return loaded;
}

export function usePriceCurrencies(): PriceCurrencyBook {
    const { gatewayClient } = useGateway();
    const [state, setState] = useState<{ status: PriceCurrencyBook['status'] } & Omit<Loaded, 'status'>>({
        status: 'loading', codes: [CHARGE_CURRENCY], rates: {},
    });

    useEffect(() => {
        let live = true;
        void load(gatewayClient).then((loaded) => {
            if (live) setState(loaded);
        });
        return () => {
            live = false;
        };
    }, [gatewayClient]);

    return {
        codes: state.codes,
        status: state.status,
        rateOf: (code) => (code === CHARGE_CURRENCY ? '1' : (state.rates[code] ?? null)),
    };
}
