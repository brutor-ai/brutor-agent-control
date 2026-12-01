/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Exchange rates for declared prices: the rate in effect per currency, the
 * history of one, the ISO 4217 currencies a price may be declared in, and
 * setting a rate (which converts again every price table declared in the
 * currency), and a dry run of that.
 *
 * A module of the Admin Console's API client. Its methods are installed on
 * `GatewayApiClient` by the module registry (./modules.ts).
 */

import type {
    CurrenciesResponse,
    CurrencyRateHistoryResponse,
    CurrencyRateSetRequest,
    CurrencyRateSetResponse,
    CurrencyRatesResponse,
    RateDryRunResponse,
} from '../currencyRates';
import type { ApiRequestBody } from '../api/controlPlaneTypes';
import { GatewayApiBase } from './base';

export class CurrencyRatesApi extends GatewayApiBase {
    /** The rate in effect per currency, and the price tables declared in each. */
    async listCurrencyRates(): Promise<CurrencyRatesResponse> {
        return this.request<CurrencyRatesResponse>('/v1/admin/currency-rates', { method: 'GET' });
    }

    /** The ISO 4217 currencies a price may be declared in: the one list the price editors offer. */
    async listPriceCurrencies(): Promise<CurrenciesResponse> {
        return this.request<CurrenciesResponse>('/v1/admin/currency-rates/currencies', { method: 'GET' });
    }

    /** Every rate set for a currency, newest first. */
    async getCurrencyRateHistory(currency: string): Promise<CurrencyRateHistoryResponse> {
        return this.request<CurrencyRateHistoryResponse>(
            `/v1/admin/currency-rates/${encodeURIComponent(currency)}/history`,
            { method: 'GET' },
        );
    }

    /** Set a currency's rate, effective now; refused with 422 when a table's prices could not take it. */
    async setCurrencyRate(currency: string, body: CurrencyRateSetRequest): Promise<CurrencyRateSetResponse> {
        return this.request<CurrencyRateSetResponse>(`/v1/admin/currency-rates/${encodeURIComponent(currency)}`, {
            method: 'PUT',
            body: JSON.stringify(body satisfies ApiRequestBody<'/v1/admin/currency-rates/{currency}', 'put'>),
        });
    }

    /**
     * What setting a rate would do, without setting it: the Control Plane runs the same conversion and rolls it back
     * (nothing is written, audited or announced), and answers each price table before and after, and any the rate
     * would refuse. Needs `currency_rate:read` as well as `currency_rate:manage`.
     */
    async previewCurrencyRate(currency: string, body: CurrencyRateSetRequest): Promise<RateDryRunResponse> {
        return this.request<RateDryRunResponse>(`/v1/admin/currency-rates/${encodeURIComponent(currency)}?dry_run=true`, {
            method: 'PUT',
            body: JSON.stringify(body satisfies ApiRequestBody<'/v1/admin/currency-rates/{currency}', 'put'>),
        });
    }
}
