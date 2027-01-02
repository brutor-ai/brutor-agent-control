/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Allowed addresses: private destinations allowed for the whole installation
 * while it runs. A module of the Admin Console's API client (./modules.ts).
 * Every route needs the installation's operator and `allowed_address:read` or
 * `allowed_address:manage`; adding one takes a fresh proof.
 */

import type { ApiBodyExactly, ApiResponse } from '../api/controlPlaneTypes';
import { GatewayApiBase } from './base';

export type AllowedAddresses = ApiResponse<'/v1/admin/allowed-addresses', 'get'>;
export type AllowedAddress = AllowedAddresses['entries'][number];
export type AddressAnswer = ApiResponse<'/v1/admin/allowed-addresses/test', 'post'>;

export class AllowedAddressesApi extends GatewayApiBase {
    async getAllowedAddresses(): Promise<AllowedAddresses> {
        return this.request<AllowedAddresses>('/v1/admin/allowed-addresses', { ofNoTenant: true });
    }

    async allowAddress<Sent>(body: ApiBodyExactly<'/v1/admin/allowed-addresses', 'post', Sent>): Promise<AllowedAddress> {
        return this.request<AllowedAddress>('/v1/admin/allowed-addresses', { method: 'POST', body: JSON.stringify(body), ofNoTenant: true });
    }

    async changeAllowedAddress<Sent>(
        id: string,
        body: ApiBodyExactly<'/v1/admin/allowed-addresses/{entry_id}', 'put', Sent>,
    ): Promise<AllowedAddress> {
        return this.request<AllowedAddress>(`/v1/admin/allowed-addresses/${encodeURIComponent(id)}`, {
            method: 'PUT', body: JSON.stringify(body), ofNoTenant: true,
        });
    }

    async removeAllowedAddress(id: string): Promise<void> {
        await this.request<void>(`/v1/admin/allowed-addresses/${encodeURIComponent(id)}`, { method: 'DELETE', ofNoTenant: true });
    }

    /** What the outbound policy says of a destination. Nothing is connected to. */
    async testAddress(destination: string): Promise<AddressAnswer> {
        const sent: ApiBodyExactly<'/v1/admin/allowed-addresses/test', 'post', { destination: string }> = { destination };
        return this.request<AddressAnswer>('/v1/admin/allowed-addresses/test', { method: 'POST', body: JSON.stringify(sent), ofNoTenant: true });
    }
}
