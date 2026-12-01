/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The installation keyring: its versions, its key backends and their health,
 * the re-encryption report and the rotation (stage, activate, retire,
 * re-encrypt now, re-wrap the roots under a key backend's current key); and
 * the Control Plane's token issuers, their signing keys and their rotation.
 *
 * A module of the Admin Console's API client. Its methods are
 * installed on `GatewayApiClient` by the module registry (./modules.ts);
 * call them on the client, not on this class. Every route needs the
 * installation's operator and `keyring:read` or `keyring:manage`.
 */

import type { ApiBodyExactly, ApiResponse } from '../api/controlPlaneTypes';
import { GatewayApiBase } from './base';

export type KeyringStatus = ApiResponse<'/v1/admin/keyring', 'get'>;
export type KeyVersion = KeyringStatus['versions'][number];
export type KeyBackendHealth = KeyringStatus['backends'][number];
export type KeyringChange = ApiResponse<'/v1/admin/keyring/activate', 'post'>;
export type KeyringReencryption = ApiResponse<'/v1/admin/keyring/reencrypt', 'post'>;
export type IssuersStatus = ApiResponse<'/v1/admin/keyring/issuers', 'get'>;
export type TokenIssuer = IssuersStatus['issuers'][number];
export type IssuerKey = TokenIssuer['keys'][number];
export type IssuerKeyStaged = ApiResponse<'/v1/admin/keyring/issuers/{issuer}/keys', 'post'>;
export type IssuerKeyRetired = ApiResponse<'/v1/admin/keyring/issuers/{issuer}/keys/{kid}/retire', 'post'>;

export class KeyringApi extends GatewayApiBase {
    async getKeyringStatus(): Promise<KeyringStatus> {
        return this.request<KeyringStatus>('/v1/admin/keyring');
    }

    async stageKeyVersion<Sent>(
        body: ApiBodyExactly<'/v1/admin/keyring/versions', 'post', Sent>,
    ): Promise<KeyringChange> {
        return this.request<KeyringChange>('/v1/admin/keyring/versions', {
            method: 'POST',
            body: JSON.stringify(body),
        });
    }

    async activateKeyVersion(): Promise<KeyringChange> {
        return this.request<KeyringChange>('/v1/admin/keyring/activate', { method: 'POST' });
    }

    /**
     * Retire a version. The keying version (`keys_asserted_ids`) is retired
     * only with `{ split_asserted_ids: true }`, which splits the asserted run
     * and session ids; without a body the Control Plane refuses it (409).
     */
    async retireKeyVersion<Sent>(
        kid: string,
        body?: ApiBodyExactly<'/v1/admin/keyring/versions/{kid}/retire', 'post', Sent>,
    ): Promise<KeyringChange> {
        return this.request<KeyringChange>(
            `/v1/admin/keyring/versions/${encodeURIComponent(kid)}/retire`,
            body === undefined ? { method: 'POST' } : { method: 'POST', body: JSON.stringify(body) },
        );
    }

    async rewrapRoots<Sent>(
        body: ApiBodyExactly<'/v1/admin/keyring/rewrap', 'post', Sent>,
    ): Promise<KeyringChange> {
        return this.request<KeyringChange>('/v1/admin/keyring/rewrap', {
            method: 'POST',
            body: JSON.stringify(body),
        });
    }

    async reencryptNow(): Promise<KeyringReencryption> {
        return this.request<KeyringReencryption>('/v1/admin/keyring/reencrypt', { method: 'POST' });
    }

    async getIssuersStatus(): Promise<IssuersStatus> {
        return this.request<IssuersStatus>('/v1/admin/keyring/issuers');
    }

    async stageIssuerKey<Sent>(
        issuer: string,
        body: ApiBodyExactly<'/v1/admin/keyring/issuers/{issuer}/keys', 'post', Sent>,
    ): Promise<IssuerKeyStaged> {
        return this.request<IssuerKeyStaged>(`/v1/admin/keyring/issuers/${encodeURIComponent(issuer)}/keys`, {
            method: 'POST',
            body: JSON.stringify(body),
        });
    }

    async retireIssuerKey(issuer: string, kid: string): Promise<IssuerKeyRetired> {
        return this.request<IssuerKeyRetired>(
            `/v1/admin/keyring/issuers/${encodeURIComponent(issuer)}/keys/${encodeURIComponent(kid)}/retire`,
            { method: 'POST' },
        );
    }
}
