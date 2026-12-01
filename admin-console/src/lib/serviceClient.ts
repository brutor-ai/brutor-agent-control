/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The OAuth App Client the gateway obtains an MCP server's service token
 * with (auth type `oauth_client_credentials`, the client credentials grant).
 *
 * The rules are the Control Plane's (`app/services/mcp/server/service_client.py`
 * and the OAuth App Client models); the console checks them before it sends a
 * save, so that the operator reads the reason at the field.
 */

import { getArray, getBoolean, getString, isRecord } from './narrow';

/** The auth type of a server called with a service token the gateway obtains. */
export const SERVICE_TOKEN_AUTH_TYPE = 'oauth_client_credentials';
/** The grant the gateway makes with the server's client. */
export const CLIENT_CREDENTIALS = 'client_credentials';

/** A client offered for a service-token server, with what is shown of it. */
export interface ServiceClientOption {
    id: string;
    name: string;
    idpId: string;
    clientId: string;
    scopes: string[];
    tokenAudience: string | null;
}

/**
 * The clients of an OAuth App Client listing (`{clients: [...]}`) that can be
 * used for the grant: active, confidential (the Control Plane requires the
 * secret of a confidential client) and with `client_credentials` among their
 * allowed grants; of `idpId` when it is given.
 */
export function serviceClientOptions(listing: unknown, idpId?: string | null): ServiceClientOption[] {
    const out: ServiceClientOption[] = [];
    for (const row of getArray(listing, 'clients') ?? []) {
        if (!isRecord(row)) continue;
        const id = getString(row, 'id');
        const rowIdp = getString(row, 'idp_id');
        const grants = (getArray(row, 'allowed_grant_types') ?? []).filter((g): g is string => typeof g === 'string');
        if (!id || !rowIdp) continue;
        if (getBoolean(row, 'is_active') === false) continue;
        if (getString(row, 'client_type') !== 'confidential') continue;
        if (!grants.includes(CLIENT_CREDENTIALS)) continue;
        if (idpId && rowIdp !== idpId) continue;
        out.push({
            id,
            name: getString(row, 'name') ?? id,
            idpId: rowIdp,
            clientId: getString(row, 'client_id') ?? '',
            scopes: (getArray(row, 'scopes') ?? []).filter((s): s is string => typeof s === 'string'),
            tokenAudience: getString(row, 'token_audience') || null,
        });
    }
    return out;
}

/**
 * Why a client of this type cannot hold the client credentials grant, or
 * null when it can: the gateway authenticates as the client with its secret.
 * `secretPresent`: a secret is typed, or (on edit) one is stored.
 */
export function clientCredentialsProblem(clientType: string, secretPresent: boolean): string | null {
    if (clientType !== 'confidential') {
        return 'The client_credentials grant needs a confidential client: the gateway authenticates as the client with its secret.';
    }
    if (!secretPresent) {
        return 'The client_credentials grant needs a client secret: the gateway authenticates with it.';
    }
    return null;
}

const SCHEME = /^[A-Za-z][A-Za-z0-9+.-]*:/;

/**
 * Why `text` is not a token audience, or null when it is one or is empty
 * (none): an absolute URI without a fragment, as the Control Plane holds it.
 */
export function tokenAudienceProblem(text: string): string | null {
    const value = text.trim();
    if (!value) return null;
    const problem = (why: string) => `The token audience must be an absolute URI without a fragment: ${why}.`;
    if (/\s/.test(value)) return problem('it contains white space');
    const scheme = SCHEME.exec(value);
    if (!scheme) return problem('it has no scheme (https://… or urn:…)');
    if (value.includes('#')) return problem('it has a fragment');
    const rest = value.slice(scheme[0].length);
    const name = scheme[0].slice(0, -1).toLowerCase();
    if (name === 'http' || name === 'https') {
        if (!/^\/\/[^/?#]+/.test(rest)) return problem('it has no host');
    } else if (!rest) {
        return problem('it has nothing after its scheme');
    }
    return null;
}
