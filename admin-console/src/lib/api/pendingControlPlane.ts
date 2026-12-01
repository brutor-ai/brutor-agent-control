/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What the console sends and reads ahead of the Control Plane's contract:
 * the routes, the request fields, the response fields, the query parameters
 * and the permissions the next Control Plane serves, which the vendored
 * route list, the generated types and the recorded permission list do not
 * hold yet.
 *
 * The contract holds everything the console sends and reads today, so every
 * table below is empty. An entry is temporary, and fails once the contract
 * holds it:
 *
 *   - a route of `PENDING_ROUTES` that the vendored route list holds fails
 *     the route contract test (`gatewayApiClient.routes.test.ts`), and so
 *     does one the client does not call; a route of `PendingRouteBodies`
 *     whose path the generated `paths` holds fails the type check here
 *     (`STILL_PENDING_ROUTES`);
 *   - a field of `PendingRequestFields` that the generated request type
 *     names fails the type check here (`STILL_PENDING`), and an operation
 *     the console does not send it with fails the body typing test
 *     (`updateBodyTyping.test.ts`);
 *   - a field of `PendingResponseFields` that the generated response type
 *     names fails the type check here (`STILL_PENDING_RESPONSE`); the field
 *     is read from the answer through `lib/narrow.ts`, or typed in the
 *     console's own interface of the answer, until then;
 *   - a query parameter of `PendingQueryParameters` that the generated query
 *     type names fails the type check here (`QUERY_STILL_PENDING`);
 *   - a permission of `PENDING_PERMISSIONS` that the recorded permission
 *     list holds fails `permissionStrings.test.ts`, and so does one the
 *     console does not check.
 *
 * The bodies of the pending routes are typed here (`PendingRouteBodies`),
 * and every update sent to one names its type with `satisfies
 * PendingRouteBody<'<path>', '<method>'>`.
 *
 * When the contract is regenerated, delete the entries it now holds, and
 * type the bodies with `ApiRequestBody` / `ApiBodyExactly` again.
 */

import type { ApiPath, ApiRequestBody, ApiResponse, BodyExactly } from './controlPlaneTypes';
import type { paths } from '../generated/control-plane-api';

/** Routes the console calls that the contract does not list yet, as `METHOD /path`. */
export const PENDING_ROUTES: readonly string[] = [];

/** Permissions the console checks that the recorded permission list does not hold yet. */
export const PENDING_PERMISSIONS: readonly string[] = [];

/**
 * The bodies of the pending routes that take one, per route
 * (`<path> <method>`). Written in place with `satisfies PendingRouteBody`.
 */
export type PendingRouteBodies = Record<never, never>;

/** The body of a pending route, by its path and method. */
export type PendingRouteBody<P extends string, M extends string> = `${P} ${M}` extends keyof PendingRouteBodies
    ? PendingRouteBodies[`${P} ${M}`]
    : never;

/**
 * The fields an update sends that its contract type does not name yet, per
 * operation (`<path> <method>`).
 */
export type PendingRequestFields = Record<never, never>;

/**
 * The fields an update sends with a wider type than its contract type
 * gives them yet, per operation: the field's type as the next Control
 * Plane takes it.
 */
export type PendingWidenedFields = Record<never, never>;

/** The operations of `PendingRequestFields` and `PendingWidenedFields`, as the body typing test reads them. */
export const PENDING_REQUEST_OPERATIONS: readonly string[] = [];

type Operation<P extends ApiPath, M extends keyof paths[P]> = `${P} ${M & string}`;

/**
 * The body of an update with pending fields: the contract's request type and
 * the fields it does not name yet. Written in place with `satisfies`, it
 * refuses any other key.
 */
export type PendingRequestBody<P extends ApiPath, M extends keyof paths[P]> = Operation<P, M> extends keyof PendingWidenedFields
    ? Omit<ApiRequestBody<P, M>, keyof PendingWidenedFields[Operation<P, M>]> & PendingWidenedFields[Operation<P, M>]
    : ApiRequestBody<P, M> & (Operation<P, M> extends keyof PendingRequestFields ? PendingRequestFields[Operation<P, M>] : never);

/**
 * The body a client method of an update with pending fields takes, with no
 * key beside the contract's and the pending ones (`BodyExactly`).
 */
export type PendingBodyExactly<P extends ApiPath, M extends keyof paths[P], Sent> = BodyExactly<PendingRequestBody<P, M>, Sent>;

/** The fields an answer carries that its contract type does not name yet, per operation. Read through `lib/narrow.ts`. */
export type PendingResponseFields = Record<never, never>;

/** The fields an answer carries with a wider type than its contract type gives them yet, per operation. */
export type PendingWidenedResponseFields = Record<never, never>;

/** An answer with its widened fields. */
export type PendingWidenedResponse<P extends ApiPath, M extends keyof paths[P]> = Operation<P, M> extends keyof PendingWidenedResponseFields
    ? Omit<ApiResponse<P, M>, keyof PendingWidenedResponseFields[Operation<P, M>]> & PendingWidenedResponseFields[Operation<P, M>]
    : never;

/** Query parameters an operation takes that its contract type does not name yet. */
export type PendingQueryParameters = Record<never, never>;
