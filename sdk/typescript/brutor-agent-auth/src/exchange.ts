/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The gateway's token exchange (RFC 8693): a workload credential in, a short-lived Brutor token out. */

import type https from "node:https";

import { freshNonce } from "./challenge.js";
import type { DpopKey, Prover } from "./dpop.js";
import { WorkloadTokenError } from "./errors.js";
import { request } from "./http.js";
import { claims } from "./jwt.js";
import type { Source } from "./sources.js";

export const PATH = "/v1/auth/token";
export const GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange";
export const CONTENT_TYPE = "application/x-www-form-urlencoded";
export const JWT = "urn:ietf:params:oauth:token-type:jwt";
export const ID_TOKEN = "urn:ietf:params:oauth:token-type:id_token";
export const ACCESS_TOKEN = "urn:ietf:params:oauth:token-type:access_token";
export const AWS_SIGNED_REQUEST = "urn:brutor:aws-sts-signed-request";

export const SUBJECT_TOKEN_TYPES: Readonly<Record<Source, string>> = {
  spiffe: JWT,
  file: JWT,
  github_actions: JWT,
  gcp: ID_TOKEN,
  entra: ACCESS_TOKEN,
  aws: AWS_SIGNED_REQUEST,
};

/** The content type and the ordered parameters of the exchange request. */
export function form(subjectToken: string, subjectTokenType: string): { contentType: string; params: [string, string][] } {
  return {
    contentType: CONTENT_TYPE,
    params: [
      ["grant_type", GRANT_TYPE],
      ["subject_token", subjectToken],
      ["subject_token_type", subjectTokenType],
    ],
  };
}

/** application/x-www-form-urlencoded as Python's urlencode writes it (space as +, RFC 3986 unreserved kept). */
export function urlencode(params: readonly (readonly [string, string])[]): string {
  const enc = (s: string): string =>
    encodeURIComponent(s)
      .replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase())
      .replace(/%20/g, "+");
  return params.map(([k, v]) => `${enc(k)}=${enc(v)}`).join("&");
}

export interface ExchangeOptions {
  gatewayUrl: string;
  subjectToken: string;
  subjectTokenType: string;
  tenantId: string | undefined;
  resourceGroup: string | undefined;
  timeoutMs: number;
  agent?: https.Agent | undefined;
  prover?: Prover | undefined;
  key?: DpopKey | undefined;
}

/**
 * The issued access token. A refusal throws with the gateway's `brutorCode`.
 *
 * With a `prover` and its `key`, the request carries a DPoP proof (RFC 9449 section 5) with the
 * token nonce held for the gateway. A `use_dpop_nonce` answer is retried once, with that answer's
 * nonce and a new proof; a second one throws. The issued token must be bound to the key
 * (`token_type` `DPoP`, `cnf.jkt` its thumbprint).
 */
export async function exchange(opts: ExchangeOptions): Promise<string> {
  const { contentType, params } = form(opts.subjectToken, opts.subjectTokenType);
  const headers: Record<string, string> = { "Content-Type": contentType, Accept: "application/json" };
  if (opts.tenantId) headers["X-Tenant-ID"] = opts.tenantId;
  if (opts.resourceGroup) headers["X-Resource-Group"] = opts.resourceGroup;
  const url = opts.gatewayUrl + PATH;
  const body = Buffer.from(urlencode(params), "ascii");
  const secrets = [opts.subjectToken];
  let nonce: string | undefined;
  let answer;
  for (let attempt = 1; ; attempt++) {
    if (opts.prover !== undefined) {
      const proof = await opts.prover.proof("POST", url, { accessToken: null, ...(opts.key ? { key: opts.key } : {}), nonce });
      secrets.push(proof);
      headers["DPoP"] = proof;
    }
    answer = await request("POST", url, { what: "token exchange", timeoutMs: opts.timeoutMs, headers, body, ...(opts.agent ? { agent: opts.agent } : {}) });
    if (opts.prover === undefined) break;
    const reason = opts.prover.observe(url, answer.status, answer.headers, answer.body);
    nonce = freshNonce(answer.headers);
    if (reason === undefined || attempt === 2 || nonce === undefined) break;
  }
  const parsed = json(answer.body);
  if (answer.status !== 200) throw refusal(answer.status, parsed, secrets);
  const token = parsed?.["access_token"];
  if (parsed === undefined || typeof token !== "string" || !token) {
    throw new WorkloadTokenError("the token exchange answered without an access_token", { status: answer.status });
  }
  if (opts.prover !== undefined && opts.key !== undefined) checkBound(parsed, token, opts.key.jkt, answer.status);
  return token;
}

/** A DPoP exchange must issue a token bound to the proof's key (RFC 9449 section 5). */
function checkBound(body: Record<string, unknown>, token: string, jkt: string, status: number): void {
  const tokenType = body["token_type"];
  if (typeof tokenType !== "string" || tokenType.toLowerCase() !== "dpop") {
    throw new WorkloadTokenError("the token exchange issued a token that is not bound to the DPoP key (token_type is not DPoP)", { status });
  }
  const cnf = claims(token, "issued token")["cnf"];
  if (cnf === null || typeof cnf !== "object" || (cnf as Record<string, unknown>)["jkt"] !== jkt) {
    throw new WorkloadTokenError("the token exchange issued a token whose cnf.jkt is not this key's thumbprint", { status });
  }
}

function json(data: Buffer): Record<string, unknown> | undefined {
  try {
    const body: unknown = JSON.parse(data.toString("utf8"));
    return body !== null && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : undefined;
  } catch {
    return undefined;
  }
}

function refusal(status: number, body: Record<string, unknown> | undefined, secrets: string[]): WorkloadTokenError {
  const code = body?.["brutor_code"];
  const error = body?.["error"];
  if (typeof code !== "string" || typeof error !== "string") return new WorkloadTokenError(`the token exchange failed: HTTP ${status}`, { status });
  let message = `the token exchange refused the request: HTTP ${status} ${error}, ${code}`;
  const description = body?.["error_description"];
  if (typeof description === "string" && description.startsWith(`${code}: `) && description.length <= 300 && !secrets.some((s) => description.includes(s))) {
    message += ` (${description.slice(code.length + 2)})`;
  }
  return new WorkloadTokenError(message, { brutorCode: code, error, status });
}
