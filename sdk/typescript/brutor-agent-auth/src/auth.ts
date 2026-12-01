/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** `WorkloadAuth`: a token valid now, refreshed before it expires. */

import type https from "node:https";
import { inspect } from "node:util";

import { stsHost } from "./aws.js";
import type { HeaderSource } from "./challenge.js";
import { freshNonce } from "./challenge.js";
import { now } from "./clock.js";
import { type DpopKey, Prover } from "./dpop.js";
import { readEnv, type Variable } from "./env.js";
import { WorkloadTokenError } from "./errors.js";
import { AWS_SIGNED_REQUEST, exchange, SUBJECT_TOKEN_TYPES } from "./exchange.js";
import { signedFetch, type Signer } from "./fetch.js";
import { claims, expiry } from "./jwt.js";
import { log } from "./log.js";
import { checkSpiffeId, Material, type TlsOptions } from "./mtls.js";
import { grpcTarget } from "./spiffe/client.js";
import { detect, EXCHANGE_ONLY, fetchCredential, isSource, type Settings, type Source, SOURCES } from "./sources.js";
import { Gateway, HtuError, normaliseHtu } from "./urls.js";

// A token is reused until half its lifetime has passed or this many seconds remain, whichever is earlier.
export const REFRESH_BEFORE_EXPIRY_S = 60;
// A failed refresh keeps the current token while it has at least this long left.
export const KEEP_ON_FAILURE_S = 30;

export type { Source } from "./sources.js";
export type { TlsOptions } from "./mtls.js";
export type { HeaderSource } from "./challenge.js";

export interface WorkloadAuthOptions {
  /** The issuer's workload audience (default `brutor`). */
  audience?: string;
  /** `spiffe`, `file`, `github_actions`, `gcp`, `entra` or `aws`; unset: `BRUTOR_WORKLOAD_SOURCE`, then detected. */
  source?: Source | undefined;
  gatewayUrl?: string | undefined;
  tenantId?: string | undefined;
  resourceGroup?: string | undefined;
  /** Unset: exchange only where the gateway requires it (Entra, AWS); true: always. */
  exchange?: boolean | undefined;
  tokenFile?: string | undefined;
  spiffeSocket?: string | undefined;
  entraResource?: string | undefined;
  awsServerId?: string | undefined;
  awsRegion?: string | undefined;
  awsStsFips?: boolean | undefined;
  timeoutMs?: number;
  dpop?: boolean;
  publicUrl?: string | undefined;
  mtls?: boolean;
  gatewayCaFile?: string | undefined;
  gatewaySpiffeId?: string | undefined;
}

const OPTION_NAMES = new Set<string>([
  "audience",
  "source",
  "gatewayUrl",
  "tenantId",
  "resourceGroup",
  "exchange",
  "tokenFile",
  "spiffeSocket",
  "entraResource",
  "awsServerId",
  "awsRegion",
  "awsStsFips",
  "timeoutMs",
  "dpop",
  "publicUrl",
  "mtls",
  "gatewayCaFile",
  "gatewaySpiffeId",
]);

export interface RequestTarget {
  method?: string | undefined;
  url?: string | URL | undefined;
}

/** An explicit argument wins (an empty string means none); otherwise the variable. */
function pick(value: string | undefined, variable: Variable): string | undefined {
  if (value !== undefined) return value || undefined;
  return readEnv(variable);
}

/** A boolean option as given; anything else (a string "false" from a JS caller) is refused. */
function asBoolean(value: unknown, name: string): boolean {
  if (typeof value !== "boolean") throw new TypeError(`${name} must be true or false`);
  return value;
}

/** An explicit argument wins; otherwise the variable, `true` or `false` (unset: false). */
function flag(value: boolean | undefined, variable: Variable): boolean {
  if (value !== undefined) return asBoolean(value, "awsStsFips");
  const text = readEnv(variable);
  if (text === undefined || text === "false") return false;
  if (text === "true") return true;
  throw new WorkloadTokenError(`${variable} must be true or false`);
}

interface Cached {
  token: string;
  expiresAt: number;
  refreshAt: number;
  subject: string | undefined;
}

const provers = new WeakMap<WorkloadAuth, Prover>();

/** The DPoP state of an instance. Not part of the package's API (tests read it). */
export function proverOf(auth: WorkloadAuth): Prover | undefined {
  return provers.get(auth);
}

/** Milliseconds each request may take in all unless set otherwise. */
const DEFAULT_TIMEOUT_MS = 10_000;

/** `BRUTOR_WORKLOAD_TIMEOUT_SECS` (seconds, positive and finite) as milliseconds; unset: ten seconds. */
function timeoutFromEnv(): number {
  const text = readEnv("BRUTOR_WORKLOAD_TIMEOUT_SECS");
  if (text === undefined) return DEFAULT_TIMEOUT_MS;
  const seconds = /^\s*[+]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?\s*$/.test(text) ? Number(text) : NaN;
  if (!Number.isFinite(seconds) || seconds <= 0) throw new WorkloadTokenError("BRUTOR_WORKLOAD_TIMEOUT_SECS must be a positive, finite number of seconds");
  return seconds * 1000;
}

/**
 * A workload token for the gateway, from the platform the agent runs on.
 *
 * `source` is `"spiffe"`, `"file"`, `"github_actions"`, `"gcp"`, `"entra"` or `"aws"`; unset reads
 * `BRUTOR_WORKLOAD_SOURCE` and then detects SPIFFE, a projected token file or GitHub Actions from
 * the environment (the cloud sources are never guessed). `exchange` unset exchanges only where the
 * gateway requires it (Entra, AWS); `true` always trades the workload token for a short-lived
 * Brutor token. `awsStsFips` signs the `aws` request for the region's FIPS STS endpoint
 * (`BRUTOR_AWS_STS_FIPS_ENABLED`); it is refused at once where AWS has none.
 *
 * `dpop` binds the exchanged token to a key pair held in memory and proves the key on every request
 * (RFC 9449); `publicUrl` (`BRUTOR_GATEWAY_PUBLIC_URL`, default the gateway URL) is the base of each
 * proof's `htu`. `mtls` presents the SPIFFE X.509-SVID on every connection made with `fetch`,
 * `agent()` or `tlsOptions()`; the gateway's server certificate is verified against
 * `gatewayCaFile` (`BRUTOR_GATEWAY_CA_FILE`) or else the Workload API's trust bundles, and must
 * carry `gatewaySpiffeId` (`BRUTOR_GATEWAY_SPIFFE_ID`) when one is set. An instance with `mtls`
 * holds the Workload API stream open until `close()`. `timeoutMs` is the time each request may take in
 * all (`BRUTOR_WORKLOAD_TIMEOUT_SECS`, in seconds; default 10 000 ms).
 */
export class WorkloadAuth implements AsyncDisposable {
  readonly source: Source;
  readonly audience: string;
  readonly exchange: boolean;
  readonly gatewayUrl: string | undefined;
  readonly tenantId: string | undefined;
  readonly resourceGroup: string | undefined;
  readonly awsRegion: string | undefined;
  readonly awsStsFips: boolean;
  readonly timeoutMs: number;
  readonly dpop: boolean;
  readonly publicUrl: string | undefined;
  readonly mtls: boolean;
  readonly gatewayCaFile: string | undefined;
  readonly gatewaySpiffeId: string | undefined;

  readonly #settings: Settings;
  readonly #gateway: Gateway | undefined;
  readonly #prover: Prover | undefined;
  readonly #material: Material | undefined;
  #cached: Cached | undefined;
  #inflight: Promise<string> | undefined;
  #generation = 0;
  #closed = false;

  constructor(options: WorkloadAuthOptions = {}) {
    for (const name of Object.keys(options)) if (!OPTION_NAMES.has(name)) throw new TypeError(`unknown option ${name}`);
    const audience = options.audience ?? "brutor";
    if (!audience) throw new WorkloadTokenError("audience must name the issuer's workload audience");
    const timeoutMs = options.timeoutMs ?? timeoutFromEnv();
    if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0) throw new TypeError("timeoutMs must be a positive number of milliseconds");
    const dpop = options.dpop === undefined ? false : asBoolean(options.dpop, "dpop");
    const mtls = options.mtls === undefined ? false : asBoolean(options.mtls, "mtls");
    if (options.exchange !== undefined) asBoolean(options.exchange, "exchange");
    checkCombinations(options, dpop, mtls);
    let exchangeWanted = dpop ? true : options.exchange;
    const chosen = options.source ?? readEnv("BRUTOR_WORKLOAD_SOURCE") ?? detect();
    if (!isSource(chosen)) throw new WorkloadTokenError(`unknown source ${JSON.stringify(chosen)}; one of ${SOURCES.join(", ")}`);
    if (EXCHANGE_ONLY.includes(chosen)) {
      if (exchangeWanted === false) throw new WorkloadTokenError(`the ${chosen} source authenticates only through the exchange`);
      exchangeWanted = true;
    }
    this.source = chosen;
    this.audience = audience;
    this.exchange = Boolean(exchangeWanted);
    const gateway = pick(options.gatewayUrl, "BRUTOR_GATEWAY_URL");
    this.gatewayUrl = gateway ? gateway.replace(/\/+$/, "") : undefined;
    this.tenantId = pick(options.tenantId, "BRUTOR_TENANT_ID");
    this.resourceGroup = pick(options.resourceGroup, "BRUTOR_RESOURCE_GROUP");
    this.awsRegion = pick(options.awsRegion, "AWS_REGION");
    this.awsStsFips = flag(options.awsStsFips, "BRUTOR_AWS_STS_FIPS_ENABLED");
    if (chosen === "aws" && this.awsStsFips) stsHost(this.awsRegion, true); // refused here, where AWS has no FIPS endpoint
    this.timeoutMs = timeoutMs;
    if (this.exchange && !this.gatewayUrl) throw new WorkloadTokenError("the token exchange needs the gateway: set gatewayUrl or BRUTOR_GATEWAY_URL");
    this.#gateway = this.gatewayUrl ? new Gateway(this.gatewayUrl) : undefined;

    this.dpop = dpop;
    if (dpop && this.gatewayUrl) {
      const base = pick(options.publicUrl, "BRUTOR_GATEWAY_PUBLIC_URL") ?? this.gatewayUrl;
      try {
        normaliseHtu(base);
      } catch (e) {
        const code = e instanceof HtuError ? e.code : "unparseable";
        throw new TypeError(`publicUrl must be an http or https URL without query, fragment or userinfo (${code})`, { cause: e });
      }
      this.#prover = new Prover(base, this.gatewayUrl, now);
      provers.set(this, this.#prover);
      this.publicUrl = this.#prover.publicUrl;
    } else {
      this.publicUrl = undefined;
    }

    this.mtls = mtls;
    this.gatewayCaFile = mtls ? pick(options.gatewayCaFile, "BRUTOR_GATEWAY_CA_FILE") : undefined;
    const pinned = mtls ? pick(options.gatewaySpiffeId, "BRUTOR_GATEWAY_SPIFFE_ID") : undefined;
    this.gatewaySpiffeId = pinned ? checkSpiffeId(pinned) : undefined;
    const socket = pick(options.spiffeSocket, "SPIFFE_ENDPOINT_SOCKET");
    if (mtls) {
      if (this.gatewayUrl && !this.gatewayUrl.toLowerCase().startsWith("https://")) throw new TypeError("mtls: true needs an https gatewayUrl (the gateway's mTLS listener)");
      if (!socket) throw new WorkloadTokenError("mtls needs the SPIFFE Workload API: spiffeSocket or SPIFFE_ENDPOINT_SOCKET");
      grpcTarget(socket);
      this.#material = new Material(socket, timeoutMs, this.gatewayCaFile, this.gatewaySpiffeId);
    }

    this.#settings = sourceSettings(chosen, audience, timeoutMs, this.awsRegion, this.awsStsFips, {
      file: [options.tokenFile, "BRUTOR_WORKLOAD_TOKEN_FILE", "tokenFile"],
      spiffe: [options.spiffeSocket, "SPIFFE_ENDPOINT_SOCKET", "spiffeSocket"],
      entra: [options.entraResource, "BRUTOR_ENTRA_RESOURCE", "entraResource"],
      aws: [options.awsServerId, "BRUTOR_AWS_SERVER_ID", "awsServerId"],
    });
    if (chosen === "spiffe") grpcTarget(this.#settings.spiffeSocket ?? "");
  }

  /** When the current token expires, in epoch seconds; 0 before the first token. */
  get expiresAt(): number {
    return this.#cached?.expiresAt ?? 0;
  }

  /** A token valid now. Throws `WorkloadTokenError` rather than return an expired one. One fetch at a time. */
  async token(): Promise<string> {
    this.#open();
    const cached = this.#cached;
    if (cached !== undefined && now() < cached.refreshAt) return cached.token;
    if (this.#inflight === undefined) {
      const generation = this.#generation;
      const run = this.#refresh(generation).finally(() => {
        if (this.#inflight === run) this.#inflight = undefined;
      });
      this.#inflight = run;
    }
    return this.#inflight;
  }

  async #refresh(generation: number): Promise<string> {
    const at = now();
    let fetched: { token: string; payload: Record<string, unknown>; expiresAt: number };
    try {
      fetched = await this.#fetch(at);
    } catch (e) {
      const current = this.#cached;
      const t = now();
      if (e instanceof WorkloadTokenError && current !== undefined && generation === this.#generation && current.expiresAt - t >= KEEP_ON_FAILURE_S) {
        log.warn(
          `brutor-auth: refreshing the ${this.source} token failed (${e.brutorCode ?? "no code"}); the current one has ${Math.trunc(current.expiresAt - t)} s left`,
        );
        return current.token;
      }
      if (generation === this.#generation) this.#cached = undefined;
      throw e;
    }
    const lifetime = fetched.expiresAt - at;
    const sub = fetched.payload["sub"];
    const entry: Cached = {
      token: fetched.token,
      expiresAt: fetched.expiresAt,
      refreshAt: Math.min(at + lifetime / 2, fetched.expiresAt - REFRESH_BEFORE_EXPIRY_S),
      subject: typeof sub === "string" ? sub : undefined,
    };
    // An invalidate while this fetch ran: its token is not cached (it may be bound to a dropped key).
    if (generation === this.#generation) this.#cached = entry;
    log.debug(
      `brutor-auth: new ${this.source} token${this.exchange ? " (exchanged)" : ""}, expires at ${Math.trunc(entry.expiresAt)} (in ${Math.trunc(lifetime)} s)`,
    );
    return entry.token;
  }

  async #fetch(at: number): Promise<{ token: string; payload: Record<string, unknown>; expiresAt: number }> {
    let credential: string;
    try {
      credential = await fetchCredential(this.#settings);
    } catch (e) {
      if (e instanceof WorkloadTokenError) throw e;
      throw new WorkloadTokenError(`the ${this.source} source failed (${e instanceof Error ? e.name : "Error"})`);
    }
    let token: string;
    let what: string;
    if (this.exchange) {
      const subjectType = SUBJECT_TOKEN_TYPES[this.source];
      if (subjectType !== AWS_SIGNED_REQUEST) {
        if (expiry(claims(credential, "workload token"), "workload token") <= at) throw new WorkloadTokenError("the workload token has expired");
      }
      const gatewayUrl = this.gatewayUrl ?? "";
      const overMtls = this.#material !== undefined && gatewayUrl.toLowerCase().startsWith("https://");
      token = await exchange({
        gatewayUrl,
        subjectToken: credential,
        subjectTokenType: subjectType,
        tenantId: this.tenantId,
        resourceGroup: this.resourceGroup,
        timeoutMs: this.timeoutMs,
        agent: overMtls ? await this.agent() : undefined,
        prover: this.#prover,
        key: this.#prover !== undefined ? await this.#prover.key() : undefined,
      });
      what = "issued token";
    } else {
      token = credential;
      what = "workload token";
    }
    const payload = claims(token, what);
    const expiresAt = expiry(payload, what);
    if (expiresAt <= now()) throw new WorkloadTokenError(`the ${what} has expired`);
    return { token, payload, expiresAt };
  }

  /**
   * The request's credential headers, plus `X-Tenant-ID` and `X-Resource-Group` when set.
   *
   * `Authorization: Bearer <token>`; with `dpop`, `Authorization: DPoP <token>` and a `DPoP` proof
   * for this `method` and `url` (both required); with `mtls` and no exchange, no `Authorization` at
   * all (the certificate is the credential).
   */
  async headers(target: RequestTarget = {}): Promise<Record<string, string>> {
    const url = target.url === undefined ? undefined : String(target.url);
    return this.#requestHeaders(target.method, url, undefined);
  }

  async #requestHeaders(method: string | undefined, url: string | undefined, nonce: string | undefined): Promise<Record<string, string>> {
    if (url !== undefined && this.#gateway !== undefined) {
      this.#gateway.relativePath(url); // TypeError off the gateway: credentials stay on it
      if (this.#gateway.isExchange(url)) throw new TypeError("the token exchange is the helper's own request: it is not signed for callers");
    }
    const out: Record<string, string> = {};
    if (this.#prover !== undefined) {
      if (!method || !url) throw new TypeError("with dpop, headers() needs the request's method and url");
      const [token, key] = await this.#bound();
      out["Authorization"] = `DPoP ${token}`;
      out["DPoP"] = await this.#prover.proof(method, url, { accessToken: token, key, nonce });
    } else if (!(this.mtls && !this.exchange)) {
      out["Authorization"] = `Bearer ${await this.token()}`;
    }
    if (this.tenantId) out["X-Tenant-ID"] = this.tenantId;
    if (this.resourceGroup) out["X-Resource-Group"] = this.resourceGroup;
    return out;
  }

  /** The token and the key it is bound to, read together (an invalidate cannot come between). */
  async #bound(): Promise<[string, DpopKey]> {
    const prover = this.#dpopProver("dpop");
    for (;;) {
      const generation = this.#generation;
      const token = await this.token();
      const key = await prover.key();
      if (generation === this.#generation && prover.isCurrent(key)) return [token, key];
    }
  }

  #dpopProver(what: string): Prover {
    if (this.#prover === undefined) throw new TypeError(`${what} needs dpop: true`);
    return this.#prover;
  }

  /**
   * A DPoP proof for one request: `htu` is the public URL followed by the URL's path (query and
   * fragment removed), `ath` binds the current token (none for the token exchange itself), and
   * `nonce` is the last `DPoP-Nonce` the gateway sent for the request's origin and audience.
   */
  async dpopProof(method: string, url: string | URL): Promise<string> {
    const prover = this.#dpopProver("dpopProof");
    const target = String(url);
    if (prover.audience(target) === "token") return prover.proof(method, target, { accessToken: null });
    prover.htu(target); // off the gateway: refused before any token is fetched
    const [token, key] = await this.#bound();
    return prover.proof(method, target, { accessToken: token, key });
  }

  /** The RFC 7638 thumbprint of the DPoP public key (the `cnf.jkt` of a bound token); undefined without dpop. */
  async dpopJkt(): Promise<string | undefined> {
    return this.#prover === undefined ? undefined : (await this.#prover.key()).jkt;
  }

  /**
   * Keep the answer's `DPoP-Nonce`; true when the answer is `use_dpop_nonce`.
   *
   * For callers who send requests themselves with `headers()`: call it with every answer from the
   * gateway, and on true send the request once more with new `headers()` (they carry the new
   * nonce). `headers` is a fetch `Headers`, Node's `IncomingHttpHeaders`, a record, a `Map` or
   * `[name, value]` pairs; `body` is needed for the token exchange only.
   */
  observe(url: string | URL, status: number, headers: HeaderSource, body?: Uint8Array | string): boolean {
    return this.#dpopProver("observe").observe(String(url), status, headers, body) !== undefined;
  }

  /** The current mTLS options (TLS 1.3, the X.509-SVID, the gateway's trust), for any TLS client. */
  async tlsOptions(): Promise<TlsOptions> {
    this.#open();
    if (this.#material === undefined) throw new TypeError("tlsOptions() needs mtls: true");
    return this.#material.options();
  }

  /**
   * One long-lived `https.Agent` whose connections present the current X.509-SVID and trust the
   * current bundles: it follows every rotation, so it can be given to a long-lived client.
   */
  async agent(): Promise<https.Agent> {
    this.#open();
    if (this.#material === undefined) throw new TypeError("agent() needs mtls: true");
    return this.#material.agent();
  }

  /** The fetch API with every request to the gateway signed (and, with mtls, made with the SVID). */
  async fetch(input: string | URL | Request, init?: RequestInit): Promise<Response> {
    this.#open();
    const signer: Signer = {
      dpop: this.dpop,
      signedHeaders: (method, url, nonce) => this.#requestHeaders(method, url, nonce),
      observeAnswer: (url, status, headers) => this.#dpopProver("observe").observe(url, status, headers, undefined),
      freshNonceOf: (headers) => freshNonce(headers),
      agentFor: async (url) => (this.#material !== undefined && url.toLowerCase().startsWith("https://") ? this.agent() : undefined),
    };
    return signedFetch(signer, input, init);
  }

  /** Drop the cached token and, with dpop, the key pair; the next call makes new ones. */
  invalidate(): void {
    this.#generation += 1;
    this.#cached = undefined;
    this.#inflight = undefined;
    this.#prover?.dropKey();
  }

  /** Stop the Workload API stream and drop the mTLS material, the token and the key pair. */
  async close(): Promise<void> {
    if (this.#closed) return;
    this.invalidate();
    this.#closed = true;
    this.#material?.close();
    await Promise.resolve();
  }

  async [Symbol.asyncDispose](): Promise<void> {
    await this.close();
  }

  #open(): void {
    if (this.#closed) throw new WorkloadTokenError("this WorkloadAuth is closed");
  }

  #summary(): Record<string, unknown> {
    return { source: this.source, subject: this.#cached?.subject, expiresAt: this.expiresAt, dpop: this.dpop, mtls: this.mtls };
  }

  /** A summary without any secret: the source, the token's subject and expiry, dpop and mtls. */
  toJSON(): Record<string, unknown> {
    return this.#summary();
  }

  toString(): string {
    return `WorkloadAuth ${inspect(this.#summary())}`;
  }

  [inspect.custom](): string {
    return this.toString();
  }
}

function checkCombinations(options: WorkloadAuthOptions, dpop: boolean, mtls: boolean): void {
  if (dpop && options.exchange === false) throw new TypeError("dpop: true proves the key at the token exchange: it cannot be used with exchange: false");
  if (options.publicUrl !== undefined && !dpop) throw new TypeError("publicUrl is the base of DPoP proofs: it applies with dpop: true");
  if ((options.gatewayCaFile !== undefined || options.gatewaySpiffeId !== undefined) && !mtls) {
    throw new TypeError("gatewayCaFile and gatewaySpiffeId verify the gateway over mTLS: they apply with mtls: true");
  }
}

function sourceSettings(
  chosen: Source,
  audience: string,
  timeoutMs: number,
  awsRegion: string | undefined,
  awsStsFips: boolean,
  needs: Partial<Record<Source, [string | undefined, Variable, "tokenFile" | "spiffeSocket" | "entraResource" | "awsServerId"]>>,
): Settings {
  const settings: Settings = { source: chosen, audience, timeoutMs, awsRegion, awsStsFips };
  const need = needs[chosen];
  if (need !== undefined) {
    const [argument, variable, field] = need;
    const value = pick(argument, variable);
    if (!value) throw new WorkloadTokenError(`the ${chosen} source needs ${field} or ${variable}`);
    settings[field] = value;
  }
  return settings;
}

const shared = new Map<string, WorkloadAuth>();

/** A token valid now, from one `WorkloadAuth` per distinct options for the whole process. */
export async function workloadToken(options: WorkloadAuthOptions = {}): Promise<string> {
  const key = JSON.stringify(Object.entries(options).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)));
  let auth = shared.get(key);
  if (auth === undefined) {
    auth = new WorkloadAuth(options);
    shared.set(key, auth);
  }
  return auth.token();
}

/** Tests start from no shared instance. Not part of the package's API. */
export function resetShared(): void {
  for (const auth of shared.values()) void auth.close();
  shared.clear();
}
