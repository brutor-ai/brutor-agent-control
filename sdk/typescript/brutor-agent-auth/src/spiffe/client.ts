/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A SPIFFE Workload API client over gRPC (`@grpc/grpc-js`, an optional peer): the JWT-SVID of the
 * `spiffe` source, and the X.509-SVID stream of mutual TLS. Every call carries the
 * `workload.spiffe.io: true` header the Workload API requires.
 */

import type * as Grpc from "@grpc/grpc-js";

import { WorkloadTokenError } from "../errors.js";
import { log } from "../log.js";
import { loadPeer } from "../peers.js";
import { decodeJwtSvidResponse, decodeX509SvidResponse, encodeJwtSvidRequest, X509_SVID_REQUEST, type X509SvidResponse } from "./codec.js";

const SERVICE = "/SpiffeWorkloadAPI";
const identity = (b: Uint8Array): Buffer => Buffer.from(b.buffer, b.byteOffset, b.byteLength);

/**
 * The gRPC target of a Workload API address (`SPIFFE_ENDPOINT_SOCKET`): `unix:///absolute/path`,
 * `unix:/absolute/path` or `tcp://<IP>:<port>`, as the SPIFFE Workload Endpoint specification
 * allows. Anything else is a WorkloadTokenError.
 */
export function grpcTarget(address: string): string {
  if (address.startsWith("unix:")) {
    const rest = address.slice("unix:".length);
    const path = rest.startsWith("//") ? rest.slice(2) : rest;
    if (!path.startsWith("/") || path.startsWith("//") || /[?#]/.test(path)) throw badAddress();
    return `unix://${path}`;
  }
  const tcp = /^tcp:\/\/(\d{1,3}(?:\.\d{1,3}){3}|\[[0-9A-Fa-f:.]+\]):(\d{1,5})$/.exec(address);
  if (tcp) {
    const host = tcp[1] ?? "";
    return host.startsWith("[") ? `ipv6:${host}:${tcp[2] ?? ""}` : `ipv4:${host}:${tcp[2] ?? ""}`;
  }
  throw badAddress();
}

function badAddress(): WorkloadTokenError {
  return new WorkloadTokenError("the SPIFFE Workload API socket must be unix:///<absolute path> or tcp://<IP>:<port>");
}

async function grpc(what: string): Promise<typeof Grpc> {
  const mod = await loadPeer(() => import("@grpc/grpc-js"), `${what} needs @grpc/grpc-js`, "@grpc/grpc-js");
  // The ESM build of grpc-js is CommonJS: its namespace may sit under `default`.
  return ((mod as unknown as { default?: typeof Grpc }).default ?? mod);
}

function metadata(g: typeof Grpc): Grpc.Metadata {
  const m = new g.Metadata();
  m.set("workload.spiffe.io", "true");
  return m;
}

/** The JWT-SVID of the workload's default identity for `audience`. */
export async function fetchJwtSvid(address: string, audience: string, timeoutMs: number): Promise<string> {
  const g = await grpc("the spiffe source");
  const client = new g.Client(grpcTarget(address), g.credentials.createInsecure());
  try {
    const answer = await new Promise<Buffer>((resolve, reject) => {
      client.makeUnaryRequest(
        `${SERVICE}/FetchJWTSVID`,
        identity,
        identity,
        Buffer.from(encodeJwtSvidRequest([audience])),
        metadata(g),
        { deadline: Date.now() + timeoutMs },
        (err, value) => {
          if (err !== null || value === undefined) reject(err ?? new Error("no answer"));
          else resolve(value);
        },      );
    });
    const token = decodeJwtSvidResponse(answer).svids[0]?.svid;
    if (!token) throw new WorkloadTokenError("the SPIFFE Workload API gave no JWT-SVID");
    return token;
  } catch (e) {
    if (e instanceof WorkloadTokenError) throw e;
    throw new WorkloadTokenError(`the SPIFFE Workload API gave no JWT-SVID (${grpcReason(e, g)})`);
  } finally {
    client.close();
  }
}

function grpcReason(e: unknown, g?: typeof Grpc): string {
  const code = (e as { code?: unknown }).code;
  if (typeof code === "number") {
    const names = g?.status as Record<number, string> | undefined;
    return names?.[code] ?? `gRPC status ${code}`;
  }
  return e instanceof Error ? e.name : "Error";
}

/**
 * The X.509-SVID stream: `FetchX509SVID` held open, every message handed to `onUpdate`. A stream
 * that ends or fails is opened again with a capped exponential backoff, the last good material
 * staying in use meanwhile. `first()` resolves with the first message, or throws after `timeoutMs`.
 */
export class X509Stream {
  #grpc: typeof Grpc | undefined;
  #client: Grpc.Client | undefined;
  #call: Grpc.ClientReadableStream<Buffer> | undefined;
  #closed = false;
  #retry: NodeJS.Timeout | undefined;
  #backoffMs = 0;
  #firstResolve: ((r: X509SvidResponse) => void) | undefined;
  #firstReject: ((e: Error) => void) | undefined;

  constructor(
    private readonly address: string,
    private readonly timeoutMs: number,
    private readonly onUpdate: (r: X509SvidResponse) => void,
  ) {}

  async first(): Promise<X509SvidResponse> {
    this.#grpc = await grpc("mtls");
    const target = grpcTarget(this.address);
    if (this.#closed) throw new WorkloadTokenError("this WorkloadAuth is closed");
    this.#client = new this.#grpc.Client(target, this.#grpc.credentials.createInsecure());
    const first = new Promise<X509SvidResponse>((resolve, reject) => {
      this.#firstResolve = resolve;
      this.#firstReject = reject;
    });
    const timer = setTimeout(() => { this.#failFirst(new WorkloadTokenError("the SPIFFE Workload API gave no X.509-SVID (timeout)")); }, this.timeoutMs);
    this.#open();
    try {
      return await first;
    } catch (e) {
      this.close();
      throw e;
    } finally {
      clearTimeout(timer);
    }
  }

  #failFirst(e: Error): void {
    const reject = this.#firstReject;
    this.#firstResolve = this.#firstReject = undefined;
    reject?.(e);
  }

  #open(): void {
    const g = this.#grpc;
    const client = this.#client;
    if (this.#closed || g === undefined || client === undefined) return;
    const call = client.makeServerStreamRequest(`${SERVICE}/FetchX509SVID`, identity, identity, Buffer.from(X509_SVID_REQUEST), metadata(g), {});
    this.#call = call;
    call.on("data", (data: Buffer) => {
      let parsed: X509SvidResponse;
      try {
        parsed = decodeX509SvidResponse(data);
      } catch (e) {
        this.#problem(e instanceof Error ? e.message : "a malformed message");
        return;
      }
      this.#backoffMs = 0;
      const resolve = this.#firstResolve;
      if (resolve !== undefined) {
        this.#firstResolve = this.#firstReject = undefined;
        resolve(parsed);
      } else {
        this.onUpdate(parsed);
      }
    });
    call.on("error", (e: unknown) => { this.#ended(call, e); });
    call.on("end", () => { this.#ended(call, undefined); });
  }

  #problem(why: string): void {
    if (this.#firstReject !== undefined) this.#failFirst(new WorkloadTokenError(`the SPIFFE Workload API gave no X.509-SVID (${why})`));
    else log.warn(`brutor-auth: an X.509-SVID or trust bundle update was not applied (${why}); the last good material stays in use`);
  }

  #ended(call: Grpc.ClientReadableStream<Buffer>, e: unknown): void {
    if (this.#call !== call || this.#closed) return;
    this.#call = undefined;
    const why = e === undefined ? "the stream ended" : grpcReason(e, this.#grpc);
    if (this.#firstReject !== undefined) {
      this.#failFirst(new WorkloadTokenError(`the SPIFFE Workload API gave no X.509-SVID (${why})`));
      return;
    }
    this.#backoffMs = Math.min(this.#backoffMs === 0 ? 100 : this.#backoffMs * 2, 30_000);
    log.warn(`brutor-auth: the SPIFFE Workload API stream stopped (${why}); opening it again in ${this.#backoffMs} ms, the last good material stays in use`);
    this.#retry = setTimeout(() => { this.#open(); }, this.#backoffMs);
  }

  close(): void {
    this.#closed = true;
    if (this.#retry !== undefined) clearTimeout(this.#retry);
    const call = this.#call;
    this.#call = undefined;
    call?.cancel();
    this.#client?.close();
    this.#client = undefined;
    this.#failFirst(new WorkloadTokenError("this WorkloadAuth is closed"));
  }
}
