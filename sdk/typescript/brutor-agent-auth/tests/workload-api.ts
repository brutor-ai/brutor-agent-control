/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A fake SPIFFE Workload API: a gRPC server on a Unix socket that answers FetchJWTSVID and streams
 * FetchX509SVID, as a SPIRE agent does. Its protobuf encoding is written here, apart from the
 * helper's, so the two check each other against the vendored workload.proto.
 */

import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import * as grpc from "@grpc/grpc-js";

// --- a minimal protobuf writer and reader (proto3 wire format) --------------------------------

function varint(n: number): Buffer {
  const out: number[] = [];
  let v = n;
  while (v > 0x7f) {
    out.push((v & 0x7f) | 0x80);
    v = Math.floor(v / 128);
  }
  out.push(v);
  return Buffer.from(out);
}

function field(num: number, value: Buffer | string): Buffer {
  const data = typeof value === "string" ? Buffer.from(value, "utf8") : value;
  return Buffer.concat([varint((num << 3) | 2), varint(data.length), data]);
}

function readFields(buf: Buffer): [number, Buffer][] {
  const out: [number, Buffer][] = [];
  let i = 0;
  const readVarint = (): number => {
    let result = 0;
    let mul = 1;
    for (;;) {
      const b = buf[i++];
      if (b === undefined) throw new Error("truncated");
      result += (b & 0x7f) * mul;
      if ((b & 0x80) === 0) return result;
      mul *= 128;
    }
  };
  while (i < buf.length) {
    const key = readVarint();
    if ((key & 7) !== 2) throw new Error("the fake reads length-delimited fields only");
    const len = readVarint();
    out.push([key >> 3, buf.subarray(i, i + len)]);
    i += len;
  }
  return out;
}

export interface FakeX509Svid {
  spiffeId: string;
  /** DER certificates, leaf first. */
  chain: Buffer[];
  /** PKCS#8 DER. */
  key: Buffer;
  /** DER certificates of the SVID's own trust domain. */
  bundle: Buffer[];
  hint?: string;
}

export interface FakeX509Response {
  svids: FakeX509Svid[];
  federated?: Record<string, Buffer[]>;
}

export function encodeX509Response(r: FakeX509Response): Buffer {
  const parts: Buffer[] = [];
  for (const s of r.svids) {
    const svid = Buffer.concat([
      field(1, s.spiffeId),
      field(2, Buffer.concat(s.chain)),
      field(3, s.key),
      field(4, Buffer.concat(s.bundle)),
      ...(s.hint ? [field(5, s.hint)] : []),
    ]);
    parts.push(field(1, svid));
  }
  for (const [td, certs] of Object.entries(r.federated ?? {})) {
    parts.push(field(3, Buffer.concat([field(1, td), field(2, Buffer.concat(certs))])));
  }
  return Buffer.concat(parts);
}

export function encodeJwtResponse(svids: { spiffeId: string; token: string }[]): Buffer {
  return Buffer.concat(svids.map((s) => field(1, Buffer.concat([field(1, s.spiffeId), field(2, s.token)]))));
}

export function decodeJwtRequest(buf: Buffer): { audience: string[]; spiffeId: string } {
  const audience: string[] = [];
  let spiffeId = "";
  for (const [num, value] of readFields(buf)) {
    if (num === 1) audience.push(value.toString("utf8"));
    if (num === 2) spiffeId = value.toString("utf8");
  }
  return { audience, spiffeId };
}

const identity = (b: Buffer): Buffer => b;

export interface JwtCall {
  audience: string[];
  spiffeId: string;
  metadata: Record<string, string>;
}

export class FakeWorkloadApi {
  readonly socketPath: string;
  readonly endpoint: string;
  readonly jwtCalls: JwtCall[] = [];
  x509Calls = 0;
  /** The JWT-SVID answered; a gRPC status code makes FetchJWTSVID fail with it. */
  jwt: { spiffeId: string; token: string }[] | grpc.status = [];
  /** The X.509 responses sent on a new stream, in order; later ones are pushed with `push`. */
  x509: FakeX509Response | grpc.status | null = null;
  /** Milliseconds before the first X.509 response (to test the timeout). */
  x509DelayMs = 0;
  private readonly streams = new Set<grpc.ServerWritableStream<Buffer, Buffer>>();
  private readonly server = new grpc.Server();

  constructor() {
    const dir = mkdtempSync(join(tmpdir(), "spiffe-"));
    this.socketPath = join(dir, "agent.sock");
    this.endpoint = `unix://${this.socketPath}`;
    const service: grpc.ServiceDefinition = {
      FetchJWTSVID: {
        path: "/SpiffeWorkloadAPI/FetchJWTSVID",
        requestStream: false,
        responseStream: false,
        requestSerialize: identity,
        requestDeserialize: identity,
        responseSerialize: identity,
        responseDeserialize: identity,
      },
      FetchX509SVID: {
        path: "/SpiffeWorkloadAPI/FetchX509SVID",
        requestStream: false,
        responseStream: true,
        requestSerialize: identity,
        requestDeserialize: identity,
        responseSerialize: identity,
        responseDeserialize: identity,
      },
    };
    this.server.addService(service, {
      FetchJWTSVID: (call: grpc.ServerUnaryCall<Buffer, Buffer>, callback: grpc.sendUnaryData<Buffer>) => {
        const metadata = Object.fromEntries(Object.entries(call.metadata.getMap()).map(([k, v]) => [k, String(v)]));
        this.jwtCalls.push({ ...decodeJwtRequest(call.request), metadata });
        if (metadata["workload.spiffe.io"] !== "true") {
          callback({ code: grpc.status.INVALID_ARGUMENT, details: "security header missing from request" });
          return;
        }
        if (typeof this.jwt === "number") {
          callback({ code: this.jwt, details: "the fake refuses" });
          return;
        }
        callback(null, encodeJwtResponse(this.jwt));
      },
      FetchX509SVID: (call: grpc.ServerWritableStream<Buffer, Buffer>) => {
        this.x509Calls += 1;
        if (call.metadata.get("workload.spiffe.io")[0] !== "true") {
          call.emit("error", { code: grpc.status.INVALID_ARGUMENT, details: "security header missing from request" });
          return;
        }
        const first = this.x509;
        if (typeof first === "number") {
          call.emit("error", { code: first, details: "the fake refuses" });
          return;
        }
        this.streams.add(call);
        call.on("cancelled", () => this.streams.delete(call));
        call.on("close", () => this.streams.delete(call));
        if (first !== null) {
          setTimeout(() => {
            if (!call.cancelled) call.write(encodeX509Response(first));
          }, this.x509DelayMs);
        }
      },
    });
  }

  async start(): Promise<this> {
    await new Promise<void>((resolve, reject) => {
      this.server.bindAsync(this.endpoint, grpc.ServerCredentials.createInsecure(), (err) => {
        if (err) reject(err);
        else resolve();
      });
    });
    return this;
  }

  /** A new X.509 context on every open stream: a rotation. */
  push(r: FakeX509Response): void {
    for (const s of this.streams) s.write(encodeX509Response(r));
  }

  /** End every open stream with an error (the agent restarted). */
  breakStreams(code = grpc.status.UNAVAILABLE): void {
    for (const s of this.streams) s.emit("error", { code, details: "the agent went away" });
    this.streams.clear();
  }

  get openStreams(): number {
    return this.streams.size;
  }

  async close(): Promise<void> {
    for (const s of this.streams) s.end();
    await new Promise<void>((resolve) => { this.server.tryShutdown(() => { resolve(); }); });
    this.server.forceShutdown();
  }
}
