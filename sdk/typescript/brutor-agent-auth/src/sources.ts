/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Where a workload token comes from. Each source returns the platform's own credential for the
 * configured audience: a JWT, or for AWS a signed `sts:GetCallerIdentity` request encoded as the
 * exchange's subject token.
 */

import { readFile } from "node:fs/promises";

import { encodeSubjectToken, signedGetCallerIdentity } from "./aws.js";
import { readEnv } from "./env.js";
import { WorkloadTokenError } from "./errors.js";
import { type Answer, request } from "./http.js";
import { fetchJwtSvid } from "./spiffe/client.js";

export const SOURCES = ["spiffe", "file", "github_actions", "gcp", "entra", "aws"] as const;
export type Source = (typeof SOURCES)[number];
/** Credentials that authenticate only at the token exchange. */
export const EXCHANGE_ONLY: readonly Source[] = ["entra", "aws"];

/** The metadata endpoints. Tests point them at a local server; not part of the package's API. */
export const endpoints = {
  gcpIdentityUrl: "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/identity",
  entraImdsUrl: "http://169.254.169.254/metadata/identity/oauth2/token",
};

export interface Settings {
  source: Source;
  audience: string;
  timeoutMs: number;
  tokenFile?: string;
  spiffeSocket?: string;
  entraResource?: string;
  awsServerId?: string;
  awsRegion: string | undefined;
  awsStsFips: boolean;
}

export function isSource(value: unknown): value is Source {
  return typeof value === "string" && (SOURCES as readonly string[]).includes(value);
}

/** The source the environment names. Never probes the network: cloud sources are chosen explicitly. */
export function detect(): Source {
  if (readEnv("SPIFFE_ENDPOINT_SOCKET")) return "spiffe";
  if (readEnv("BRUTOR_WORKLOAD_TOKEN_FILE")) return "file";
  if (readEnv("ACTIONS_ID_TOKEN_REQUEST_URL") && readEnv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")) return "github_actions";
  throw new WorkloadTokenError("no workload identity source found; set source");
}

/** A query string as Python's `urlencode(..., quote_via=quote)` writes it: spaces as %20. */
function query(params: Record<string, string>): string {
  return Object.entries(params)
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v).replace(/[!'()*]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase())}`)
    .join("&");
}

export async function fetchCredential(s: Settings): Promise<string> {
  switch (s.source) {
    case "spiffe":
      return fetchJwtSvid(s.spiffeSocket ?? "", s.audience, s.timeoutMs);
    case "file":
      return file(s);
    case "github_actions":
      return githubActions(s);
    case "gcp":
      return gcp(s);
    case "entra":
      return entra(s);
    case "aws":
      return encodeSubjectToken(await signedGetCallerIdentity({ serverId: s.awsServerId ?? "", region: s.awsRegion, fips: s.awsStsFips }));
  }
}

async function file(s: Settings): Promise<string> {
  let token: string;
  try {
    token = (await readFile(s.tokenFile ?? "", "utf8")).trim();
  } catch (e) {
    const code = (e as { code?: unknown }).code;
    throw new WorkloadTokenError(`the token file cannot be read (${typeof code === "string" ? code : "Error"})`);
  }
  if (!token) throw new WorkloadTokenError("the token file is empty");
  return token;
}

async function githubActions(s: Settings): Promise<string> {
  const url = readEnv("ACTIONS_ID_TOKEN_REQUEST_URL");
  const bearer = readEnv("ACTIONS_ID_TOKEN_REQUEST_TOKEN");
  if (!url || !bearer) {
    throw new WorkloadTokenError(
      "the github_actions source needs ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN (the job needs permissions: id-token: write)",
    );
  }
  const what = "GitHub Actions token endpoint";
  const answer = await request("GET", `${url}${url.includes("?") ? "&" : "?"}${query({ audience: s.audience })}`, {
    what,
    timeoutMs: s.timeoutMs,
    headers: { Authorization: `bearer ${bearer}`, Accept: "application/json" },
  });
  return jsonMember(answer, "value", what);
}

async function gcp(s: Settings): Promise<string> {
  const what = "GCP metadata server";
  const answer = await request("GET", `${endpoints.gcpIdentityUrl}?${query({ audience: s.audience, format: "full" })}`, {
    what,
    timeoutMs: s.timeoutMs,
    headers: { "Metadata-Flavor": "Google" },
    direct: true,
  });
  ok(answer, what);
  const token = answer.body.toString("utf8").trim();
  if (!token) throw new WorkloadTokenError("the GCP metadata server gave no identity token");
  return token;
}

async function entra(s: Settings): Promise<string> {
  const endpoint = readEnv("IDENTITY_ENDPOINT");
  const header = readEnv("IDENTITY_HEADER");
  const resource = s.entraResource ?? "";
  if (endpoint && header) {
    const what = "managed identity endpoint";
    const answer = await request("GET", `${endpoint}?${query({ resource, "api-version": "2019-08-01" })}`, {
      what,
      timeoutMs: s.timeoutMs,
      headers: { "X-IDENTITY-HEADER": header },
    });
    return jsonMember(answer, "access_token", what);
  }
  const what = "Azure instance metadata service";
  const answer = await request("GET", `${endpoints.entraImdsUrl}?${query({ "api-version": "2018-02-01", resource })}`, {
    what,
    timeoutMs: s.timeoutMs,
    headers: { Metadata: "true" },
    direct: true,
  });
  return jsonMember(answer, "access_token", what);
}

function ok(answer: Answer, what: string): void {
  if (answer.status !== 200) throw new WorkloadTokenError(`the ${what} answered HTTP ${answer.status}`, { status: answer.status });
}

function jsonMember(answer: Answer, member: string, what: string): string {
  ok(answer, what);
  let body: unknown;
  try {
    body = JSON.parse(answer.body.toString("utf8"));
  } catch {
    throw new WorkloadTokenError(`the ${what}'s answer is not JSON`);
  }
  const value = body !== null && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>)[member] : undefined;
  if (typeof value !== "string" || !value) throw new WorkloadTokenError(`the ${what}'s answer has no ${member}`);
  return value;
}
