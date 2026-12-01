/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// Every test starts from none of the variables the helper or the AWS credential chain could read,
// the real clock, an empty set of shared instances and a log sink the test can read.

import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach } from "vitest";

import { resetShared } from "../src/auth.js";
import { setClock } from "../src/clock.js";
import { setLogSink } from "../src/log.js";

export const ENV_NAMES = [
  "SPIFFE_ENDPOINT_SOCKET",
  "BRUTOR_WORKLOAD_TOKEN_FILE",
  "BRUTOR_WORKLOAD_SOURCE",
  "BRUTOR_GATEWAY_URL",
  "BRUTOR_GATEWAY_PUBLIC_URL",
  "BRUTOR_GATEWAY_CA_FILE",
  "BRUTOR_GATEWAY_SPIFFE_ID",
  "BRUTOR_WORKLOAD_TIMEOUT_SECS",
  "BRUTOR_TENANT_ID",
  "BRUTOR_RESOURCE_GROUP",
  "BRUTOR_ENTRA_RESOURCE",
  "BRUTOR_AWS_SERVER_ID",
  "BRUTOR_AWS_STS_FIPS_ENABLED",
  "ACTIONS_ID_TOKEN_REQUEST_URL",
  "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
  "IDENTITY_ENDPOINT",
  "IDENTITY_HEADER",
  "AWS_REGION",
  "AWS_DEFAULT_REGION",
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_SESSION_TOKEN",
  "AWS_PROFILE",
  "AWS_DEFAULT_PROFILE",
  "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
  "AWS_CONTAINER_CREDENTIALS_FULL_URI",
  "AWS_WEB_IDENTITY_TOKEN_FILE",
  "AWS_ROLE_ARN",
  "HTTP_PROXY",
  "HTTPS_PROXY",
  "http_proxy",
  "https_proxy",
  "NODE_USE_ENV_PROXY",
];

export interface LogLine {
  level: "debug" | "warn";
  message: string;
}

export const logs: LogLine[] = [];
const saved = new Map<string, string | undefined>();

beforeEach(() => {
  saved.clear();
  for (const name of [...ENV_NAMES, "AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE", "AWS_EC2_METADATA_DISABLED"]) {
    saved.set(name, process.env[name]);
    delete process.env[name];
  }
  // The AWS credential chain must never read the developer's own files or a metadata service.
  const dir = mkdtempSync(join(tmpdir(), "brutor-auth-aws-"));
  process.env["AWS_CONFIG_FILE"] = join(dir, "no-aws-config");
  process.env["AWS_SHARED_CREDENTIALS_FILE"] = join(dir, "no-aws-credentials");
  process.env["AWS_EC2_METADATA_DISABLED"] = "true";
  logs.length = 0;
  setLogSink((level, message) => logs.push({ level, message }));
  setClock(null);
  resetShared();
});

afterEach(() => {
  for (const [name, value] of saved) {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  }
  setClock(null);
  setLogSink(null);
});
