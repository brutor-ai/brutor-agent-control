/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Workload identity for agents calling Brutor Agent Control.
 *
 *     import { WorkloadAuth } from "@brutor-ai/agent-auth";
 *
 *     const auth = new WorkloadAuth({ audience: "brutor" });
 *     await fetch(url, { headers: await auth.headers(), method: "POST", body });
 *
 * The token comes from the platform the agent runs on (SPIFFE, a Kubernetes projected token, GitHub
 * Actions, GCP, Microsoft Entra or AWS IAM), optionally exchanged at the gateway for a short-lived
 * Brutor token. No secret is stored in the agent. With `dpop: true` the Brutor token is bound to a
 * key pair held in memory and every request proves the key (RFC 9449); with `mtls: true` the agent
 * presents its SPIFFE X.509-SVID on every connection.
 */

export { WorkloadAuth, workloadToken } from "./auth.js";
export type { HeaderSource, RequestTarget, Source, TlsOptions, WorkloadAuthOptions } from "./auth.js";
export { WorkloadTokenError } from "./errors.js";
export type { WorkloadTokenErrorDetails } from "./errors.js";

export const VERSION = "0.2.0";
