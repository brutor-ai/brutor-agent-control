/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

export interface WorkloadTokenErrorDetails {
  brutorCode?: string | undefined;
  error?: string | undefined;
  status?: number | undefined;
}

/**
 * No valid token could be had.
 *
 * `brutorCode` is the gateway's code when the token exchange refused the request (for example
 * `subject_token_invalid`), `error` its OAuth error and `status` the HTTP status. The message never
 * contains a token, a proof, a signed request or a credential.
 */
export class WorkloadTokenError extends Error {
  readonly brutorCode: string | undefined;
  readonly error: string | undefined;
  readonly status: number | undefined;

  constructor(message: string, details: WorkloadTokenErrorDetails = {}) {
    super(message);
    this.name = "WorkloadTokenError";
    this.brutorCode = details.brutorCode;
    this.error = details.error;
    this.status = details.status;
  }

  toJSON(): Record<string, unknown> {
    return { name: this.name, message: this.message, brutorCode: this.brutorCode, error: this.error, status: this.status };
  }
}
