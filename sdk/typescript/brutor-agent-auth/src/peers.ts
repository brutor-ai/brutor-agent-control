/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The optional peer packages, loaded when a source needs them, with the install line when absent. */

import { WorkloadTokenError } from "./errors.js";

export async function loadPeer<T>(load: () => Promise<T>, what: string, install: string): Promise<T> {
  try {
    return await load();
  } catch {
    throw new WorkloadTokenError(`${what}: npm install ${install}`);
  }
}
