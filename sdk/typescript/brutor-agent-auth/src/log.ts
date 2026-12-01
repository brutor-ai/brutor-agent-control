/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The helper's only output. Debug lines go to `NODE_DEBUG=brutor-auth`; warnings are process
 * warnings (`process.on("warning")`, printed by Node unless `--no-warnings`). No line ever carries a
 * token, a proof, a key or a credential: callers pass literal text and non-secret values only.
 */

import { debuglog } from "node:util";

export type LogLevel = "debug" | "warn";
type Sink = (level: LogLevel, message: string) => void;

const debug = debuglog("brutor-auth");

const defaultSink: Sink = (level, message) => {
  if (level === "debug") debug("%s", message);
  else process.emitWarning(message, { code: "BRUTOR_AUTH" });
};

let sink: Sink = defaultSink;

export const log = {
  debug(message: string): void {
    sink("debug", message);
  },
  warn(message: string): void {
    sink("warn", message);
  },
};

/** Tests read what the helper writes; `null` restores the default. Not part of the package's API. */
export function setLogSink(next: Sink | null): void {
  sink = next ?? defaultSink;
}
