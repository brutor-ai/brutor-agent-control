/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** The Live runs view (Mission Control → Live runs, an AI System's Runs tab). */

/** The permission that stops a run (separate from reading runs). */
export const RUN_ABORT = 'run:abort';

/** How often the list is read again while it is open. */
export const LIVE_RUNS_REFRESH_MS = 10_000;

/** How far back a run's last step may be and still count as live. */
export const LIVE_WINDOWS: { seconds: number; label: string }[] = [
    { seconds: 1800, label: 'Last step within 30 minutes' },
    { seconds: 7200, label: 'Last step within 2 hours' },
    { seconds: 86400, label: 'Last step within 24 hours' },
];
