/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The stand-in `nginx` that the entrypoint tests put first on the script's
 * PATH: `docker-entrypoint.sh` ends with `exec nginx`, and the stand-in runs
 * in its place.
 *
 * The stand-in is a shell script with no `#!` line. The kernel will not run
 * such a file (ENOEXEC), so `/bin/sh` runs it itself, as POSIX requires of a
 * shell; no new program is started. A `#!` file would be one: macOS checks
 * every new program the first time it runs, and on a machine that is
 * building (where every build script and test binary is a new program too)
 * that check waits its turn for seconds, at times for longer than a test's
 * time limit. A test that wrote one stand-in per run then timed out under
 * load and passed alone.
 */

import { chmodSync, writeFileSync } from 'node:fs';
import path from 'node:path';

/** Write the stand-in `nginx` into `bin`: the shell commands of `body`, run when the entrypoint starts nginx. */
export function writeNginxStandIn(bin: string, body: string): void {
    if (body.startsWith('#!')) throw new Error('the stand-in nginx is run by /bin/sh: give it no #! line');
    const file = path.join(bin, 'nginx');
    writeFileSync(file, `# A test's stand-in nginx, run by /bin/sh (src/test/nginxStandIn.ts).\n${body}`);
    chmodSync(file, 0o755);
}
