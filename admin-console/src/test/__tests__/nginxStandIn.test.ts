/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import { writeNginxStandIn } from '../nginxStandIn';

const created: string[] = [];
afterEach(() => {
    for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true });
});

describe('the stand-in nginx of the entrypoint tests', () => {
    it('runs, with the arguments, where the entrypoint starts nginx, and is no new program', () => {
        const dir = mkdtempSync(path.join(tmpdir(), 'admin-nginx-stand-in-'));
        created.push(dir);
        const args = path.join(dir, 'args');
        writeNginxStandIn(dir, `printf '%s\\n' "$@" > "${args}"\nexit 0\n`);
        // The entrypoint's last line, run as the image runs it: sh finds nginx on PATH and execs it.
        const run = spawnSync('/bin/sh', ['-c', 'exec nginx -g "daemon off;"'], { env: { PATH: `${dir}:/usr/bin:/bin` }, encoding: 'utf8' });
        expect({ status: run.status, stderr: run.stderr }).toEqual({ status: 0, stderr: '' });
        expect(readFileSync(args, 'utf8')).toBe('-g\ndaemon off;\n');
        // No #! line: the kernel does not start it as a program of its own; /bin/sh runs it.
        expect(readFileSync(path.join(dir, 'nginx'), 'utf8')).not.toMatch(/^#!/);
    });

    it('refuses a body with a #! line', () => {
        expect(() => writeNginxStandIn(tmpdir(), '#!/bin/sh\nexit 0\n')).toThrow('no #! line');
    });
});
