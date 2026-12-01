/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The container's log as JSON lines (`BRUTOR_LOG_JSON_ENABLED`), end to end
 * short of nginx itself.
 *
 * `docker-entrypoint.sh` writes nginx's logging (`logging-main.conf`,
 * `logging-http.conf`, both included by `nginx.conf`) as text or JSON, and in
 * JSON mode turns nginx's text error log into JSON lines through
 * `nginx-error-log.awk`. This runs the real script with a stand-in `nginx`,
 * runs the real converter with this machine's awk, and checks the access-log
 * format is a JSON template. (The container image's own run, with nginx and
 * busybox awk, is recorded in the stream's logs.) Both images, Community and
 * Enterprise, run the same script and the same converter.
 */

import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import { readRegistry } from '../../scripts/tool-env.mjs';

const ROOT = path.resolve(__dirname, '..', '..');
const SCRIPT = path.join(ROOT, 'docker-entrypoint.sh');
const AWK = path.join(ROOT, 'nginx-error-log.awk');
const IN_IMAGE = {
    webRoot: '/usr/share/nginx/html',
    confDir: '/etc/nginx/conf.d',
    pipe: '/tmp/brutor-nginx-error.pipe',
    awk: '/usr/local/lib/brutor/nginx-error-log.awk',
};

const created: string[] = [];
afterEach(() => {
    for (const dir of created.splice(0)) rmSync(dir, { recursive: true, force: true });
});

interface Run {
    status: number | null;
    stdout: string;
    stderr: string;
    nginxArgs: string[] | null;
    main: string | null;
    http: string | null;
}

/** Run the entrypoint with `env`; the stand-in nginx records its arguments and writes `nginxSays` to stderr. */
function start(env: Record<string, string>, nginxSays = ''): Run {
    const dir = mkdtempSync(path.join(tmpdir(), 'admin-logjson-'));
    created.push(dir);
    const paths = {
        webRoot: path.join(dir, 'html'),
        confDir: path.join(dir, 'conf.d'),
        pipe: path.join(dir, 'error.pipe'),
        awk: AWK,
    };
    const bin = path.join(dir, 'bin');
    for (const d of [bin, paths.webRoot, paths.confDir]) mkdirSync(d);
    const args = path.join(dir, 'nginx-args');
    writeFileSync(
        path.join(bin, 'nginx'),
        `#!/bin/sh\nprintf '%s\\n' "$@" > "${args}"\nprintf '%s' '${nginxSays.replace(/'/g, "'\\''")}' >&2\nexit 0\n`,
    );
    chmodSync(path.join(bin, 'nginx'), 0o755);
    let source = readFileSync(SCRIPT, 'utf8');
    for (const key of Object.keys(IN_IMAGE) as (keyof typeof IN_IMAGE)[]) {
        expect(source, `the script names ${IN_IMAGE[key]}`).toContain(IN_IMAGE[key]);
        source = source.split(IN_IMAGE[key]).join(paths[key]);
    }
    // The security headers the script renders first, into a stand-in of
    // nginx's directory (securityHeaders.test.ts covers them).
    const nginxDir = path.join(dir, 'nginx');
    mkdirSync(path.join(nginxDir, 'conf.d'), { recursive: true });
    writeFileSync(
        path.join(nginxDir, 'security-headers.conf.template'),
        readFileSync(path.join(ROOT, 'nginx-security-headers.conf'), 'utf8'),
    );
    expect(source).toContain('NGINX_DIR=/etc/nginx\n');
    source = source.split('NGINX_DIR=/etc/nginx\n').join(`NGINX_DIR=${nginxDir}\n`);
    const script = path.join(dir, 'entrypoint.sh');
    writeFileSync(script, source);
    const result = spawnSync('/bin/sh', [script], { env: { PATH: `${bin}:/usr/bin:/bin`, ...env }, encoding: 'utf8' });
    const read = (file: string) => (existsSync(file) ? readFileSync(file, 'utf8') : null);
    const nginxArgs = read(args);
    return {
        status: result.status,
        stdout: result.stdout,
        stderr: result.stderr,
        nginxArgs: nginxArgs === null ? null : nginxArgs.trim().split('\n'),
        main: read(path.join(paths.confDir, 'logging-main.conf')),
        http: read(path.join(paths.confDir, 'logging-http.conf')),
    };
}

const jsonLines = (text: string) =>
    text
        .split('\n')
        .filter((line) => line.trim() !== '')
        .map((line) => JSON.parse(line) as Record<string, unknown>);

/** The access-log format of `http`, with each nginx variable given a value as nginx would write it under escape=json. */
function renderAccessLine(http: string, values: Record<string, string>): string {
    const format = /log_format brutor_json escape=json ((?:'[^']*'\s*)+);/.exec(http);
    expect(format, 'a JSON access-log format').not.toBeNull();
    const template = [...format![1].matchAll(/'([^']*)'/g)].map((m) => m[1]).join('');
    return template.replace(/\$([a-z_0-9]+)/g, (_, name: string) => {
        expect(values, `a value for $${name}`).toHaveProperty(name);
        return JSON.stringify(values[name]).slice(1, -1);
    });
}

describe('the JSON log switch of the Admin Console container', () => {
    it('writes nginx text logs when it is off or unset', () => {
        const envs: Record<string, string>[] = [{}, { BRUTOR_LOG_JSON_ENABLED: 'false' }, { BRUTOR_LOG_JSON_ENABLED: 'OFF' }, { BRUTOR_LOG_JSON_ENABLED: '' }];
        for (const env of envs) {
            const run = start(env);
            expect(run.status).toBe(0);
            expect(run.main).toContain('error_log /var/log/nginx/error.log warn;');
            expect(run.http).toContain('log_format main ');
            expect(run.http).toContain('access_log /var/log/nginx/access.log main;');
            expect(run.nginxArgs).toEqual(['-g', 'daemon off;']);
            expect(run.stdout).toContain('Brutor Agent Control Admin Console: writing the configuration');
            expect(() => {
                JSON.parse(run.stdout.split('\n')[0]);
            }).toThrow();
        }
    });

    it.each(['true', 'TRUE', '1', 'yes', 'on'])('writes JSON lines when it is %s', (value) => {
        const run = start({ BRUTOR_LOG_JSON_ENABLED: value });
        expect(run.status).toBe(0);
        // The script's own lines.
        const own = jsonLines(run.stdout);
        expect(own.length).toBeGreaterThan(2);
        for (const line of own) {
            expect(line).toMatchObject({ level: 'INFO', logger: 'admin-console.entrypoint' });
            expect(line.timestamp).toMatch(/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
        }
        expect(own.map((line) => line.message)).toContain('  Log: JSON lines');
        // nginx: its error log on stderr, stderr through the converter.
        expect(run.main).toBe('error_log stderr warn;\n');
        expect(run.nginxArgs).toEqual(['-e', 'stderr', '-g', 'daemon off;']);
        expect(run.http).toContain('access_log /dev/stdout brutor_json;');
    });

    it('stops the container on a value that is not a switch', () => {
        const run = start({ BRUTOR_LOG_JSON_ENABLED: 'maybe' });
        expect(run.status).toBe(1);
        expect(run.nginxArgs).toBeNull();
        expect(run.stderr).toContain('BRUTOR_LOG_JSON_ENABLED must be one of true, false, 1, 0, yes, no, on, off');
    });

    it('quotes what the script says', () => {
        const run = start({ BRUTOR_LOG_JSON_ENABLED: 'true', BRUTOR_GATEWAY_PUBLIC_URL: 'https://a"b\\c' });
        const tenant = jsonLines(run.stdout).find((line) => String(line.message).includes('Core Gateway'));
        expect(tenant?.message).toBe('  Core Gateway:  https://a"b\\c');
    });

    it("turns what nginx writes to stderr into JSON lines, without repeating a message", () => {
        const run = start(
            { BRUTOR_LOG_JSON_ENABLED: 'true' },
            '2026/11/23 14:02:11 [warn] 1#1: the "user" directive is ignored\nnginx: [warn] the "user" directive is ignored\n',
        );
        expect(run.status).toBe(0);
        expect(jsonLines(run.stderr)).toEqual([
            {
                timestamp: '2026-11-23T14:02:11Z',
                level: 'WARNING',
                logger: 'admin-console.nginx',
                message: 'the "user" directive is ignored',
            },
        ]);
    });

    it('logs the path without its query, and the format is a JSON template', () => {
        const http = start({ BRUTOR_LOG_JSON_ENABLED: 'true' }).http ?? '';
        expect(http).toMatch(/map \$request_uri \$brutor_path \{\s*~\^\(\?<path>\[\^\?\]\*\) \$path;\s*\}/);
        expect(http).not.toMatch(/\$request_uri"|\$args|\$query_string|\$request"/);
        const line = renderAccessLine(http, {
            time_iso8601: '2026-11-23T14:02:11+00:00',
            request_method: 'GET',
            brutor_path: '/tenants/"x"\\y',
            status: '200',
            remote_addr: '10.0.0.1',
            server_protocol: 'HTTP/1.1',
            body_bytes_sent: '512',
            request_time: '0.004',
            http_referer: '',
            http_user_agent: 'Mozilla/5.0 "quoted"',
            http_x_forwarded_for: '',
            request_id: '4ce1ccfc59b5a4b980d0808249a557ea',
        });
        expect(JSON.parse(line)).toEqual({
            timestamp: '2026-11-23T14:02:11+00:00',
            level: 'INFO',
            logger: 'admin-console.access',
            message: 'GET /tenants/"x"\\y 200',
            remote_addr: '10.0.0.1',
            method: 'GET',
            path: '/tenants/"x"\\y',
            protocol: 'HTTP/1.1',
            status: 200,
            body_bytes_sent: 512,
            request_time: 0.004,
            referer: '',
            user_agent: 'Mozilla/5.0 "quoted"',
            x_forwarded_for: '',
            request_id: '4ce1ccfc59b5a4b980d0808249a557ea',
        });
    });
});

describe('the error-log converter', () => {
    const convert = (input: string) => {
        const result = spawnSync('awk', ['-f', AWK], { input, encoding: 'utf8' });
        expect(result.status).toBe(0);
        expect(result.stdout).toBe('');
        return jsonLines(result.stderr);
    };

    it('maps every nginx level', () => {
        const levels = { debug: 'DEBUG', info: 'INFO', notice: 'INFO', warn: 'WARNING', error: 'ERROR', crit: 'CRITICAL', alert: 'CRITICAL', emerg: 'CRITICAL' };
        const input = Object.keys(levels).map((name, i) => `2026/11/23 14:02:1${i} [${name}] 7#7: m${i}\n`).join('');
        expect(convert(input).map((line) => line.level)).toEqual(Object.values(levels));
    });

    it('escapes quotes, backslashes and control characters', () => {
        const message = 'a "q" \\ b\tc\u0001d\u001fe é';
        const [line] = convert(`2026/11/23 14:02:11 [error] 7#7: *3 ${message}\n`);
        expect(line.message).toBe(`*3 ${message}`);
    });

    it('keeps a line that is not nginx-shaped, whole, at INFO', () => {
        expect(convert('something else entirely\n')).toEqual([
            { level: 'INFO', logger: 'admin-console.nginx', message: 'something else entirely' },
        ]);
    });

    it('keeps a start-up message nginx wrote before its error log was open', () => {
        expect(convert('nginx: [emerg] bind() to 0.0.0.0:3002 failed\n')).toEqual([
            { level: 'CRITICAL', logger: 'admin-console.nginx', message: 'bind() to 0.0.0.0:3002 failed' },
        ]);
    });
});

describe('the image and the configuration carry the switch', () => {
    it('nginx.conf includes both generated files and writes no log of its own', () => {
        const conf = readFileSync(path.join(ROOT, 'nginx.conf'), 'utf8');
        expect(conf).toContain('include /etc/nginx/conf.d/logging-main.conf;');
        expect(conf).toContain('include /etc/nginx/conf.d/logging-http.conf;');
        expect(conf).not.toMatch(/^\s*(error_log|log_format)\b/m);
        expect(conf.match(/^\s*access_log\s+(?!off;).*$/gm)).toBeNull();
    });

    it.each(['Dockerfile', path.join('enterprise', 'Dockerfile')].filter((file) => existsSync(path.join(ROOT, file))))(
        '%s copies the converter where the script runs it from',
        (file) => {
            const dockerfile = readFileSync(path.join(ROOT, file), 'utf8');
            expect(dockerfile).toContain(`COPY admin-console/nginx-error-log.awk ${IN_IMAGE.awk}`);
        },
    );

    it("the script reads every variable the registry says the container reads", () => {
        const source = readFileSync(SCRIPT, 'utf8');
        expect((readRegistry('community')?.variables ?? []).filter((v) => v.read_by === 'container').map((v) => v.name)).toContain('BRUTOR_LOG_JSON_ENABLED');
        for (const variable of (readRegistry('community')?.variables ?? []).filter((v) => v.read_by === 'container')) {
            expect(source).toContain(`\${${variable.name}`);
        }
    });
});
