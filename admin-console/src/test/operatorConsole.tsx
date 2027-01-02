/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The console as one kind of administrator sees it, from the sign-in form on.
 *
 * What belongs to the installation (the process's log, the audit chains, the
 * restart and VACUUM, the connection pools, the schedulers) is shown to who
 * operates it, and the session says who that is. A test that writes the
 * signed-in administrator by hand proves the page and not the session: every
 * such test passed while no sign-in answer said it. Here the whole `<App />`
 * signs in over a stubbed `fetch` whose session answers are the ones the
 * Control Plane recorded (`tests/session_answers.py` there), and the
 * operator's routes refuse whoever the Control Plane refuses.
 *
 * Shared by the Community console's test and the Enterprise console's.
 */

import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';

import { act, cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { siblingForTest, skipped } from '../../scripts/sibling-repositories.mjs';
import App from '../App';
import type { AdminExtension } from '../app/extensions';
import { forgetChosenTenant } from '../components/common/chosenTenant';
import { forgetSession } from '../lib/gatewayApi/base';

type Answer = Record<string, unknown>;

/** What one administrator's browser was answered (`tests/session_answers.py`). */
export interface SessionAnswers {
    sign_in: Answer;
    challenge: Answer;
    second_factor: Answer;
    enrolment?: Answer;
    session: Answer;
    me: Answer;
}

/** The recorded answers in `file` of the Control Plane beside the console, by administrator; none where it is not there. */
export function recordedSessions(file: string, test: string): Partial<Record<string, SessionAnswers>> {
    const controlPlane = siblingForTest('control-plane', test);
    if (controlPlane === null) return {};
    const record = path.join(controlPlane, file);
    if (!existsSync(record)) {
        skipped(test, `the Control Plane has no ${file}`);
        return {};
    }
    return JSON.parse(readFileSync(record, 'utf8')) as Record<string, SessionAnswers>;
}

export interface Administrator {
    /** Absent where there is no Control Plane beside the console: its tests are skipped. */
    answers: SessionAnswers | undefined;
    /** Whether the Control Plane lets it operate the installation. Written here, not read from the answers. */
    operates: boolean;
    /** The address of its sign-in form. */
    address: `/${string}`;
    extensions: readonly AdminExtension[];
    /** What its extensions' routes answer, by path. */
    routes?: Readonly<Record<string, unknown>>;
    /** The routes of its extensions that only the operator is answered on. */
    operatorsRoutes?: RegExp;
    /** Routes that answer 503. */
    failing?: RegExp;
}

const NOW = '2026-12-01T00:00:00+00:00';
const pool = (kind: string) => ({
    kind, label: kind, size: null, checked_in: null, checked_out: null, overflow: null, saturation: null,
    client_count: null, recyclable: true, most_recent_latency_ms: null, detail: kind, observed_at: NOW,
});

/** The routes only the operator of the installation is answered on (403 for anyone else). */
const OPERATORS = /^\/v1\/admin\/(system\/logs|system\/connections|system\/tasks|audit\/chains)/;

const ANSWERS: Readonly<Record<string, unknown>> = {
    '/v1/admin/system/logs/levels': { items: [] },
    '/v1/admin/system/logs/tail/ticket': { ticket: 'ticket', expires_in: 30 },
    '/v1/admin/audit/chains': { chains: ['chain-1'], total: 1, limit: 50, offset: 0 },
    '/v1/admin/system/connections': { pools: [pool('postgres'), pool('redis')], generated_at: NOW },
    '/v1/admin/system/maintenance': { tenant_id: 't1', mode: 'off', maintenance_mode_at: null, maintenance_mode_by: null, drain_grace_secs: 60 },
    '/v1/admin/system/tasks': {
        items: [{
            scheduler_name: 'audit_export', paused: false, paused_at: null, paused_by: null, resumed_at: null, resumed_by: null,
            last_run_at: NOW, last_run_result: null, next_run_eta: null, state: 'running',
        }],
    },
    '/v1/admin/system/usage-dead-letters': { items: [], total: 0, open: 0, limit: 50, offset: 0 },
    '/v1/admin/tenants/current': { id: 't1', display_name: 'T1', features: {} },
    '/v1/admin/resource-groups/hierarchy-tree': { tree: [] },
};

type Way = 'a password' | 'a second factor' | 'an enrolment';

const server: { who: Administrator | null; way: Way; signedIn: boolean; asked: string[]; refused: string[] } = {
    who: null,
    way: 'a password',
    signedIn: false,
    asked: [],
    refused: [],
};

function answer(who: Administrator, url: URL): [number, unknown] {
    const { answers, operates } = who;
    if (!answers) throw new Error('no recorded session to answer with');
    const route = url.pathname;
    const issued = (session: Answer | undefined): [number, unknown] => {
        server.signedIn = true;
        return [200, session];
    };
    if (/^\/v1\/admin\/users\/(tenant|system)\/login$/.test(route)) {
        if (server.way === 'a second factor') return [200, answers.challenge];
        if (server.way === 'an enrolment') return [200, { requires_2fa_enrollment: true, enroll_with: ['passkey', 'totp'], admin_type: 'tenant', tenant_id: 't2', tenant_display_name: 'T2', admin: answers.challenge.admin }];
        return issued(answers.sign_in);
    }
    if (route === '/v1/admin/users/login/2fa') return issued(answers.second_factor);
    if (route === '/v1/admin/users/login/2fa/enroll/setup') return [200, { secret: 'JBSWY3DPEHPK3PXP', qr_code: 'data:image/png;base64,QQ==', provisioning_uri: 'otpauth://totp/x' }];
    if (route === '/v1/admin/users/login/2fa/enroll/verify') return issued(answers.enrolment);
    if (!server.signedIn) return [401, { detail: { code: 'session_required', message: 'Authentication token required: sign in.' } }];
    if (route === '/v1/admin/session') return [200, answers.session];
    if (route === '/v1/admin/users/me') return [200, answers.me];
    if (who.failing?.test(route)) return [503, { detail: 'Not now' }];
    if ((OPERATORS.test(route) || who.operatorsRoutes?.test(route)) && !operates) return [403, { detail: 'System administrator access required' }];
    // As `require_tenant_resource_access`: of no tenant, one is named.
    if (who.address === '/system' && route.startsWith('/v1/admin/system/') && !url.searchParams.get('tenant_id')) {
        return [400, { detail: 'System admins must specify tenant_id' }];
    }
    return [200, who.routes?.[route] ?? ANSWERS[route] ?? {}];
}

class QuietSocket {
    static readonly OPEN = 1;
    readyState = 0;
    onopen: unknown = null;
    onmessage: unknown = null;
    onerror: unknown = null;
    onclose: unknown = null;
    send(): void { /* nothing is tailed here */ }
    close(): void { /* nor closed */ }
}

const setUrl = (address: string) =>
    (window as unknown as { happyDOM: { setURL: (url: string) => void } }).happyDOM.setURL(new URL(address, window.location.origin).href);

/** Set the stub up around each test of the block it is called in. */
export function operatorConsoleSetup(): void {
    beforeEach(() => {
        Object.assign(server, { who: null, way: 'a password', signedIn: false, asked: [], refused: [] });
        forgetSession();
        forgetChosenTenant();
        localStorage.clear();
        vi.stubGlobal('WebSocket', QuietSocket);
        vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
            const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
            const method = (init?.method ?? 'GET').toUpperCase();
            const [status, body] = server.who ? answer(server.who, url) : [401, {}];
            const asked = `${method} ${url.pathname}${url.search}`;
            server.asked.push(asked);
            if (server.signedIn && status >= 400) server.refused.push(`${status} ${asked}`);
            return Promise.resolve(new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }));
        });
        for (const method of ['log', 'warn', 'error', 'info', 'debug'] as const) vi.spyOn(console, method).mockImplementation(() => {});
    });
    afterEach(() => {
        cleanup();
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
        setUrl('/');
    });
}

/** What the signed-in administrator's requests were refused, and every request sent. */
export const refused = (): readonly string[] => server.refused;
export const asked = (): readonly string[] => server.asked;

const type = (placeholder: string, value: string) => fireEvent.change(screen.getByPlaceholderText(placeholder), { target: { value } });
const shell = () => waitFor(() => expect(document.querySelector('.app-shell')).not.toBeNull());
export const sidebar = () => within(document.querySelector('.app-shell')?.firstElementChild as HTMLElement);

/** Let the reads a page has started, and what they set, finish. */
export async function settled(): Promise<void> {
    for (let i = 0; i < 5; i++) await act(() => new Promise((resolve) => setTimeout(resolve, 0)));
}

/** Sign `who` in through the console's own form. */
export async function signIn(who: Administrator, way: Way = 'a password'): Promise<void> {
    server.who = who;
    server.way = way;
    setUrl(who.address);
    render(<App extensions={who.extensions} />);
    type('Enter your username', await screen.findByPlaceholderText('Enter your username').then(() => 'admin'));
    type('Enter your password', 'secret');
    fireEvent.click(screen.getByRole('button', { name: /^Sign in/ }));
    if (way === 'a second factor') {
        await screen.findByPlaceholderText('000000');
        type('000000', '123456');
        fireEvent.click(screen.getByRole('button', { name: 'Verify and sign in' }));
    }
    if (way === 'an enrolment') {
        await screen.findByAltText('QR code for your authenticator app. The key below says the same.');
        type('000000', '123456');
        fireEvent.click(screen.getByRole('button', { name: 'Verify' }));
        fireEvent.click(await screen.findByRole('button', { name: 'Continue to the console' }));
    }
    await shell();
    await settled();
}

/** Load the page anew: the browser still holds the session. */
export async function reload(who: Administrator): Promise<void> {
    cleanup();
    forgetSession();
    render(<App extensions={who.extensions} />);
    await shell();
    await settled();
}

/** Open System from the sidebar, naming the tenant where the console asks which. */
export async function openSystem(): Promise<void> {
    fireEvent.click(sidebar().getByRole('button', { name: 'System' }));
    fireEvent.click(await sidebar().findByRole('button', { name: 'Maintenance' }));
    await settled();
    if (screen.queryByTestId('tenant-needed')) {
        await screen.findByRole('option', { name: 'T1 (t1)' });
        fireEvent.change(screen.getByLabelText('Tenant'), { target: { value: 't1' } });
        await settled();
    }
}

/**
 * Each page of the System console with something of the installation on it:
 * what the operator gets there, and what tells anyone else whose it is
 * (null: the element is absent, and the page says so in its introduction).
 * A page that is the installation's as a whole (`whole`) has no tab for anyone else.
 */
export const SYSTEM_PAGES: ReadonlyArray<{ page: string; tab: string; operators: readonly string[]; explains: string | null; whole?: true }> = [
    { page: 'Logs', tab: 'logs', operators: ['system-logs-levels', 'system-logs-tail'], explains: 'system-logs-operator-only', whole: true },
    { page: 'Audit Chains', tab: 'chains', operators: ['system-chains-pane', 'chain-chain-1'], explains: 'system-chains-operator-only' },
    { page: 'Maintenance', tab: 'maintenance', operators: ['system-maintenance-restart-card', 'system-maintenance-vacuum-card'], explains: 'system-maintenance-operator-only' },
    { page: 'Connections', tab: 'connections', operators: ['system-connections-recycle-postgres', 'system-connections-recycle-redis'], explains: 'system-connections-operator-only', whole: true },
    { page: 'Background Tasks', tab: 'tasks', operators: ['system-tasks-table'], explains: 'system-tasks-operator-only', whole: true },
    { page: 'Usage Dead Letters', tab: 'usage-dead-letters', operators: ['udl-unattributed'], explains: null },
];

/** Open one page of the System console and hold it to what `operates` says. */
async function holds({ page, tab, operators, explains, whole }: (typeof SYSTEM_PAGES)[number], operates: boolean): Promise<void> {
    if (whole) {
        expect(screen.queryAllByTestId(`system-tab-${tab}`)).toHaveLength(operates ? 1 : 0);
        expect(sidebar().queryAllByRole('button', { name: page })).toHaveLength(operates ? 1 : 0);
        if (!operates) return;
    }
    fireEvent.click(screen.getByTestId(`system-tab-${tab}`));
    await settled();
    const all = explains ? [...operators, explains] : operators;
    expect(all.filter((id) => screen.queryByTestId(id) !== null)).toEqual(operates ? operators : all.filter((id) => id === explains));
}

/** The pages of the System console, for `who`, however its session began. */
export function describeSystemPages(name: string, who: Administrator): void {
    describe.skipIf(!who.answers)(`${name}: the System console`, () => {
        operatorConsoleSetup();

        it.each(SYSTEM_PAGES)('$page, as soon as it is signed in', async (page) => {
            await signIn(who);
            await openSystem();
            await holds(page, who.operates);
            expect(refused()).toEqual([]);
        });

        const ways: Way[] = who.answers?.enrolment ? ['a second factor', 'an enrolment'] : ['a second factor'];
        it.each(ways)('every page, signed in with %s', async (way) => {
            await signIn(who, way);
            await openSystem();
            for (const page of SYSTEM_PAGES) await holds(page, who.operates);
            expect(refused()).toEqual([]);
        });

        it('every page, after the page is loaded anew', async () => {
            await signIn(who);
            await reload(who);
            await openSystem();
            for (const page of SYSTEM_PAGES) await holds(page, who.operates);
            expect(refused()).toEqual([]);
        });
    });
}
