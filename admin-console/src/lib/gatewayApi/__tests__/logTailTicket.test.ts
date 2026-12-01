/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The log tail opens with a ticket, never with the session.
 *
 * `openLogsWebSocket` asks `POST /v1/admin/system/logs/tail/ticket` for a
 * single-use ticket and opens `/v1/admin/system/logs/tail?ticket=…`. The
 * ticket request goes with the session cookie and the CSRF token; nothing
 * of the session appears in the address of the socket.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { GatewayApiClient } from '../../gatewayApiClient';
import { forgetSession, holdSession } from '../base';

const CSRF = 'csrf-of-the-session';

const sent: Array<{ method: string; url: string; credentials: RequestCredentials | undefined; csrf: string | undefined }> = [];
const opened: string[] = [];

class FakeWebSocket {
    constructor(url: string) {
        opened.push(url);
    }
}

let client: GatewayApiClient;

beforeEach(() => {
    sent.length = 0;
    opened.length = 0;
    vi.stubGlobal(
        'fetch',
        vi.fn((url: unknown, init?: RequestInit) => {
            const headers = (init?.headers ?? {}) as Record<string, string>;
            sent.push({ method: init?.method ?? 'GET', url: String(url), credentials: init?.credentials, csrf: headers['X-CSRF-Token'] });
            return Promise.resolve(
                new Response(JSON.stringify({ ticket: 'tk-1/+=', expires_in: 30 }), {
                    status: 201,
                    headers: { 'Content-Type': 'application/json' },
                }),
            );
        }),
    );
    vi.stubGlobal('WebSocket', FakeWebSocket);
    client = new GatewayApiClient('https://cp.test', () => {});
    holdSession(CSRF, null);
});

afterEach(() => {
    forgetSession();
    vi.unstubAllGlobals();
});

describe('opening the log tail', () => {
    it('asks for a ticket with the session, then opens the socket with the ticket alone', async () => {
        const socket = await client.openLogsWebSocket('warning', 'guardrails');

        expect(socket).toBeInstanceOf(FakeWebSocket);
        expect(sent).toEqual([
            { method: 'POST', url: 'https://cp.test/v1/admin/system/logs/tail/ticket', credentials: 'include', csrf: CSRF },
        ]);
        expect(opened).toEqual(['wss://cp.test/v1/admin/system/logs/tail?ticket=tk-1%2F%2B%3D&level=warning&module=guardrails']);
        expect(opened[0]).not.toContain(CSRF);
        expect(opened[0]).not.toContain('token=');
    });

    it('opens nothing without a session', async () => {
        forgetSession();
        expect(await client.openLogsWebSocket()).toBeNull();
        expect(sent).toEqual([]);
        expect(opened).toEqual([]);
    });
});
