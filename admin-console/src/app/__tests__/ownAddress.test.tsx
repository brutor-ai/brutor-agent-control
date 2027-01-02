/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A console that is served with its Control Plane at one address
 * (`BRUTOR_CONTROL_PLANE_PUBLIC_URL` is `/`): it calls the address it is
 * served at, asks it whose it is, and asks nobody for a tenant there. A
 * console that was given an address asks nothing.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen, waitFor } from '@testing-library/react';

interface HappyWindow {
    happyDOM: { setURL: (url: string) => void };
}
type Runtime = Record<string, string> | undefined;

const setRuntime = (value: Runtime) => {
    (window as unknown as { _env_: Runtime })._env_ = value;
};
const before = window.location.href;
const OWN = { BRUTOR_CONTROL_PLANE_PUBLIC_URL: '/', BRUTOR_GATEWAY_PUBLIC_URL: 'https://{name}.gw.cloud.example' };

async function load(runtime: Runtime, url = 'https://acme.cloud.example/') {
    vi.resetModules();
    setRuntime(runtime);
    (window as unknown as HappyWindow).happyDOM.setURL(url);
    return { ...(await import('../../env')), ...(await import('../ownAddress')) };
}

const answers = (status: number, body: unknown) =>
    vi.fn(() => Promise.resolve(new Response(typeof body === 'string' ? body : JSON.stringify(body), { status })));

beforeEach(() => vi.stubGlobal('fetch', vi.fn()));
afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    setRuntime(undefined);
    (window as unknown as HappyWindow).happyDOM.setURL(before);
    vi.resetModules();
});

describe('the addresses of a console that shares one with its Control Plane', () => {
    it('are its own, and the gateway\'s of the same name', async () => {
        const { env, apiUrl } = await load(OWN);
        expect(env.BRUTOR_CONTROL_PLANE_PUBLIC_URL).toBe('https://acme.cloud.example');
        expect(apiUrl('/v1/admin/session')).toBe('https://acme.cloud.example/v1/admin/session');
        expect(env.BRUTOR_GATEWAY_PUBLIC_URL).toBe('https://acme.gw.cloud.example');
        const other = await load(OWN, 'https://bravo.cloud.example/device?user_code=X');
        expect(other.env.BRUTOR_CONTROL_PLANE_PUBLIC_URL).toBe('https://bravo.cloud.example');
        expect(other.env.BRUTOR_GATEWAY_PUBLIC_URL).toBe('https://bravo.gw.cloud.example');
    });

    it('are what the container was given anywhere else, letter for letter', async () => {
        const { env } = await load({
            BRUTOR_CONTROL_PLANE_PUBLIC_URL: 'https://control.example.com',
            BRUTOR_GATEWAY_PUBLIC_URL: 'https://gateway.example.com/',
        });
        expect(env.BRUTOR_CONTROL_PLANE_PUBLIC_URL).toBe('https://control.example.com');
        expect(env.BRUTOR_GATEWAY_PUBLIC_URL).toBe('https://gateway.example.com/');
    });
});

describe('whose the address is', () => {
    it('is not asked by a console that was given an address', async () => {
        const { askAddress, addressIs } = await load({ BRUTOR_CONTROL_PLANE_PUBLIC_URL: 'https://control.example.com' });
        expect(await askAddress()).toBe('shared');
        expect(addressIs()).toBe('shared');
        expect(fetch).not.toHaveBeenCalled();
    });

    it.each([
        ['a tenant\'s', 200, { status: 'ready' }, 'tenant'],
        ['the installation\'s staff\'s', 200, { status: 'staff' }, 'staff'],
        ['nobody\'s', 404, { detail: { code: 'address_unknown', message: 'x' } }, 'unknown'],
        ['everybody\'s: an installation that does not know the question', 404, { detail: 'Not Found' }, 'shared'],
        ['everybody\'s: a web server that answers every path with the page', 200, '<!doctype html>', 'shared'],
        ['not known now', 503, { detail: { code: 'temporarily_unavailable' } }, 'unreachable'],
        ['not known behind a proxy without a server', 502, 'Bad Gateway', 'unreachable'],
    ])('%s (%i)', async (_name, status, body, expected) => {
        const asked = answers(status, body);
        vi.stubGlobal('fetch', asked);
        const { askAddress, addressIs } = await load(OWN);
        expect(await askAddress()).toBe(expected);
        expect(addressIs()).toBe(expected);
        expect(asked).toHaveBeenCalledExactlyOnceWith('https://acme.cloud.example/.well-known/brutor-address', expect.anything());
    });

    it('is not known when nothing answers', async () => {
        vi.stubGlobal('fetch', vi.fn(() => Promise.reject(new TypeError('Failed to fetch'))));
        expect(await (await load(OWN)).askAddress()).toBe('unreachable');
    });
});

describe('the pages of an address without a console', () => {
    it('say that there is nothing, and nothing more', async () => {
        await load(OWN, 'https://unused.cloud.example/');
        const { NoConsoleHere } = await import('../NoConsoleHere');
        render(<NoConsoleHere why="unknown" />);
        expect(screen.getByRole('heading', { name: 'There is nothing at this address' })).toBeInTheDocument();
        expect(screen.getByText(/Check the address/)).toBeInTheDocument();
        expect(screen.queryByRole('button')).toBeNull();
        expect(document.body.textContent).not.toContain('unused');
    });

    it('offer another try when the server did not answer', async () => {
        await load(OWN);
        const { NoConsoleHere } = await import('../NoConsoleHere');
        render(<NoConsoleHere why="unreachable" />);
        expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
    });
});

describe('the console\'s start', () => {
    const mount = async (runtime: Runtime, status: number, body: unknown) => {
        document.body.innerHTML = '<div id="root"></div>';
        vi.stubGlobal('fetch', answers(status, body));
        await load(runtime);
        vi.doMock('../../App', () => ({ default: () => <p>the console</p> }));
        (await import('../mount')).mountConsole();
    };
    afterEach(() => vi.doUnmock('../../App'));

    it('shows the page, and no console, at an address that is nobody\'s', async () => {
        await mount(OWN, 404, { detail: { code: 'address_unknown' } });
        await waitFor(() => expect(document.body).toHaveTextContent('There is nothing at this address'));
        expect(document.body).not.toHaveTextContent('the console');
    });

    it.each([['a tenant\'s address', OWN], ['an address it was given', { BRUTOR_CONTROL_PLANE_PUBLIC_URL: 'http://localhost:5050' }]])(
        'shows the console at %s', async (_name, runtime) => {
            await mount(runtime, 200, { status: 'ready' });
            await waitFor(() => expect(document.body).toHaveTextContent('the console'));
        });
});
