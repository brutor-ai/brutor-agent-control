/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { ADMIN_EXTENSION_INTERFACE_VERSION, composeAdmin } from '../extensions';
import { goInHistory, tabAtAddress } from '../screenAddress';
import { SCREENS, type ScreenRoute } from '../screens';

const render = () => null;
const SOME: ScreenRoute[] = [
    { name: 'a', ids: ['a', 'also-a'], address: 'page-a', render }, { name: 'b', ids: ['b'], address: 'page-b', render },
    { name: 'c', ids: ['c'], render }, { name: 'd', prefixes: ['d:'], render },
];
const at = (pathname: string) => (window as unknown as { happyDOM: { setURL: (url: string) => void } }).happyDOM.setURL(new URL(pathname, window.location.origin).href);

beforeEach(() => { at('/'); window.history.replaceState(null, ''); });
afterEach(() => { at('/'); vi.restoreAllMocks(); });

describe('the address of a screen', () => {
    it('opens its tab, with a slash at the end too, and no other address does', () => {
        expect(['/page-a', '/page-a/', '/page-b', '/', '/page-a/more', '/page', '/c', '/PAGE-A'].map((pathname) => tabAtAddress(SOME, { pathname })))
            .toEqual(['a', 'a', 'b', null, null, null, null, null]);
    });

    it('is in the address bar while the screen is shown, and each entry of the history knows its tab', () => {
        const push = vi.spyOn(window.history, 'pushState');
        const replace = vi.spyOn(window.history, 'replaceState');
        goInHistory(SOME, 'c', 'a');
        expect(replace).toHaveBeenLastCalledWith({ tab: 'c' }, '');
        expect(push).toHaveBeenLastCalledWith({ tab: 'a' }, '', '/page-a');
        goInHistory(SOME, 'a', 'a');
        expect(push).toHaveBeenCalledTimes(1);
        goInHistory(SOME, 'a', 'd:1');
        expect(push).toHaveBeenLastCalledWith({ tab: 'd:1' }, '', '/');
        // Between screens without an address the entry follows the person.
        goInHistory(SOME, 'd:1', 'c');
        expect(push).toHaveBeenCalledTimes(2);
        expect(window.history.state).toEqual({ tab: 'c' });
    });

    it('leaves the history alone where nobody went to one', () => {
        const push = vi.spyOn(window.history, 'pushState');
        const replace = vi.spyOn(window.history, 'replaceState');
        goInHistory(SCREENS, 'inbox', 'config');
        goInHistory(SOME, 'c', 'd:1');
        expect(push).not.toHaveBeenCalled();
        expect(replace).not.toHaveBeenCalled();
    });

    it('is one screen’s, one word, and not the CLI’s sign-in', () => {
        const compose = (...screens: ScreenRoute[]) => () => composeAdmin([{ name: 'x', interfaceVersion: ADMIN_EXTENSION_INTERFACE_VERSION, screens }]);
        const own = (name: string, address: string): ScreenRoute => ({ name, ids: [name], address, render });
        expect(compose(own('new-one', 'same'), own('new-two', 'same'))).toThrow('address already taken: same');
        expect(compose(own('new-one', 'device'))).toThrow('address already taken: device');
        expect(compose(own('new-one', 'a/b'))).toThrow('not the address of a screen: a/b');
        expect(compose({ name: 'new-one', prefixes: ['new:'], address: 'new', render })).toThrow('not the address of a screen: new');
    });
});
