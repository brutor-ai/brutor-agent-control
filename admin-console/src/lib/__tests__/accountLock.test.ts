/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What the console says when a sign-in is refused for the account rather
 * than for the password: the 423 (`deactivated`, the one state that stops an
 * account; wrong answers never lock one) and the 429s (`rate_limited`, `sign_in_backoff`),
 * which say how long to wait.
 */

import { describe, expect, it } from 'vitest';

import { accountLockMessage, signInRefusalMessage } from '../accountLock';
import { GatewayAPIError } from '../gatewayApi/base';
import { accountLocked, SERVER_TEXT, tooManySignIns } from '../../test/accountLocked';

describe('accountLockMessage', () => {
    it('a deactivated account: an administrator must reactivate it', () => {
        expect(accountLockMessage(accountLocked('deactivated', 'Switched off.'))).toBe(
            'This account is deactivated. An administrator must reactivate it.',
        );
    });

    it('the codes that are gone are not read: the control plane\'s own text', () => {
        expect(accountLockMessage(accountLocked('timed_lock', 'Old words.'))).toBe('Old words.');
        expect(accountLockMessage(accountLocked('lock_without_end', 'Old words.'))).toBe('Old words.');
        expect(accountLockMessage(accountLocked('locked', 'Old words.'))).toBe('Old words.');
    });

    it("an unknown or missing reason: the control plane's own text", () => {
        expect(accountLockMessage(accountLocked('frozen', 'Frozen by the operator.'))).toBe('Frozen by the operator.');
        expect(accountLockMessage(accountLocked(undefined, 'Locked, somehow.'))).toBe('Locked, somehow.');
        expect(accountLockMessage(new GatewayAPIError('HTTP 423: Locked', 423))).toBe('HTTP 423: Locked');
    });

    it('reads the reason, not the words', () => {
        expect(accountLockMessage(accountLocked('deactivated', 'Some other words.'))).toBe(
            'This account is deactivated. An administrator must reactivate it.',
        );
    });

    it('is nothing for an error that is no 423', () => {
        expect(accountLockMessage(new GatewayAPIError('Invalid credentials', 401))).toBeUndefined();
        expect(accountLockMessage(new Error('locked'))).toBeUndefined();
        expect(accountLockMessage(undefined)).toBeUndefined();
    });
});

describe('signInRefusalMessage', () => {
    it('too many sign-ins from this address: how long to wait', () => {
        expect(signInRefusalMessage(tooManySignIns('rate_limited', 120))).toBe(
            'Too many sign-in attempts from this address. Try again in 2 minutes.',
        );
    });

    it('too many wrong passwords for this account from this address: how long to wait', () => {
        expect(signInRefusalMessage(tooManySignIns('sign_in_backoff', 1))).toBe(
            'Too many failed sign-ins for this account. Try again in 1 second.',
        );
        expect(signInRefusalMessage(tooManySignIns('sign_in_backoff', 45))).toBe(
            'Too many failed sign-ins for this account. Try again in 45 seconds.',
        );
    });

    it('a 423 is said as accountLockMessage says it', () => {
        expect(signInRefusalMessage(accountLocked('deactivated'))).toBe(SERVER_TEXT.deactivated);
    });

    it('is nothing for anything else', () => {
        expect(signInRefusalMessage(new GatewayAPIError('Invalid credentials', 401))).toBeUndefined();
    });
});
