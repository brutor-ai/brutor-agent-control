/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// What a person with an authenticator app does on the Admin Console's sign-in
// page after the password, for the browser runs (browser_sign_in.mjs and the
// package acceptance gate).

import { createHmac } from 'node:crypto';
import { writeFileSync } from 'node:fs';

/** RFC 6238: the six digits of one time step. */
function codeAt(secret, step) {
    const bits = [...secret.replace(/=+$/, '')].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
    const key = Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(step));
    const digest = createHmac('sha1', key).update(counter).digest();
    return String((digest.readUInt32BE(digest[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

/**
 * Until the second step has its answer: the browser holds the session, or the
 * page shows an error. The password field says nothing any more, since it went
 * away with the first step. Judging is the caller's: after 30 s it goes on.
 */
async function answered(page) {
    const error = page.locator('form .text-red-700').first();
    for (const end = Date.now() + 30_000; Date.now() < end; await page.waitForTimeout(100)) {
        const cookies = await page.context().cookies();
        if (cookies.some((c) => c.name.endsWith('brutor_admin_session')) || (await error.isVisible())) return;
    }
}

/**
 * The second step of an administrator's sign-in, after the password. Without
 * `code` it is the first: an authenticator app is set up on the page, and its
 * secret and the time step used are written to `keep`, as e2e/person.py does.
 * With a `code` (person.py code) it is typed.
 */
export async function secondFactor(page, keep, code, press = (locator) => locator.click()) {
    const setUp = page.getByTestId('two-factor-enrollment');
    if (code) {
        const other = page.getByRole('button', { name: 'Type a code instead' });
        const field = page.getByLabel('Code', { exact: true });
        await field.or(other).first().waitFor({ state: 'visible', timeout: 30_000 });
        if (await other.count()) await press(other);
        await field.fill(code);
        await press(page.getByRole('button', { name: 'Verify and sign in' }));
        await answered(page);
        return;
    }
    await setUp.waitFor({ state: 'visible', timeout: 30_000 });
    const app = page.getByRole('button', { name: 'Use an authenticator app' });
    const typed = page.getByLabel('Enter the 6-digit code from your app:');
    await app.or(typed).first().waitFor({ state: 'visible', timeout: 30_000 });
    if (await app.count()) await press(app);
    await typed.waitFor({ state: 'visible', timeout: 30_000 });
    const secret = (await setUp.locator('details code').textContent()).trim();
    const step = Math.floor(Date.now() / 30_000);
    writeFileSync(keep, JSON.stringify({ secret, step }), { mode: 0o600 });
    await typed.fill(codeAt(secret, step));
    await press(page.getByRole('button', { name: 'Verify', exact: true }));
    await press(page.getByRole('button', { name: 'Continue to the console' }));
    await answered(page);
}
