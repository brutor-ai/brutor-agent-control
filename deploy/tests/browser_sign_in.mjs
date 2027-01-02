/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

// Sign in to a running package's Admin Console in a real browser engine, as
// a person does: open the console, type the administrator's name and
// password, press Sign in. test_browser_sign_in.py runs it.
//
//   node browser_sign_in.mjs <browser> <console-url>
//
// <browser>: chromium, chrome (the installed Google Chrome), webkit
// (Safari's engine) or firefox, each at its default settings. The name and
// the password are read from the variables BRUTOR_SIGN_IN_USERNAME and
// BRUTOR_SIGN_IN_PASSWORD, never from the command line. Prints one JSON line: whether the console was reached, the
// error the sign-in form shows, and the cookies the browser kept (names,
// attributes and sizes; never a value).

import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { secondFactor } from './second_factor.mjs';

const [engine, consoleUrl] = process.argv.slice(2);
const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(path.join(here, '..', '..', 'package.json'));
const playwright = require('playwright');

const launcher = { webkit: playwright.webkit, firefox: playwright.firefox }[engine] ?? playwright.chromium;
// A Chromium build of its own (an older one, say): BRUTOR_SIGN_IN_CHROMIUM_PATH.
const chromiumPath = process.env.BRUTOR_SIGN_IN_CHROMIUM_PATH;
const options =
    engine === 'chrome' ? { channel: 'chrome' } : engine === 'chromium' && chromiumPath ? { executablePath: chromiumPath } : {};
const browser = await launcher.launch(options);
const result = { reached: false, error: '', cookies: [] };
try {
    const context = await browser.newContext();
    const page = await context.newPage();
    await page.goto(consoleUrl);
    await page.fill('#username', process.env.BRUTOR_SIGN_IN_USERNAME ?? '');
    await page.fill('#password', process.env.BRUTOR_SIGN_IN_PASSWORD ?? '');
    await page.click('button[type=submit]');
    // An administrator has a second factor: set up the first time, then a code.
    const keep = process.env.BRUTOR_SIGN_IN_KEEP;
    if (keep) await secondFactor(page, keep, process.env.BRUTOR_SIGN_IN_CODE);
    // Signed in: the form goes away. Refused: the form shows its error.
    const formError = page.locator('form .text-red-700');
    await Promise.race([
        page.locator('#password').waitFor({ state: 'detached', timeout: 30_000 }),
        formError.first().waitFor({ state: 'visible', timeout: 30_000 }),
    ]).catch(() => undefined);
    result.reached = (await page.locator('#password').count()) === 0;
    result.error = (await formError.allTextContents()).join(' ').trim();
    result.cookies = (await context.cookies()).map((c) => ({
        name: c.name,
        domain: c.domain,
        secure: c.secure,
        httpOnly: c.httpOnly,
        sameSite: c.sameSite,
        size: c.name.length + c.value.length,
    }));
} finally {
    await browser.close();
}
console.log(JSON.stringify(result));
