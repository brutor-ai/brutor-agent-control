/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'
import { thirdPartyLicenses } from './scripts/third-party-licenses.mjs'
import { contentSecurityPolicy } from './scripts/content-security-policy.mjs'

// The Community build of the Admin Console. It is not
// obfuscated: the obfuscator is the Enterprise build's
// (enterprise/vite.config.ts, which extends this configuration).
export default defineConfig({
    plugins: [
        react(),
        // The Content-Security-Policy: the nonce placeholder on every script
        // and style element of the page, and the image's headers on the
        // development and preview servers (scripts/content-security-policy.mjs).
        // The Enterprise build has it from here: one policy for both editions.
        contentSecurityPolicy(),
        // THIRD_PARTY_LICENSES in the build: every shipped package with its
        // licence and licence text; an unknown or disallowed licence fails
        // the build (scripts/third-party-licenses.mjs). The Enterprise build
        // extends this configuration and is named by its root.
        thirdPartyLicenses({
            // The one package-lock.json of the npm workspace, at the repository root.
            lockDir: path.resolve(__dirname, '..'),
            policyFile: path.resolve(__dirname, 'scripts/third-party-licenses.json'),
            builds: {
                [__dirname]: {
                    title: 'Brutor Agent Control Admin Console (Community Edition)',
                    command: 'npm run build && npm run licenses:update',
                },
                [path.resolve(__dirname, 'enterprise')]: {
                    title: 'Brutor Agent Control Admin Console (Enterprise Edition)',
                    command: 'npm run enterprise:build && npm run enterprise:licenses:update',
                },
            },
        }),
    ],
    resolve: {
        alias: {
            '@': path.resolve(__dirname, './src'),
        },
    },
    server: {
        host: '0.0.0.0',
        port: 3002,
    },
})