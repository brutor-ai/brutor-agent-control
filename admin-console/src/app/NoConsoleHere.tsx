/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The page of an address without a console: nobody's (never used, or closed;
 * the page cannot tell which), or one whose server does not answer now.
 */

import React from 'react';

import { consoleName } from './productName';

const TEXT = {
    unknown: {
        title: 'There is nothing at this address',
        text: 'Check the address for a typing mistake. If it used to work, ask an administrator of your company: the address may have changed, or the account may be closed.',
    },
    unreachable: {
        title: 'The console cannot be reached',
        text: 'Nothing answers at this address at the moment. Try again in a minute.',
    },
} as const;

export const NoConsoleHere: React.FC<{ why: keyof typeof TEXT }> = ({ why }) => (
    <main className="min-h-screen flex items-center justify-center bg-surface-alt p-4">
        <div className="max-w-md w-full space-y-4 p-8 rounded-xl shadow-lg bg-surface-raised text-center">
            <p className="text-sm font-semibold text-muted">{consoleName()}</p>
            <h1 className="text-xl font-bold text-default">{TEXT[why].title}</h1>
            <p className="text-sm text-secondary">{TEXT[why].text}</p>
            {why === 'unreachable' && (
                <button
                    type="button"
                    onClick={() => window.location.reload()}
                    className="w-full py-2 px-4 bg-primary-500 hover:bg-primary-600 text-white rounded-md transition-colors"
                >
                    Try again
                </button>
            )}
        </div>
    </main>
);
