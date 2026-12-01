/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The control plane's version, asked for once an administrator is signed in
 * (`GET /version` answers nobody else). The bundle carries no version; before
 * sign-in, and when the read fails or the answer has no version string, there
 * is none to show (null): never a made-up one. A read that fails also says so
 * (`failure`: the sentence, with what the other side said).
 */

import { useEffect, useState } from 'react';

import { useAuth } from './useAuth';
import { failureSentence, getString } from '../lib/narrow';

export interface ServiceVersion {
    version: string | null;
    failure: string | null;
}

export function useServiceVersion(signedIn: boolean): ServiceVersion {
    const { gatewayClient } = useAuth();
    const [read, setRead] = useState<ServiceVersion>({ version: null, failure: null });
    useEffect(() => {
        if (!signedIn) return;
        let cancelled = false;
        gatewayClient.fetchServiceVersion().then(
            (answer) => {
                if (!cancelled) setRead({ version: getString(answer, 'version') ?? null, failure: null });
            },
            (e: unknown) => {
                if (!cancelled) setRead({ version: null, failure: failureSentence('Failed to read the version of the Control Plane', e) });
            },
        );
        return () => {
            cancelled = true;
        };
    }, [signedIn, gatewayClient]);
    // Signed out, there is none to show, whatever an earlier session read.
    return signedIn ? read : { version: null, failure: null };
}
