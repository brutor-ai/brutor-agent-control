/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useState } from 'react';

import type { SkillScannerStatus } from '../lib/agentSkillTypes';
import { errorMessage } from '../lib/narrow';
import { useGateway } from './useGateway';

interface ScannerTrouble {
    /** The skill scanners that cannot scan where the skill runner is, by id. */
    byId: Partial<Record<string, SkillScannerStatus>>;
    /** Why that is not known, as a sentence; null when it is. */
    failure: string | null;
}

/**
 * Which skill scanners do not work where the skill runner is, or are not in
 * its image: a note beside a setting or a scan's result.
 */
export function useScannerTrouble(): ScannerTrouble {
    const { gatewayClient } = useGateway();
    const [trouble, setTrouble] = useState<ScannerTrouble>({ byId: {}, failure: null });

    useEffect(() => {
        let cancelled = false;
        gatewayClient.getSkillRunnerStatus().then(
            (answer) => {
                if (cancelled) return;
                const cannot = (answer.scanners ?? []).filter((s) => s.state === 'broken' || s.state === 'not_installed');
                setTrouble({ byId: Object.fromEntries(cannot.map((s) => [s.id, s])), failure: null });
            },
            (err: unknown) => {
                if (cancelled) return;
                const why = errorMessage(err, 'The Control Plane did not answer');
                setTrouble({ byId: {}, failure: `Whether the scanners work here could not be read: ${why}` });
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gatewayClient]);

    return trouble;
}
