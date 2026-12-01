/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Control Plane's own judgement of the pinned claims being edited: it is
 * asked (`checkRequiredClaims`) after a pause in typing, with the issuer when
 * one is chosen, and its answer is shown beside the rows. The console has no
 * rule of its own for a claim set, so it never refuses what the server
 * accepts, and never accepts what the server refuses.
 *
 * The answer counts only for the claims it was asked about: while a newer
 * question is pending, nothing is held against the claims. When the check
 * cannot be reached, nothing is held against them either (`unavailable`):
 * the save is judged by the same rules.
 */

import { useEffect, useRef, useState } from 'react';

import { useDebouncedValue } from '../../hooks/useDebouncedValue';
import { runBackground } from '../../lib/asyncSafe';
import { useGateway } from '../../hooks/useGateway';
import { errorMessage } from '../../lib/narrow';
import { claimsCheckProblems, type RequiredClaims } from '../../lib/workloadPresets';

export interface RequiredClaimsVerdict {
    /** What a save would be refused for, one sentence each. */
    problems: string[];
    /** What the issuer's preset needs pinned and the claims do not, or null. */
    hint: string | null;
    /** Why the check could not be reached (the save then decides), or null. */
    unavailable: string | null;
    /** The Control Plane said a save would refuse these claims (a problem, or what the preset needs pinned). */
    refused: boolean;
}

const NOTHING: RequiredClaimsVerdict = { problems: [], hint: null, unavailable: null, refused: false };

/** `claims` null: no claim pinned. `skip`: the rows cannot be sent as they are, so nothing is asked. */
export function useRequiredClaimsCheck(claims: RequiredClaims | null, idpServerId: string | null, skip: boolean): RequiredClaimsVerdict {
    const { gatewayClient } = useGateway();
    const client = useRef(gatewayClient);
    useEffect(() => {
        client.current = gatewayClient;
    });
    const question = skip ? null : JSON.stringify({ required_claims: claims, idp_server_id: idpServerId });
    const asked = useDebouncedValue(question, 300);
    const [answer, setAnswer] = useState<{ question: string; verdict: RequiredClaimsVerdict } | null>(null);

    useEffect(() => {
        const gateway = client.current;
        if (asked === null || !gateway) return;
        let current = true;
        const body = JSON.parse(asked) as { required_claims: RequiredClaims | null; idp_server_id: string | null };
        runBackground(
            (async () => {
                try {
                    const check = await gateway.checkRequiredClaims(body);
                    if (current) setAnswer({ question: asked, verdict: { problems: claimsCheckProblems(check), hint: check.preset_problem ?? null, unavailable: null, refused: !check.valid } });
                } catch (err) {
                    if (current) setAnswer({ question: asked, verdict: { ...NOTHING, unavailable: errorMessage(err, 'it did not answer') } });
                }
            })(),
            'check pinned claims',
        );
        return () => {
            current = false;
        };
    }, [asked]);

    return answer !== null && answer.question === question ? answer.verdict : NOTHING;
}
