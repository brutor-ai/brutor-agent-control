/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The answer of the gateway instances to an action of the System console:
 * how many of the live instances applied it, and which did not and why. A
 * partial outcome is amber and names the instances; none applied is red.
 */

import { acknowledgementSentence, replicaShortfall, type ReplicaAcknowledgement } from '../../lib/replicaAcknowledgement';

const TONE: Record<ReplicaAcknowledgement['outcome'], string> = {
    applied: 'border-green-200 bg-green-50 text-green-900 dark:border-green-900 dark:bg-green-950/30 dark:text-green-200',
    partial: 'border-amber-300 bg-amber-50 text-amber-900 dark:border-amber-800 dark:bg-amber-950/30 dark:text-amber-200',
    not_applied: 'border-red-200 bg-red-50 text-red-800 dark:border-red-900 dark:bg-red-950/30 dark:text-red-200',
};

export function ReplicaAcknowledgementNote({
    what,
    acknowledgement,
    testId,
}: {
    /** What was asked: "Counter reset", "Cooldown release", "Redis recycle". */
    what: string;
    acknowledgement: ReplicaAcknowledgement;
    testId?: string;
}) {
    const shortfall = replicaShortfall(acknowledgement);
    return (
        <div className={`rounded-md border p-3 text-sm ${TONE[acknowledgement.outcome]}`} data-testid={testId} data-outcome={acknowledgement.outcome}>
            <p>
                <span className="font-medium">{what}:</span> {acknowledgementSentence(acknowledgement)}
            </p>
            {acknowledgement.replicas > 0 && (
                <p className="mt-0.5 text-xs" data-testid={testId ? `${testId}-count` : undefined}>
                    {acknowledgement.applied} of {acknowledgement.replicas} instances applied
                    {acknowledgement.acknowledged < acknowledgement.replicas
                        ? ` · ${acknowledgement.replicas - acknowledgement.acknowledged} did not answer in time`
                        : ''}
                </p>
            )}
            {shortfall.length > 0 && (
                <ul className="mt-1 list-disc pl-5 text-xs" data-testid={testId ? `${testId}-shortfall` : undefined}>
                    {shortfall.map((line) => (
                        <li key={line} className="font-mono break-all">
                            {line}
                        </li>
                    ))}
                </ul>
            )}
            {acknowledgement.outcome !== 'applied' && (
                <p className="mt-1 text-xs">
                    An instance that did not apply it is unchanged. Repeat the action once it answers; the audit log
                    records this attempt with correlation id <code className="font-mono">{acknowledgement.correlationId}</code>.
                </p>
            )}
        </div>
    );
}

export default ReplicaAcknowledgementNote;
