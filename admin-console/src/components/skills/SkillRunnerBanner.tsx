/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useEffect, useState } from 'react';
import { AlertTriangle, XCircle } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import type { SkillRunnerState, SkillRunnerStatus } from '../../lib/agentSkillTypes';
import { errorMessage } from '../../lib/narrow';

/** The headline per state; `ready` has none, because there is nothing to say. */
const TITLES: Record<Exclude<SkillRunnerState, 'ready'>, string> = {
    unavailable: 'Skill scripts are refused: the skill runner\'s sandbox is not available',
    unreachable: 'Skill scripts cannot run: the skill runner is not reachable',
    not_configured: 'Skill scripts cannot run: no skill runner is configured',
    unknown: 'The skill runner\'s state is not known',
};

/** Whether the state means scripts do not run (an error) or that it could not be told (a warning). */
const isError = (state: SkillRunnerState): boolean => state !== 'unknown';

function formatChecked(iso: string): string {
    const when = new Date(iso);
    return Number.isNaN(when.getTime()) ? iso : when.toLocaleString();
}

/**
 * The skill runner's state on the Agent Skills screen, shown only when it is not
 * `ready`: which state, what it means for skills, why and what to do about it.
 * A runner that is ready with a scanner that does not work there is a warning:
 * scripts run, and versions that need the scanner cannot be published.
 *
 * The status is advisory, so a failed read never breaks the page: it says so in
 * a quiet warning, with what the other side said, and the skills load as
 * before. It is read when the screen opens (the Control Plane keeps the
 * gateway's answer ten seconds); the screen's Refresh reloads the skills only.
 */
const SkillRunnerBanner: React.FC = () => {
    const { gatewayClient } = useGateway();
    const [status, setStatus] = useState<SkillRunnerStatus | null>(null);
    const [failure, setFailure] = useState<string | null>(null);

    useEffect(() => {
        let cancelled = false;
        gatewayClient.getSkillRunnerStatus().then(
            (answer) => {
                if (cancelled) return;
                setStatus(answer);
                setFailure(null);
            },
            (err: unknown) => {
                if (!cancelled) setFailure(errorMessage(err, 'The Control Plane did not answer'));
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gatewayClient]);

    if (failure) {
        return (
            <div
                role="alert"
                data-testid="skill-runner-banner-failed"
                className="mb-4 rounded-lg border px-4 py-3 text-sm flex items-start space-x-3 bg-amber-50 border-amber-200 text-amber-800"
            >
                <AlertTriangle className="w-5 h-5 mt-0.5 flex-shrink-0" />
                <div className="min-w-0">
                    <div className="font-semibold">The skill runner's state could not be read</div>
                    <p className="break-words">{failure}</p>
                </div>
            </div>
        );
    }

    const broken = (status?.scanners ?? []).filter((s) => s.state === 'broken');
    if (!status || (status.state === 'ready' && broken.length === 0)) return null;

    if (status.state === 'ready') {
        return (
            <div
                role="alert"
                data-testid="skill-runner-banner-scanners"
                className="mb-4 rounded-lg border px-4 py-3 text-sm flex items-start space-x-3 bg-amber-50 border-amber-200 text-amber-800"
            >
                <AlertTriangle className="w-5 h-5 mt-0.5 flex-shrink-0" />
                <div className="min-w-0 space-y-1">
                    <div className="font-semibold">
                        {broken.length === 1 ? 'A skill scanner does not work here' : 'Skill scanners do not work here'}
                    </div>
                    {broken.map((s) => (
                        <p key={s.id} className="break-words">
                            <span className="font-mono">{s.id}</span>: {s.detail}
                            {s.checked_at ? ` Checked ${formatChecked(s.checked_at)}.` : ''}
                        </p>
                    ))}
                </div>
            </div>
        );
    }

    const error = isError(status.state);
    const Icon = error ? XCircle : AlertTriangle;
    const palette = error
        ? 'bg-red-50 border-red-200 text-red-800'
        : 'bg-amber-50 border-amber-200 text-amber-800';

    return (
        <div
            role="alert"
            data-testid="skill-runner-banner"
            data-state={status.state}
            className={`mb-4 rounded-lg border px-4 py-3 text-sm flex items-start space-x-3 ${palette}`}
        >
            <Icon className="w-5 h-5 mt-0.5 flex-shrink-0" />
            <div className="min-w-0 space-y-1">
                <div className="font-semibold" data-testid="skill-runner-banner-title">
                    {TITLES[status.state]}
                </div>
                <p data-testid="skill-runner-banner-effect">{status.effect}</p>
                <p className="break-words" data-testid="skill-runner-banner-detail">
                    <span className="font-medium">Cause and remedy: </span>
                    {status.detail}
                </p>
                {(status.backend || status.checked_at) && (
                    <p className="text-xs opacity-80" data-testid="skill-runner-banner-meta">
                        {status.backend ? `Sandbox backend: ${status.backend}` : ''}
                        {status.backend && status.checked_at ? ' · ' : ''}
                        {status.checked_at ? `Checked ${formatChecked(status.checked_at)}` : ''}
                    </p>
                )}
            </div>
        </div>
    );
};

export default SkillRunnerBanner;
