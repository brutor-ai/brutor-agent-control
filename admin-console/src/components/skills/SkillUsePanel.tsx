/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The skill page's "Used by" tab: who had this version's content. Loads,
 * script runs and distributions on their own, by AI System, by caller or by
 * run (to open), and how far back the records go: an empty answer says "no
 * record", never "never used". Never arguments or output.
 */

import React, { useCallback, useState } from 'react';
import { Loader2 } from 'lucide-react';
import { useGateway } from '../../hooks/useGateway';
import { useRead } from '../../hooks/useRead';
import {
    USE_DISTRIBUTIONS_HELP,
    USE_EXPORTS_HELP,
    USE_LOADS_HELP,
    USE_PAGE,
    USE_RUNS_HELP,
    callerWords,
    plural,
    systemWords,
    countWords,
    recordsSentence,
    type SkillUse,
    type SkillUseEntry,
    type UseBy,
} from '../../lib/skillBlockList';
import ReadFailureNotice from '../common/ReadFailureNotice';
import TraceTimelineModal from '../monitoring/TraceTimelineModal';
import { HelpTip } from '../ui/HelpTip';

const at = (t: string | null | undefined): string => (t ? new Date(t).toLocaleString() : '');

const Count: React.FC<{ title: string; help: string; use: SkillUse['loads']; who?: string; testId: string }> = ({ title, help, use, who = 'known caller', testId }) => (
    <div className="border border-default rounded-lg px-3 py-2 text-xs space-y-0.5" data-testid={testId}>
        <div className="flex items-center gap-1.5 text-secondary">{title}<HelpTip title={title} text={help} iconClassName="w-3.5 h-3.5" testId={`${testId}-help`} /></div>
        <p className="text-lg font-semibold text-default tabular-nums">{use.count.toLocaleString()}</p>
        {use.count > 0
            ? <p className="text-muted">{plural(use.callers, who)}. First {at(use.first_at)}, last {at(use.last_at)}.</p>
            : <p className="text-muted">No record</p>}
    </div>
);

const BY: { id: UseBy; label: string }[] = [
    { id: 'system', label: 'By AI System' },
    { id: 'caller', label: 'By caller' },
    { id: 'run', label: 'By run' },
];

const Line: React.FC<{ e: SkillUseEntry; by: UseBy; onOpenRun: (runId: string) => void }> = ({ e, by, onOpenRun }) => (
    <li className="border border-default rounded-lg px-3 py-2 text-xs space-y-0.5" data-testid="use-entry">
        <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="font-medium text-default break-all">
                {by === 'system' && systemWords(e.system)}
                {by === 'caller' && callerWords(e.caller)}
                {by === 'run' && `${callerWords(e.caller)}, ${systemWords(e.system)}`}
            </span>
            {by === 'system' && e.system && !e.system.is_ai_system && <span className="text-xs text-muted">resource group</span>}
            {by === 'run' && e.run_id && (
                <button onClick={() => onOpenRun(e.run_id ?? '')} className="sm:ml-auto text-xs font-medium text-primary-700 underline" data-testid="use-open-run">Open the run</button>
            )}
        </div>
        <p className="text-secondary">
            {countWords(e)}
            {by === 'system' && e.callers ? ` by ${plural(e.callers, 'known caller')}` : ''}
            {by === 'caller' && (e.systems ?? 0) > 1 ? ` in ${plural(e.systems ?? 0, 'AI System or group', 'AI Systems and groups')}` : ''}
            {by === 'run' && (e.callers ?? 0) > 1 ? ` by ${plural(e.callers ?? 0, 'caller')}, one of them shown` : ''}
        </p>
        <p className="text-muted">{e.first_at === e.last_at ? at(e.last_at) : `First ${at(e.first_at)}, last ${at(e.last_at)}`}</p>
    </li>
);

const SkillUsePanel: React.FC<{ skillId: string }> = ({ skillId }) => {
    const { gatewayClient } = useGateway();
    const [by, setBy] = useState<UseBy>('system');
    const [offset, setOffset] = useState(0);
    const [run, setRun] = useState<string | null>(null);
    const loadUse = useCallback(() => gatewayClient.getSkillUse(skillId), [gatewayClient, skillId]);
    const loadPage = useCallback(() => gatewayClient.listSkillUse(skillId, by, offset), [gatewayClient, skillId, by, offset]);
    const use = useRead(skillId, 'Who used this version', loadUse);
    const page = useRead(`${skillId}:${by}:${offset}`, 'The list of uses', loadPage);
    const total = page.data?.total ?? 0;

    return (
        <div className="p-4 sm:p-6 space-y-4 max-w-5xl" data-testid="skill-use">
            <ReadFailureNotice failure={use.failure} onRetry={use.reload} />
            {use.loading && !use.data && <Loader2 className="w-5 h-5 text-primary-600 animate-spin" aria-label="Loading" />}
            {use.data && (use.data.content_hash == null ? (
                <p className="text-sm text-muted" data-testid="use-draft">A draft cannot be used: it has no fixed content yet.</p>
            ) : (
                <>
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
                        <Count title="Loads" help={USE_LOADS_HELP} use={use.data.loads} testId="use-loads" />
                        <Count title="Script runs" help={USE_RUNS_HELP} use={use.data.script_runs} testId="use-runs" />
                        <Count title="Distributions" help={USE_DISTRIBUTIONS_HELP} use={use.data.distributions} testId="use-distributions" />
                        <Count title="Exports" help={USE_EXPORTS_HELP} use={use.data.exports} who="administrator" testId="use-exports" />
                    </div>
                    <p className="text-xs text-muted" data-testid="use-records">{recordsSentence(use.data)}</p>
                    <div className="flex flex-wrap gap-2">
                        {BY.map((b) => (
                            <button
                                key={b.id}
                                aria-pressed={by === b.id}
                                onClick={() => { setBy(b.id); setOffset(0); }}
                                className={`px-3 py-1.5 text-sm rounded-lg ${by === b.id ? 'bg-primary-100 text-primary-800 font-medium' : 'text-secondary bg-surface-alt'}`}
                                data-testid={`use-by-${b.id}`}
                            >
                                {b.label}
                            </button>
                        ))}
                    </div>
                    <ReadFailureNotice failure={page.failure} onRetry={page.reload} />
                    {page.loading && !page.data && <Loader2 className="w-5 h-5 text-primary-600 animate-spin" aria-label="Loading" />}
                    {page.data && total === 0 && (
                        <p className="text-sm text-muted py-4" data-testid="use-empty">
                            {by === 'run' ? 'No run is recorded for this version.' : 'No use of this version is recorded.'}
                        </p>
                    )}
                    {page.data && (
                        <ul className="space-y-1.5">
                            {page.data.entries.map((e, i) => <Line key={e.run_id ?? e.caller?.id ?? e.system?.id ?? `none-${i}`} e={e} by={by} onOpenRun={setRun} />)}
                        </ul>
                    )}
                    {total > USE_PAGE && (
                        <div className="flex items-center justify-between text-xs text-secondary">
                            <button onClick={() => setOffset(offset - USE_PAGE)} disabled={offset === 0} className="px-2 py-1 disabled:opacity-50" data-testid="use-newer">Newer</button>
                            <span>{offset + 1} to {Math.min(offset + USE_PAGE, total)} of {total}</span>
                            <button onClick={() => setOffset(offset + USE_PAGE)} disabled={offset + USE_PAGE >= total} className="px-2 py-1 disabled:opacity-50" data-testid="use-older">Older</button>
                        </div>
                    )}
                </>
            ))}
            {run && <TraceTimelineModal rootTaskId={run} onClose={() => setRun(null)} />}
        </div>
    );
};

export default SkillUsePanel;
