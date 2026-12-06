/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Fact extractors: per action, the facts a run policy may read from the
 * result the gateway relayed. A fact is read only from a trusted fact source;
 * "Test against a recorded result" shows what an extractor reads from a pasted
 * result or a recorded call, a sensitive fact masked.
 */

import { useEffect, useState } from 'react';
import { Plus, Trash2 } from 'lucide-react';

import ReadFailureNotice from '../common/ReadFailureNotice';
import { useAuth } from '../../hooks/useAuth';
import { useConfigOwnership } from '../../hooks/useConfigOwnership';
import { ManagedAsCodeBadge } from '../common/ManagedAsCode';
import { useManagedEditGuard } from '../../hooks/useManagedEditGuard';
import { useReadFailures } from '../../hooks/useRead';
import { errorMessage, parseJson } from '../../lib/narrow';
import { getCapabilityDisplay } from '../../lib/types';
import {
    actionsOfGroup,
    FACT_TYPES,
    refusalProblems,
    RUN_POLICY_MANAGE,
    RUN_POLICY_READ,
    type ExtractorTestResult,
    type FactDeclaration,
    type FactExtractor,
    type PolicyProblem,
} from '../../lib/runPolicies';
import { TABLE_TBODY } from '../ui/tableStyles';

interface Draft {
    id: string | null;
    action: string;
    phase: string;
    facts: FactDeclaration[];
}

const input = 'px-2 py-1.5 text-sm border border-default rounded-lg bg-surface';

function TestPanel({ aiSystemId, extractor }: { aiSystemId: string; extractor: FactExtractor }) {
    const { gatewayClient } = useAuth();
    const [result, setResult] = useState('');
    const [logId, setLogId] = useState('');
    const [recent, setRecent] = useState<{ id: string; at: string }[]>([]);
    const [output, setOutput] = useState<ExtractorTestResult | null>(null);
    const [error, setError] = useState('');
    const [readFailure, reads] = useReadFailures<'recent'>();

    useEffect(() => {
        const tool = extractor.action.startsWith('mcp:') ? extractor.action.slice(extractor.action.indexOf('/') + 1) : null;
        if (!tool) return;
        let cancelled = false;
        gatewayClient
            .fetchProxyLogs({ proxy_types: ['mcp'], hours_ago: 168, limit: 100 })
            .then(
                (r) => {
                    if (cancelled) return;
                    setRecent(r.logs.filter((l) => getCapabilityDisplay(l) === tool).slice(0, 20).map((l) => ({ id: l.id, at: l.timestamp })));
                    reads.loaded('recent');
                },
                (e: unknown) => {
                    if (cancelled) return;
                    setRecent([]);
                    reads.lost('recent', 'Failed to load the recent calls of this tool; a recorded call id can still be typed', e);
                },
            );
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, extractor.action, reads]);

    const run = async () => {
        setError('');
        setOutput(null);
        const body: { extractor: { action: string; phase: string; facts: FactDeclaration[] }; result?: unknown; proxy_log_id?: string } = {
            extractor: { action: extractor.action, phase: extractor.phase, facts: extractor.facts },
        };
        if (result.trim()) {
            const parsed = parseJson(result);
            if (parsed === undefined) {
                setError('The pasted result is not JSON.');
                return;
            }
            body.result = parsed;
        } else if (logId.trim()) {
            body.proxy_log_id = logId.trim();
        } else {
            setError('Paste a result or pick a recorded call.');
            return;
        }
        try {
            setOutput(await gatewayClient.testFactExtractor(aiSystemId, body));
        } catch (e) {
            setError(errorMessage(e, 'The test failed'));
        }
    };

    return (
        <div className="mt-2 space-y-2 rounded-lg border border-default p-3" data-testid="fe-test-panel">
            <h4 className="text-xs font-semibold">Test against a recorded result</h4>
            <ReadFailureNotice failure={readFailure('recent')} compact />
            {recent.length > 0 && (
                <select aria-label="Recent calls of this tool" value={logId} onChange={(e) => { setLogId(e.target.value); setResult(''); }} className={`${input} w-full`}>
                    <option value="">Pick a recent call of this tool</option>
                    {recent.map((r) => <option key={r.id} value={r.id}>{r.at} ({r.id})</option>)}
                </select>
            )}
            <input data-testid="fe-test-log-id" aria-label="Recorded call id" placeholder="Recorded call id" value={logId} onChange={(e) => setLogId(e.target.value)} className={`${input} w-full font-mono`} />
            <textarea data-testid="fe-test-result" aria-label="Pasted result" rows={5} placeholder='Or paste the result as the gateway relayed it, e.g. {"structuredContent":{"verified":true}}' value={result} onChange={(e) => setResult(e.target.value)} className={`${input} w-full font-mono text-xs`} />
            <button type="button" data-testid="fe-test-run" onClick={() => void run()} className="px-3 py-1 text-xs border border-strong rounded-lg">Run test</button>
            {error && <p className="text-xs text-red-700" data-testid="fe-test-error">{error}</p>}
            {output && (
                <div className="text-xs space-y-1" data-testid="fe-test-output">
                    {!output.sourceTrusted && <p className="text-amber-700">The source of this action is not a trusted fact source, so the gateway reads no facts from it. Shown as if it were trusted.</p>}
                    {output.factsState === 'untrusted' && <p className="text-amber-700">The source is not a trusted fact source: no facts are read.</p>}
                    <p>State: {output.factsState}</p>
                    {output.facts && Object.entries(output.facts).map(([k, v]) => (
                        <p key={k} className="font-mono">{k} = {typeof v === 'string' ? v : JSON.stringify(v)}</p>
                    ))}
                    {output.absent.map((a) => <p key={a.name} className="text-muted">Absent: {a.name} ({a.why})</p>)}
                </div>
            )}
        </div>
    );
}

export default function FactExtractorsPanel({ aiSystemId }: { aiSystemId: string }) {
    const { gatewayClient, hasPermission } = useAuth();
    const ownership = useConfigOwnership('FactExtractor', gatewayClient);
    const managed = useManagedEditGuard();
    const canManage = hasPermission(RUN_POLICY_MANAGE);
    const canRead = hasPermission(RUN_POLICY_READ) || canManage;
    const [extractors, setExtractors] = useState<FactExtractor[]>([]);
    const [max, setMax] = useState(32);
    const [actions, setActions] = useState<string[]>([]);
    const [error, setError] = useState('');
    const [draft, setDraft] = useState<Draft | null>(null);
    const [problems, setProblems] = useState<PolicyProblem[]>([]);
    const [saveError, setSaveError] = useState('');
    const [testing, setTesting] = useState<string | null>(null);

    const [actionsFailure, actionReads] = useReadFailures<'actions'>();
    const [version, setVersion] = useState(0);
    const reload = () => setVersion((v) => v + 1);

    useEffect(() => {
        let cancelled = false;
        void Promise.all([
            gatewayClient.listFactExtractors(aiSystemId),
            gatewayClient.fetchResourceGroup(aiSystemId).then(
                (group) => ({ group }),
                (e: unknown) => ({ failure: e }),
            ),
        ]).then(
            ([list, read]) => {
                if (cancelled) return;
                setExtractors(list.extractors);
                setMax(list.maxExtractors);
                if ('group' in read) {
                    setActions(actionsOfGroup(read.group).actions);
                    actionReads.loaded('actions');
                } else {
                    setActions([]);
                    actionReads.lost('actions', 'Failed to load the actions of the AI System; an action can still be typed', read.failure);
                }
                setError('');
            },
            (e: unknown) => {
                if (!cancelled) setError(errorMessage(e, 'Failed to load the fact extractors'));
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, aiSystemId, version, actionReads]);

    const setFact = (i: number, patch: Partial<FactDeclaration>) =>
        draft && setDraft({ ...draft, facts: draft.facts.map((f, j) => (j === i ? { ...f, ...patch } : f)) });

    const save = async () => {
        if (!draft) return;
        setProblems([]);
        setSaveError('');
        const body = { action: draft.action, phase: draft.phase, facts: draft.facts };
        try {
            if (draft.id) await gatewayClient.updateFactExtractor(aiSystemId, draft.id, body);
            else await gatewayClient.createFactExtractor(aiSystemId, body);
            setDraft(null);
            reload();
        } catch (e) {
            const found = refusalProblems(e);
            setProblems(found);
            if (found.length === 0) setSaveError(errorMessage(e, 'Failed to save the fact extractor'));
        }
    };

    const remove = async (id: string) => {
        try {
            await gatewayClient.deleteFactExtractor(aiSystemId, id);
            reload();
        } catch (e) {
            setError(errorMessage(e, 'Failed to delete the fact extractor'));
        }
    };

    if (!canRead) return null;

    return (
        <div className="space-y-3" data-testid="fact-extractors-panel">
            {managed.dialog}
            <div className="flex items-start justify-between gap-3">
                <div>
                    <h3 className="text-sm font-semibold text-default">Fact extractors</h3>
                    <p className="text-xs text-muted max-w-2xl">
                        What a run policy may read from a result: per action, a JSON Pointer into the result and the fact&apos;s type. Facts are read only from a trusted fact source;
                        a sensitive fact is stored as a keyed hash and shown masked. Up to {max} per AI System.
                    </p>
                </div>
                {canManage && (
                    <button type="button" data-testid="fe-new" onClick={() => setDraft({ id: null, action: '', phase: 'response', facts: [] })} className="inline-flex items-center gap-1 px-3 py-1.5 text-sm border border-strong rounded-lg">
                        <Plus className="w-4 h-4" />New extractor
                    </button>
                )}
            </div>
            {error && <p className="text-sm text-red-700" data-testid="fe-load-error">{error}</p>}
            <ReadFailureNotice failure={actionsFailure('actions')} onRetry={reload} />
            {extractors.map((e) => (
                <div key={e.id} data-testid={`fe-row-${e.id}`} className="rounded-lg border border-default p-3">
                    <div className="flex items-center justify-between">
                        <p className="text-sm"><span className="font-mono">{e.action}</span> <span className="text-xs text-muted">{e.phase} · v{e.version}</span> <ManagedAsCodeBadge owner={ownership.ownerOf(e.id)} /></p>
                        <div className="flex gap-2 text-xs">
                            <button type="button" data-testid={`fe-test-${e.id}`} onClick={() => setTesting(testing === e.id ? null : e.id)} className="underline">Test</button>
                            {canManage && (
                                <>
                                    <button type="button" data-testid={`fe-edit-${e.id}`} onClick={() => managed.guard(ownership.ownerOf(e.id), 'edit', () => setDraft({ id: e.id, action: e.action, phase: e.phase, facts: e.facts }))} className="underline">Edit</button>
                                    <button type="button" data-testid={`fe-delete-${e.id}`} onClick={() => managed.guard(ownership.ownerOf(e.id), 'delete', () => void remove(e.id))} className="underline text-red-700">Delete</button>
                                </>
                            )}
                        </div>
                    </div>
                    <table className="w-full text-xs mt-1">
                        <tbody className={TABLE_TBODY}>
                            {e.facts.map((f) => (
                                <tr key={f.name}>
                                    <td className="font-mono py-0.5">{f.name}</td><td className="font-mono">{f.path}</td><td>{f.type}</td><td>{f.sensitive ? 'sensitive' : ''}</td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                    {testing === e.id && <TestPanel aiSystemId={aiSystemId} extractor={e} />}
                </div>
            ))}
            {draft && (
                <div className="rounded-lg border border-strong p-3 space-y-2" data-testid="fe-editor">
                    <datalist id="fe-actions">{actions.map((a) => <option key={a} value={a} />)}</datalist>
                    <div className="grid grid-cols-[1fr_8rem] gap-2">
                        <div>
                            <input data-testid="fe-action" aria-label="Action" list="fe-actions" placeholder="mcp:server/tool, skill:name or a2a:card" disabled={draft.id !== null} value={draft.action} onChange={(e) => setDraft({ ...draft, action: e.target.value })} className={`${input} w-full font-mono`} />
                            {problems.filter((p) => p.path === '/action').map((p) => <p key={p.problem} className="text-xs text-red-700" data-testid="fe-problem-/action">{p.problem}</p>)}
                        </div>
                        <select aria-label="Phase" value={draft.phase} disabled={draft.id !== null} onChange={(e) => setDraft({ ...draft, phase: e.target.value })} className={input}>
                            <option value="response">response</option>
                            <option value="error">error</option>
                        </select>
                    </div>
                    {draft.facts.map((f, i) => (
                        <div key={i} className="grid grid-cols-[1fr_2fr_6rem_auto_auto] gap-2 items-start">
                            <input data-testid={`fe-fact-name-${i}`} aria-label="Fact name" placeholder="verified" value={f.name} onChange={(e) => setFact(i, { name: e.target.value })} className={`${input} font-mono`} />
                            <div>
                                <input data-testid={`fe-fact-path-${i}`} aria-label="JSON Pointer" placeholder="/structuredContent/verified" value={f.path} onChange={(e) => setFact(i, { path: e.target.value })} className={`${input} w-full font-mono`} />
                                {problems.filter((p) => p.path === `/facts/${i}/path`).map((p) => <p key={p.problem} className="text-xs text-red-700" data-testid={`fe-problem-/facts/${i}/path`}>{p.problem}</p>)}
                            </div>
                            <select aria-label="Type" value={f.type} onChange={(e) => setFact(i, { type: e.target.value })} className={input}>{FACT_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}</select>
                            <label className="text-xs flex items-center gap-1 pt-2"><input type="checkbox" checked={f.sensitive} onChange={(e) => setFact(i, { sensitive: e.target.checked })} />sensitive</label>
                            <button type="button" aria-label="Remove fact" onClick={() => setDraft({ ...draft, facts: draft.facts.filter((_, j) => j !== i) })} className="pt-2"><Trash2 className="w-4 h-4" /></button>
                        </div>
                    ))}
                    {problems.filter((p) => !/^\/(action|facts\/\d+\/path)$/.test(p.path)).map((p) => <p key={p.path + p.problem} className="text-xs text-red-700" data-testid={`fe-problem-${p.path}`}>{p.path}: {p.problem}</p>)}
                    {saveError && <p className="text-xs text-red-700" data-testid="fe-save-error">{saveError}</p>}
                    <div className="flex gap-2">
                        {draft.facts.length < 16 && <button type="button" data-testid="fe-add-fact" onClick={() => setDraft({ ...draft, facts: [...draft.facts, { name: '', path: '', type: 'string', sensitive: false }] })} className="text-xs underline">Add fact</button>}
                        <button type="button" data-testid="fe-save" onClick={() => void save()} className="px-3 py-1 text-xs border border-strong rounded-lg">Save</button>
                        <button type="button" onClick={() => setDraft(null)} className="px-3 py-1 text-xs border border-default rounded-lg">Cancel</button>
                    </div>
                </div>
            )}
        </div>
    );
}
