/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Allowed addresses: the private addresses that MCP servers, models, agents,
 * identity providers and the like may be at. Three groups: ask what the policy
 * says of an address, allow one, and what is allowed now, with what the
 * configuration allows beside it, which cannot be changed here.
 *
 * An entry opens an address to everybody whose settings may name one, so adding
 * one, or letting one hold longer, asks for a fresh proof. Taking one back asks
 * for a confirmation only. The Control Plane checks every rule again.
 */

import React, { useCallback, useId, useState } from 'react';
import { CheckCircle, Lock, Plus, Search, XCircle } from 'lucide-react';

import { useAuth } from '../../hooks/useAuth';
import { useRead } from '../../hooks/useRead';
import { ALLOWED_ADDRESS_MANAGE } from '../../lib/allowedAddresses';
import { asyncHandler } from '../../lib/asyncSafe';
import type { AddressAnswer, AllowedAddress, AllowedAddresses } from '../../lib/gatewayApi/allowedAddresses';
import type { FreshProof } from '../../lib/freshProof';
import { refusalMessage } from '../../lib/serverRefusal';
import { useConfirm } from '../common/ConfirmationDialog';
import ReadFailureNotice from '../common/ReadFailureNotice';
import { Field, Group } from '../common/HelpedFields';
import { TABLE_CONTAINER, TABLE_TBODY, TABLE_TH, TABLE_THEAD } from '../ui/tableStyles';
import { FIELD, MAIN, Note, PLAIN, Problem } from '../users/PasskeyPieces';
import { ProveItIsYou } from '../users/ProveItIsYou';

const WHY_AGAIN = 'An entry opens an address inside your network. Somebody who finds your computer unlocked, or steals your session, must not be able to do that. So this asks again, every time.';

const STATE: Record<string, { text: string; style: string }> = {
    in_force: { text: 'In force', style: 'bg-green-100 text-green-800' },
    expired: { text: 'Ended', style: 'bg-surface-raised text-secondary' },
    not_in_force: { text: 'Not in force', style: 'bg-amber-100 text-amber-800' },
};

/** A moment as a `datetime-local` field writes it, in the person's own time. */
function asField(moment: string | null | undefined): string {
    if (!moment) return '';
    const at = new Date(moment);
    return new Date(at.getTime() - at.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}
const asMoment = (field: string): string | null => (field ? new Date(field).toISOString() : null);

const REASON_HELP = 'What the address is for and who asked for it. Whoever looks at this list later, or at the audit trail, reads it.';
const END_HELP = 'From this moment the address is refused again, by itself. Use it for a trial or a migration. Without it, the entry holds until somebody removes it.';

/** `changes`: how often the list was changed here. An answer of before the last change is not shown: it may be another now. */
const TestAddress: React.FC<{ onAdd: ((address: string) => void) | null; changes: number; initial?: string }> = ({ onAdd, changes, initial = '' }) => {
    const { gatewayClient } = useAuth();
    const [destination, setDestination] = useState(initial);
    const [answered, setAnswer] = useState<{ answer: AddressAnswer; changes: number } | null>(null);
    const answer = answered?.changes === changes ? answered.answer : null;
    const [problem, setProblem] = useState('');
    const [busy, setBusy] = useState(false);

    const ask = async (event: React.FormEvent) => {
        event.preventDefault();
        setBusy(true);
        setProblem('');
        setAnswer(null);
        try {
            setAnswer({ answer: await gatewayClient.testAddress(destination.trim()), changes });
        } catch (error) {
            setProblem(refusalMessage(error, 'The policy could not be asked. Try again.'));
        } finally {
            setBusy(false);
        }
    };
    const toAdd = answer?.add ?? null;
    return (
        <Group title="Test an address" help="Says whether the outbound policy lets this installation call an address, and why. It looks a name up and connects to nothing, so it does not say whether a server answers there.">
            <form onSubmit={asyncHandler(ask, 'test an address')} className="flex flex-col sm:flex-row sm:items-end gap-3">
                <div className="flex-1 min-w-0">
                    <Field label="Address or URL" help="A host name, an IP address or the whole URL of an MCP server, a model or an agent. Of a URL, only the host counts.">
                        {(id) => (
                            <input id={id} className={FIELD} value={destination} maxLength={2048} required autoComplete="off" spellCheck={false}
                                placeholder="https://mcp.corp.example/mcp" onChange={(e) => { setDestination(e.target.value); setAnswer(null); }} />
                        )}
                    </Field>
                </div>
                <button type="submit" className={PLAIN} disabled={busy || destination.trim() === ''}>
                    <Search className="w-4 h-4" aria-hidden="true" /> {busy ? 'One moment' : 'Test'}
                </button>
            </form>
            {problem && <Problem>{problem}</Problem>}
            <div role="status">
                {answer && (
                    <div className="flex items-start gap-2 text-sm" data-testid="address-answer">
                        {answer.allowed
                            ? <CheckCircle className="w-5 h-5 flex-shrink-0 text-green-600" aria-hidden="true" />
                            : <XCircle className="w-5 h-5 flex-shrink-0 text-red-600" aria-hidden="true" />}
                        <div className="min-w-0 space-y-2">
                            <p className="text-default break-words"><strong>{answer.host} is {answer.allowed ? 'allowed' : 'refused'}.</strong> {answer.because}</p>
                            {toAdd !== null && onAdd && (
                                <button type="button" className={PLAIN} onClick={() => onAdd(toAdd)}><Plus className="w-4 h-4" aria-hidden="true" /> Allow {toAdd}</button>
                            )}
                        </div>
                    </div>
                )}
            </div>
        </Group>
    );
};

interface Draft { address: string; reason: string; ends: string }

const AllowAddress: React.FC<{ draft: Draft; setDraft: (draft: Draft) => void; limits: string[]; onDone: (said: string) => void }> = ({ draft, setDraft, limits, onDone }) => {
    const { gatewayClient } = useAuth();
    const [proving, setProving] = useState(false);
    const set = (part: Partial<Draft>) => { setDraft({ ...draft, ...part }); setProving(false); };

    const allow = async (proof: FreshProof) => {
        const entry = await gatewayClient.allowAddress({
            address: draft.address.trim(), reason: draft.reason.trim(), expires_at: asMoment(draft.ends), proof,
        });
        setProving(false);
        setDraft({ address: '', reason: '', ends: '' });
        onDone(`${entry.address} is allowed. Every service knows it within about five seconds.`);
    };
    return (
        <Group title="Allow an address" help="Add the address of a server in your own network, for example a new MCP server. It holds within about five seconds, and nothing is restarted.">
            <form className="space-y-4" onSubmit={(event) => { event.preventDefault(); setProving(true); }}>
                <div className="grid gap-4 md:grid-cols-2">
                    <Field label="Address" help="A host name (mcp.corp.example), a domain with all its names (*.lab.example), an IP address (10.20.0.7) or a network (10.20.4.0/24, from /16 on). No port and no https://. Name as little as you need.">
                        {(id) => (
                            <input id={id} className={FIELD} value={draft.address} maxLength={255} required autoComplete="off" spellCheck={false}
                                placeholder="mcp.corp.example" onChange={(e) => set({ address: e.target.value })} />
                        )}
                    </Field>
                    <Field label="Ends" optional help={END_HELP}>
                        {(id) => <input id={id} type="datetime-local" className={FIELD} value={draft.ends} onChange={(e) => set({ ends: e.target.value })} />}
                    </Field>
                </div>
                <Field label="Reason" help={REASON_HELP}>
                    {(id) => (
                        <input id={id} className={FIELD} value={draft.reason} maxLength={500} required
                            placeholder="MCP server of the warehouse team" onChange={(e) => set({ reason: e.target.value })} />
                    )}
                </Field>
                {limits.length > 0 && (
                    <p className="text-sm text-secondary">The operator allows entries inside these only: <span className="font-mono break-words">{limits.join(', ')}</span></p>
                )}
                {!proving && (
                    <button type="submit" className={MAIN} disabled={!draft.address.trim() || !draft.reason.trim()}>
                        <Plus className="w-4 h-4" aria-hidden="true" /> Allow the address
                    </button>
                )}
            </form>
            {proving && (
                <ProveItIsYou act="allow_address" why={WHY_AGAIN} button="Allow it" onProved={allow} onCancel={() => setProving(false)}>
                    <p>
                        From now on, every MCP server, model, agent, identity provider and webhook that somebody sets up here may
                        be at <strong className="break-all">{draft.address.trim()}</strong>.
                    </p>
                </ProveItIsYou>
            )}
        </Group>
    );
};

const ChangeEntry: React.FC<{ entry: AllowedAddress; onDone: (said: string) => void; onCancel: () => void }> = ({ entry, onDone, onCancel }) => {
    const { gatewayClient } = useAuth();
    const [reason, setReason] = useState(entry.reason);
    const [ends, setEnds] = useState(asField(entry.expires_at));
    const [proving, setProving] = useState(false);
    const [problem, setProblem] = useState('');
    // What was not touched is sent as it is stored: the field has no seconds.
    const expires = ends === asField(entry.expires_at) ? entry.expires_at ?? null : asMoment(ends);
    const longer = Boolean(entry.expires_at) && (expires === null || new Date(expires) > new Date(entry.expires_at ?? ''));

    const save = async (proof?: FreshProof) => {
        await gatewayClient.changeAllowedAddress(entry.id, { reason: reason.trim(), expires_at: expires, ...(proof ? { proof } : {}) });
        onDone(`${entry.address} is changed.`);
    };
    const submit = async (event: React.FormEvent) => {
        event.preventDefault();
        setProblem('');
        if (longer) {
            setProving(true);
            return;
        }
        try {
            await save();
        } catch (error) {
            setProblem(refusalMessage(error, 'The entry was not changed. Try again.'));
        }
    };
    return (
        <div className="p-4 space-y-4 bg-surface-alt">
            <form className="space-y-4" onSubmit={asyncHandler(submit, 'change an allowed address')}>
                <div className="grid gap-4 md:grid-cols-2">
                    <Field label="Reason" help={REASON_HELP}>
                        {(id) => <input id={id} className={FIELD} value={reason} maxLength={500} required onChange={(e) => setReason(e.target.value)} />}
                    </Field>
                    <Field label="Ends" optional help={`${END_HELP} To let it hold longer, you show again that it is you.`}>
                        {(id) => <input id={id} type="datetime-local" className={FIELD} value={ends} onChange={(e) => { setEnds(e.target.value); setProving(false); }} />}
                    </Field>
                </div>
                {problem && <Problem>{problem}</Problem>}
                {!proving && (
                    <div className="flex gap-2">
                        <button type="submit" className={MAIN} disabled={!reason.trim()}>Save</button>
                        <button type="button" className={PLAIN} onClick={onCancel}>Cancel</button>
                    </div>
                )}
            </form>
            {proving && <ProveItIsYou act="allow_address" why={WHY_AGAIN} button="Save" onProved={save} onCancel={() => setProving(false)} />}
        </div>
    );
};

const Entries: React.FC<{ list: AllowedAddresses; canChange: boolean; onDone: (said: string) => void }> = ({ list, canChange, onDone }) => {
    const { gatewayClient } = useAuth();
    const confirm = useConfirm();
    const [changing, setChanging] = useState<string | null>(null);
    const [problem, setProblem] = useState('');

    const remove = async (entry: AllowedAddress) => {
        const sure = await confirm({
            title: `Remove ${entry.address}?`,
            message: 'New calls to it are refused within about five seconds. A server, model or agent at this address stops working here. A call that is under way may finish.',
            confirmLabel: 'Remove', variant: 'danger',
        });
        if (!sure) return;
        setProblem('');
        try {
            await gatewayClient.removeAllowedAddress(entry.id);
            onDone(`${entry.address} is removed.`);
        } catch (error) {
            setProblem(refusalMessage(error, 'The entry was not removed. Try again.'));
        }
    };
    const columns = canChange ? 5 : 4;
    return (
        <Group title="Allowed now" help="Every private address this installation may call. Entries from the configuration are set by whoever operates the installation (BRUTOR_OUTBOUND_ALLOW_HOSTS) and change only there.">
            {problem && <Problem>{problem}</Problem>}
            <div className={`${TABLE_CONTAINER} overflow-x-auto`}>
                <table className="min-w-full text-sm">
                    <thead className={TABLE_THEAD}>
                        <tr>
                            {['Address', 'Reason', 'Added', 'State'].map((title) => <th key={title} scope="col" className={TABLE_TH}>{title}</th>)}
                            {canChange && <th scope="col" className={TABLE_TH}><span className="sr-only">Actions</span></th>}
                        </tr>
                    </thead>
                    <tbody className={TABLE_TBODY}>
                        {list.entries.map((entry) => {
                            const state = STATE[entry.state] ?? STATE.not_in_force;
                            return (
                                <React.Fragment key={entry.id}>
                                    <tr data-testid={`address-${entry.address}`}>
                                        <td className="px-4 py-3 font-mono break-all text-default">{entry.address}</td>
                                        <td className="px-4 py-3 text-secondary break-words">{entry.reason}</td>
                                        <td className="px-4 py-3 text-secondary">{entry.added_by}<br />{new Date(entry.added_at).toLocaleString()}</td>
                                        <td className="px-4 py-3 text-secondary">
                                            <span className={`inline-block px-2 py-0.5 rounded text-xs font-medium whitespace-nowrap ${state.style}`}>{state.text}</span>
                                            {entry.expires_at && <div className="mt-1">{entry.state === 'expired' ? 'Ended' : 'Until'} {new Date(entry.expires_at).toLocaleString()}</div>}
                                            {entry.problem && <div className="mt-1">{entry.problem}</div>}
                                        </td>
                                        {canChange && (
                                            <td className="px-4 py-3 text-right whitespace-nowrap">
                                                <button type="button" className="px-2 py-1 text-primary-600 hover:underline" aria-label={`Change ${entry.address}`} onClick={() => setChanging(entry.id)}>Change</button>
                                                <button type="button" className="px-2 py-1 text-red-600 hover:underline" aria-label={`Remove ${entry.address}`} onClick={asyncHandler(() => remove(entry), 'remove an allowed address')}>Remove</button>
                                            </td>
                                        )}
                                    </tr>
                                    {canChange && changing === entry.id && (
                                        <tr>
                                            <td colSpan={columns} className="p-0">
                                                <ChangeEntry entry={entry} onDone={(said) => { setChanging(null); onDone(said); }} onCancel={() => setChanging(null)} />
                                            </td>
                                        </tr>
                                    )}
                                </React.Fragment>
                            );
                        })}
                        {list.from_configuration.map((address) => (
                            <tr key={`configuration ${address}`} data-testid={`configured-${address}`}>
                                <td className="px-4 py-3 font-mono break-all text-default">{address}</td>
                                <td className="px-4 py-3 text-secondary" colSpan={2}>From the configuration</td>
                                <td className="px-4 py-3 text-secondary" colSpan={columns - 3}>
                                    <span className="inline-flex items-center gap-1"><Lock className="w-3.5 h-3.5" aria-hidden="true" /> Fixed</span>
                                </td>
                            </tr>
                        ))}
                        {list.entries.length + list.from_configuration.length === 0 && (
                            <tr><td colSpan={columns} className="px-4 py-6 text-center text-secondary">No private address is allowed. Public addresses need no entry.</td></tr>
                        )}
                    </tbody>
                </table>
            </div>
        </Group>
    );
};

const AllowedAddressesSection: React.FC<{ toAdd?: string }> = ({ toAdd = '' }) => {
    const { gatewayClient, hasPermission } = useAuth();
    const loader = useCallback((): Promise<AllowedAddresses> => gatewayClient.getAllowedAddresses(), [gatewayClient]);
    const read = useRead<AllowedAddresses>('allowed-addresses', 'the allowed addresses', loader);
    const [draft, setDraft] = useState<Draft>({ address: toAdd, reason: '', ends: '' });
    const [said, setSaid] = useState('');
    const [changes, setChanges] = useState(0);
    const list = read.data;
    const mayChange = hasPermission(ALLOWED_ADDRESS_MANAGE);
    const canChange = mayChange && list?.locked === false;
    const done = (what: string) => { setSaid(what); setChanges((n) => n + 1); read.reload(); };
    const id = useId();
    return (
        <section aria-labelledby={id} className="space-y-6">
            <div>
                <h2 id={id} className="text-lg font-semibold text-default">Allowed addresses</h2>
                <p className="mt-1 text-sm text-secondary">
                    Servers with a public address work without an entry. A private address, one inside your own network, is refused
                    until it is allowed here. What this installation itself runs on, such as its database, is never opened.
                </p>
            </div>
            <ReadFailureNotice failure={read.failure} onRetry={read.reload} />
            {list?.locked && (
                <Note>
                    The operator of this installation has locked this list, so it can be read and not changed. Ask whoever runs the
                    installation to add {toAdd ? <strong>{toAdd}</strong> : 'the address'} to BRUTOR_OUTBOUND_ALLOW_HOSTS, or to unlock the list
                    (BRUTOR_OUTBOUND_LIST_LOCK_ENABLED).
                </Note>
            )}
            <p role="status" className={said ? 'text-sm text-green-700 dark:text-green-400' : 'sr-only'}>{said}</p>
            {mayChange && <TestAddress initial={toAdd} changes={changes} onAdd={canChange ? (address) => setDraft({ ...draft, address }) : null} />}
            {canChange && <AllowAddress draft={draft} setDraft={setDraft} limits={list.limits} onDone={done} />}
            {list && <Entries list={list} canChange={canChange} onDone={done} />}
        </section>
    );
};

export default AllowedAddressesSection;
