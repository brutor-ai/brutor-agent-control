/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A searchable choice of one AI System of the tenant: type part of its name
 * or ID, and pick it from the systems the Control Plane finds (its active AI
 * Systems, scoped to the caller's tenant, at most `SEARCH_LIMIT`). Each is
 * shown with its name, its lifecycle stage and its ID; the chosen one stays
 * shown until it is cleared.
 *
 * A combobox (WAI-ARIA 1.2): the input owns a listbox of options, which the
 * arrow keys move through, Enter picks and Escape closes. The search waits
 * for a pause in typing, and an answer that arrives after a newer search
 * started is dropped.
 */

import React, { useEffect, useId, useRef, useState } from 'react';
import { Loader2, Search, X } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import { useDebouncedValue } from '../../hooks/useDebouncedValue';
import { runBackground } from '../../lib/asyncSafe';
import { LIFECYCLE_STAGE_LABEL, type LifecycleStage } from '../../lib/aiAssetTypes';
import { errorMessage } from '../../lib/narrow';

/** How many systems one search shows. */
export const SEARCH_LIMIT = 20;

export interface PickedAISystem {
    id: string;
    name: string;
    lifecycle_stage: LifecycleStage;
}

interface Props {
    /** The id of the input, for its label. */
    id: string;
    value: PickedAISystem | null;
    onChange: (value: PickedAISystem | null) => void;
    placeholder?: string;
}

/** The stage as a person reads it. */
function stageText(stage: LifecycleStage): string {
    return LIFECYCLE_STAGE_LABEL[stage];
}

const AISystemPicker: React.FC<Props> = ({ id, value, onChange, placeholder = 'Search the AI Systems of this tenant by name or ID' }) => {
    const { gatewayClient } = useGateway();
    const listId = useId();
    const [query, setQuery] = useState('');
    const [open, setOpen] = useState(false);
    const [options, setOptions] = useState<PickedAISystem[]>([]);
    const [loading, setLoading] = useState(false);
    const [failure, setFailure] = useState<string | null>(null);
    const [active, setActive] = useState(-1);
    const debounced = useDebouncedValue(query, 250);
    const asked = useRef(0);
    // The client is read when a search starts; a new client object does not start one.
    const client = useRef(gatewayClient);
    useEffect(() => {
        client.current = gatewayClient;
    });

    useEffect(() => {
        const gateway = client.current;
        if (!open || !gateway) return;
        const ask = ++asked.current;
        setLoading(true);
        setFailure(null);
        runBackground(
            (async () => {
                try {
                    const answer = await gateway.searchAISystems(debounced, SEARCH_LIMIT);
                    if (ask !== asked.current) return;
                    // The search is of AI Systems, each with a stage; the group type
                    // that serves every kind of group types it as optional.
                    setOptions(answer.groups.flatMap((group) => group.lifecycle_stage ? [{ id: group.id, name: group.display_name || group.name, lifecycle_stage: group.lifecycle_stage }] : []));
                    setActive(-1);
                } catch (err) {
                    if (ask === asked.current) {
                        setOptions([]);
                        setFailure(errorMessage(err, 'The AI Systems could not be searched.'));
                    }
                } finally {
                    if (ask === asked.current) setLoading(false);
                }
            })(),
            'search AI Systems',
        );
    }, [open, debounced]);

    const pick = (system: PickedAISystem) => {
        onChange(system);
        setOpen(false);
        setQuery('');
    };

    if (value) {
        return (
            <div className="flex items-center justify-between gap-2 px-3 py-2 border border-strong rounded-md text-sm" data-testid="ai-system-picked">
                <span className="min-w-0">
                    <span className="text-default font-medium">{value.name}</span>
                    <span className="ml-2 text-xs text-secondary" data-testid="ai-system-picked-stage">
                        {stageText(value.lifecycle_stage)}
                    </span>
                    <span className="ml-2 text-xs text-muted font-mono break-all">{value.id}</span>
                </span>
                <button type="button" onClick={() => onChange(null)} aria-label={`Clear the AI System ${value.name}`} className="p-1 hover:bg-surface-raised rounded">
                    <X className="w-4 h-4 text-muted" />
                </button>
            </div>
        );
    }

    const onKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
        if (event.key === 'ArrowDown') {
            event.preventDefault();
            setOpen(true);
            setActive((at) => Math.min(at + 1, options.length - 1));
        } else if (event.key === 'ArrowUp') {
            event.preventDefault();
            setActive((at) => Math.max(at - 1, 0));
        } else if (event.key === 'Enter' && open && active >= 0 && options[active]) {
            event.preventDefault();
            pick(options[active]);
        } else if (event.key === 'Escape') {
            setOpen(false);
        }
    };

    return (
        <div className="relative">
            <div className="flex items-center gap-2 px-3 py-2 border border-strong rounded-md focus-within:ring-2 focus-within:ring-blue-500">
                <Search className="w-4 h-4 text-muted flex-shrink-0" />
                <input
                    id={id}
                    role="combobox"
                    aria-expanded={open}
                    aria-controls={listId}
                    aria-autocomplete="list"
                    aria-activedescendant={open && active >= 0 && options[active] ? `${listId}-${active}` : undefined}
                    value={query}
                    onChange={(e) => {
                        setQuery(e.target.value);
                        setOpen(true);
                    }}
                    onFocus={() => setOpen(true)}
                    onBlur={() => setOpen(false)}
                    onKeyDown={onKeyDown}
                    autoComplete="off"
                    className="w-full text-sm bg-transparent focus:outline-none"
                    placeholder={placeholder}
                />
                {loading && <Loader2 className="w-4 h-4 animate-spin text-muted" aria-label="searching" />}
            </div>
            {open && (
                <ul id={listId} role="listbox" className="absolute z-10 mt-1 w-full max-h-64 overflow-auto bg-surface border border-default rounded-md shadow-lg text-sm">
                    {failure && (
                        <li className="px-3 py-2 text-red-700" role="alert">
                            {failure}
                        </li>
                    )}
                    {!failure && !loading && options.length === 0 && (
                        <li className="px-3 py-2 text-muted" data-testid="ai-system-none">
                            {debounced.trim() ? 'No AI System of this tenant matches.' : 'This tenant has no active AI System.'}
                        </li>
                    )}
                    {options.map((system, index) => (
                        <li
                            key={system.id}
                            id={`${listId}-${index}`}
                            role="option"
                            aria-selected={index === active}
                            // Picked on mouse down, before the input's blur closes the list.
                            onMouseDown={(e) => {
                                e.preventDefault();
                                pick(system);
                            }}
                            className={`px-3 py-2 cursor-pointer ${index === active ? 'bg-surface-raised' : 'hover:bg-surface-alt'}`}
                        >
                            <span className="text-default">{system.name}</span>
                            <span className="ml-2 text-xs text-secondary">{stageText(system.lifecycle_stage)}</span>
                            <span className="block text-xs text-muted font-mono break-all">{system.id}</span>
                        </li>
                    ))}
                </ul>
            )}
        </div>
    );
};

export default AISystemPicker;
