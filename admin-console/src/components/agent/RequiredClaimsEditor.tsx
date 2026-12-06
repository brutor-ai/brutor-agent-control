/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The claims an agent identity pins: the gateway accepts a token for the
 * identity only when each named claim is at the top level of the token and
 * equal to the value, type included ("123" is not 123). No pattern, prefix
 * or case folding.
 *
 * Rows of a name, a type (string, number, boolean) and a value. Under the
 * rows: what the Control Plane said of the claims (`serverProblems`, from
 * its own check, which the dialog asks), what cannot be sent at all (a value
 * not of its type, `claimsFromRows`), and what the kind of the identity's
 * provider needs pinned (`hint`, also the Control Plane's). The editor has no
 * rule of its own: an empty string is a value, and nothing is capped here.
 */

import React from 'react';
import { Plus, Trash2 } from 'lucide-react';

import { CLAIM_TYPES, claimsFromRows, type ClaimRow, type ClaimType } from '../../lib/workloadPresets';

interface RequiredClaimsEditorProps {
    rows: readonly ClaimRow[];
    onChange: (rows: ClaimRow[]) => void;
    /** What the provider's kind needs pinned and the rows do not, as the Control Plane says it, or null. */
    hint?: string | null;
    /** What the Control Plane's check said is wrong with the claims, one sentence each. */
    serverProblems?: readonly string[];
}

const inputCls = 'border border-strong rounded-lg px-2 py-1.5 bg-surface text-sm';

const RequiredClaimsEditor: React.FC<RequiredClaimsEditorProps> = ({ rows, onChange, hint, serverProblems = [] }) => {
    const problems = [...serverProblems, ...claimsFromRows(rows).problems];
    // Allowed, and worth knowing: an empty value matches only an empty claim.
    const empty = rows.filter((row) => row.type === 'string' && row.name !== '' && row.value === '').map((row) => row.name);
    const update = (index: number, change: Partial<ClaimRow>) =>
        onChange(rows.map((row, i) => {
            if (i !== index) return row;
            const next = { ...row, ...change };
            // A boolean takes true or false; switching to it starts at true.
            if (change.type === 'boolean' && next.value !== 'true' && next.value !== 'false') next.value = 'true';
            return next;
        }));

    return (
        <div className="space-y-2" data-testid="required-claims">
            <div>
                <h4 className="text-sm text-secondary">Pinned claims (optional)</h4>
                <p className="text-xs text-muted" data-testid="claims-rule">
                    The gateway accepts a token for this agent only when each claim below is in the token and equal to the value exactly, type included.
                </p>
            </div>
            {rows.map((row, index) => (
                <div key={index} className="flex items-center gap-2" data-testid={`claim-row-${index}`}>
                    <input
                        aria-label="Claim name"
                        value={row.name}
                        onChange={(e) => update(index, { name: e.target.value })}
                        className={`${inputCls} font-mono w-1/3`}
                        placeholder="repository"
                    />
                    <select
                        aria-label="Claim type"
                        value={row.type}
                        onChange={(e) => update(index, { type: CLAIM_TYPES.find((t) => t === e.target.value) ?? 'string' })}
                        className={inputCls}
                    >
                        {CLAIM_TYPES.map((t: ClaimType) => <option key={t} value={t}>{t}</option>)}
                    </select>
                    {row.type === 'boolean' ? (
                        <select aria-label="Claim value" value={row.value} onChange={(e) => update(index, { value: e.target.value })} className={`${inputCls} flex-1`}>
                            <option value="true">true</option>
                            <option value="false">false</option>
                        </select>
                    ) : (
                        <input
                            aria-label="Claim value"
                            value={row.value}
                            inputMode={row.type === 'integer' ? 'numeric' : undefined}
                            onChange={(e) => update(index, { value: e.target.value })}
                            className={`${inputCls} font-mono flex-1`}
                            placeholder={row.type === 'integer' ? '123' : 'acme/billing'}
                        />
                    )}
                    <button
                        type="button"
                        aria-label={`Remove ${row.name || 'claim'}`}
                        onClick={() => onChange(rows.filter((_, i) => i !== index))}
                        className="p-1.5 text-muted hover:text-red-600 rounded"
                    >
                        <Trash2 className="w-4 h-4" />
                    </button>
                </div>
            ))}
            <button
                type="button"
                onClick={() => onChange([...rows, { name: '', type: 'string', value: '' }])}
                className="flex items-center gap-1 px-2 py-1 text-xs border border-strong rounded text-secondary hover:bg-surface-alt disabled:opacity-50"
            >
                <Plus className="w-3.5 h-3.5" /> Add claim
            </button>
            {problems.length > 0 && (
                <ul className="text-xs text-red-600 space-y-0.5" data-testid="claims-problems">
                    {problems.map((p) => <li key={p}>{p}</li>)}
                </ul>
            )}
            {empty.length > 0 && (
                <p className="text-xs text-muted" data-testid="claims-empty-note">
                    {empty.map((name) => `${name} is pinned to the empty string: it matches only a token whose ${name} is the empty string.`).join(' ')}
                </p>
            )}
            {hint && (
                <p className="text-xs text-amber-700" data-testid="claims-hint">{hint}</p>
            )}
        </div>
    );
};

export default RequiredClaimsEditor;
