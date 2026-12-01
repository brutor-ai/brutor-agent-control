/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The outcome-signing keys of an agent card: the public keys the agent signs
 * the basis of its outcomes with. Paste a JWK or a JWK Set; the form checks it
 * as the Control Plane does (`lib/outcomeSigningKeys`) and refuses anything
 * with private members before it is sent. The keys are listed by kid and type
 * and removed one at a time; the Control Plane's refusal is shown at the row
 * it names.
 */

import React, { useState } from 'react';
import { Trash2 } from 'lucide-react';

import {
    MAX_OUTCOME_SIGNING_KEYS,
    addSigningKeys,
    parseSigningKeyInput,
    removeSigningKey,
    signingKeyRows,
    type OutcomeSigningJwks,
} from '../../lib/outcomeSigningKeys';

/** A refusal of the Control Plane: the row it names (null: the set as a whole) and its sentence. */
export interface SigningKeysRefusal {
    row: number | null;
    message: string;
}

interface Props {
    value: OutcomeSigningJwks | null;
    onChange: (next: OutcomeSigningJwks | null) => void;
    /** The Control Plane's refusal of the last save. */
    refusal: SigningKeysRefusal | null;
}

export const OutcomeSigningKeysEditor: React.FC<Props> = ({ value, onChange, refusal }) => {
    const [draft, setDraft] = useState('');
    const [formError, setFormError] = useState<string | null>(null);
    const rows = signingKeyRows(value);

    const add = () => {
        const parsed = parseSigningKeyInput(draft);
        // A pasted private key is not kept on the form: the text is dropped with the refusal.
        if (!parsed.ok) {
            setFormError(parsed.message);
            if (parsed.problem === 'private_key_material') setDraft('');
            return;
        }
        const next = addSigningKeys(value, parsed.keys);
        if (!next.ok) {
            setFormError(next.message);
            return;
        }
        setFormError(null);
        setDraft('');
        onChange(next.jwks);
    };

    const setError = formError ?? (refusal && refusal.row === null ? refusal.message : null);

    return (
        <div className="mt-6 pt-4 border-t border-default space-y-2" data-testid="signing-keys">
            <h4 className="text-xs font-semibold uppercase text-muted tracking-wider">Outcome signing keys</h4>
            <p className="text-xs text-muted" data-testid="signing-keys-help">
                The public keys this agent signs the basis of its outcomes with (a detached JWS). The gateway verifies the
                signature against these keys and records only the verdict. Register public keys only, Ed25519 or P-256,
                1 to {MAX_OUTCOME_SIGNING_KEYS}. To rotate, add the new key first and remove the old one later.
            </p>
            {rows.length === 0 ? (
                <p className="text-xs text-muted" data-testid="signing-keys-empty">
                    No keys registered. A delegate&apos;s signed basis cannot be verified for this agent.
                </p>
            ) : (
                <ul className="divide-y divide-default border border-default rounded-md">
                    {rows.map((r, i) => (
                        <li key={r.kid} className="px-3 py-2 text-sm" data-testid={`signing-key-${i}`}>
                            <div className="flex items-center justify-between gap-3">
                                <span className="min-w-0 break-all">
                                    <span className="font-mono text-default">{r.kid}</span>
                                    <span className="ml-2 text-xs text-muted">
                                        {r.type} · {r.alg}
                                    </span>
                                </span>
                                <button
                                    type="button"
                                    onClick={() => onChange(removeSigningKey(value, r.kid))}
                                    className="p-1 text-muted hover:text-red-600"
                                    aria-label={`Remove key ${r.kid}`}
                                    data-testid={`signing-key-${i}-remove`}
                                >
                                    <Trash2 className="w-4 h-4" />
                                </button>
                            </div>
                            {refusal?.row === i && (
                                <p className="mt-1 text-xs text-red-700 dark:text-red-300" role="alert" data-testid={`signing-key-${i}-error`}>
                                    {refusal.message}
                                </p>
                            )}
                        </li>
                    ))}
                </ul>
            )}
            <label className="block text-xs font-medium text-secondary" htmlFor="signing-keys-input">
                Add a public key (a JWK, or a JWK Set)
            </label>
            <textarea
                id="signing-keys-input"
                value={draft}
                onChange={(e) => {
                    setDraft(e.target.value);
                    setFormError(null);
                }}
                rows={4}
                spellCheck={false}
                autoComplete="off"
                className="w-full px-3 py-2 border border-strong rounded-md text-xs font-mono bg-surface"
                placeholder='{"kty":"OKP","crv":"Ed25519","kid":"2026-11","x":"…"}'
                data-testid="signing-keys-input"
            />
            {setError && (
                <p className="text-xs text-red-700 dark:text-red-300" role="alert" data-testid="signing-keys-error">
                    {setError}
                </p>
            )}
            <button
                type="button"
                onClick={add}
                disabled={draft.trim() === ''}
                className="px-3 py-1.5 text-sm border border-strong rounded-md hover:bg-surface-alt disabled:opacity-50"
                data-testid="signing-keys-add"
            >
                Add key
            </button>
        </div>
    );
};
