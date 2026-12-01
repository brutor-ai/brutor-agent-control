/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useState } from 'react';
import { Loader2, ShieldAlert, X } from 'lucide-react';
import type { PoisonedToolFinding } from '../../../lib/types';
import { MIN_REVIEW_REASON, type MetadataReview } from '../../../lib/toolMetadataReview';
import { errorMessage } from '../../../lib/narrow';

/**
 * The one dialog for tool metadata that breaks the built-in injection
 * baseline, for upstream MCP servers and virtual servers alike.
 *
 * - `refused`: the save was refused. It lists every finding; an
 *   administrator may accept them with a reason, which sends the same save
 *   again with `metadata_review` (the hash of exactly the metadata shown).
 *   The acceptance is stored and audited; any later change of the metadata
 *   is scanned again and needs a new review.
 * - `accepted`: the save stored metadata an administrator reviewed; the
 *   findings stay visible here and in Mission Control.
 */
export interface ToolMetadataReviewDialogProps {
    mode: 'refused' | 'accepted';
    serverName: string;
    findings: PoisonedToolFinding[];
    /** The hash the refusal names (`refused` only). */
    metadataHash?: string;
    /** The refusal said the review sent was of other metadata. */
    stale?: boolean;
    /** Sends the save again with the review (`refused` only). */
    onAccept?: (review: MetadataReview) => Promise<void>;
    onClose: () => void;
}

const fieldChip = (fieldKind: string) =>
    fieldKind === 'name'
        ? 'bg-red-100 text-red-800 border-red-200'
        : fieldKind === 'title'
            ? 'bg-orange-100 text-orange-800 border-orange-200'
            : 'bg-amber-100 text-amber-800 border-amber-200';

const ToolMetadataReviewDialog: React.FC<ToolMetadataReviewDialogProps> = ({
    mode,
    serverName,
    findings,
    metadataHash,
    stale = false,
    onAccept,
    onClose,
}) => {
    const [reason, setReason] = useState('');
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const refused = mode === 'refused';
    const reasonOk = reason.trim().length >= MIN_REVIEW_REASON;

    const accept = async () => {
        if (!onAccept || !metadataHash || !reasonOk) return;
        setSaving(true);
        setError(null);
        try {
            await onAccept({ metadata_hash: metadataHash, reason: reason.trim() });
        } catch (e) {
            setError(errorMessage(e, 'The save failed.'));
        } finally {
            setSaving(false);
        }
    };

    return (
        <div
            className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50 p-4"
            onMouseDown={(e) => {
                if (e.target === e.currentTarget && !saving) onClose();
            }}
        >
            <div
                role="dialog"
                aria-label="Tool metadata review"
                className="bg-surface rounded-lg shadow-xl w-full max-w-2xl max-h-[90vh] flex flex-col"
                onMouseDown={(e) => e.stopPropagation()}
            >
                <div className="flex items-center justify-between px-5 py-3 border-b border-default flex-shrink-0 bg-red-50">
                    <div className="flex items-center gap-3">
                        <ShieldAlert className="w-6 h-6 text-red-600" />
                        <div>
                            <h2 className="text-base font-semibold text-red-800">
                                {refused ? 'Tool metadata refused' : 'Reviewed tool metadata saved'}
                            </h2>
                            <p className="text-xs text-red-700 mt-0.5">
                                {serverName} — {findings.length} metadata field{findings.length === 1 ? ' breaks' : 's break'} the tool-metadata injection baseline
                            </p>
                        </div>
                    </div>
                    <button
                        onClick={onClose}
                        disabled={saving}
                        className="p-2 text-muted hover:text-default hover:bg-surface-alt rounded-md transition-colors"
                        aria-label="Dismiss"
                    >
                        <X className="w-5 h-5" />
                    </button>
                </div>

                <div className="scroll-region p-5 space-y-3">
                    <p className="text-sm text-secondary">
                        {refused
                            ? 'Nothing was saved. These names and descriptions reach every client model that lists them and read as instructions to the model. Correct them, or, if you have read them and they are what the tool really does, accept them with a reason: the acceptance covers exactly this metadata, is recorded in the audit log, and any later change is checked again.'
                            : 'The save stored metadata that breaks the baseline because an administrator reviewed exactly this metadata. The findings stay visible as Mission Control alerts.'}
                    </p>
                    {stale && (
                        <p className="text-sm text-red-700">
                            The metadata changed after it was reviewed. Review the findings below again.
                        </p>
                    )}
                    {findings.map((f, i) => (
                        <div
                            key={`${f.capability ?? 'tool'}-${f.tool_name}-${f.field_kind}-${i}`}
                            className="border border-red-200 rounded-lg p-3 bg-red-50/40"
                        >
                            <div className="flex items-center justify-between mb-2 gap-2 flex-wrap">
                                <div className="flex items-center gap-2">
                                    <span className="font-mono text-sm font-semibold text-red-800">{f.tool_name}</span>
                                    <span className={`text-[10px] font-medium uppercase px-1.5 py-0.5 rounded border ${fieldChip(f.field_kind)}`}>
                                        {`${f.capability ?? 'tool'} ${f.field_kind}`}
                                    </span>
                                </div>
                                <div className="flex flex-wrap gap-1">
                                    {f.rules.map((r) => (
                                        <span
                                            key={r.rule}
                                            title={`${r.description}: ${r.excerpt}`}
                                            className="text-[10px] font-mono px-1.5 py-0.5 rounded border border-red-200 bg-red-50 text-red-800"
                                        >
                                            {r.rule}
                                        </span>
                                    ))}
                                </div>
                            </div>
                            <pre className="text-xs font-mono whitespace-pre-wrap break-words bg-surface border border-default rounded p-2 max-h-32 overflow-y-auto">
                                {f.description_excerpt}{f.description_truncated ? '\n…' : ''}
                            </pre>
                        </div>
                    ))}
                    {refused && onAccept && (
                        <div>
                            <label htmlFor="tool-metadata-review-reason" className="block text-xs font-medium text-secondary mb-1">
                                Why these findings are acceptable (recorded in the audit log)
                            </label>
                            <textarea
                                id="tool-metadata-review-reason"
                                value={reason}
                                onChange={(e) => setReason(e.target.value)}
                                rows={3}
                                className="w-full px-3 py-2 text-sm border border-strong rounded-md focus:outline-none focus:ring-2 focus:ring-primary-500"
                            />
                            <p className="text-xs text-muted mt-1">At least {MIN_REVIEW_REASON} characters.</p>
                        </div>
                    )}
                    {error && <p className="text-sm text-red-700">{error}</p>}
                </div>

                <div className="flex items-center justify-end gap-2 px-5 py-3 border-t border-default flex-shrink-0 bg-surface-alt">
                    {refused && onAccept && (
                        <button
                            onClick={() => { void accept(); }}
                            disabled={!reasonOk || saving}
                            className="text-xs font-medium px-4 py-1.5 rounded-md bg-red-600 text-white hover:bg-red-700 transition-colors disabled:opacity-50 disabled:cursor-not-allowed inline-flex items-center gap-1"
                        >
                            {saving && <Loader2 className="w-3 h-3 animate-spin" />}
                            Accept findings and save
                        </button>
                    )}
                    <button
                        onClick={onClose}
                        disabled={saving}
                        className="text-xs font-medium px-4 py-1.5 rounded-md bg-primary-600 text-white hover:bg-primary-700 transition-colors"
                    >
                        {refused ? 'Cancel' : 'Close'}
                    </button>
                </div>
            </div>
        </div>
    );
};

export default ToolMetadataReviewDialog;
