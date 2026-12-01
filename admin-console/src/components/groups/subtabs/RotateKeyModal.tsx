/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Rotate an API key: the Control Plane mints a successor with the same
 * bindings (group, agent, user, skills, allowed networks) and ends the old
 * key at the end of an overlap, so the clients that hold it have time to
 * switch. The successor's secret is shown here once.
 */

import React, { useState } from 'react';
import { AlertCircle, Loader2, RotateCw, X } from 'lucide-react';

import { useGateway } from '../../../hooks/useGateway';
import { asyncHandler } from '../../../lib/asyncSafe';
import { errorMessage } from '../../../lib/narrow';
import { SecretShownOnce } from '../../common/SecretShownOnceModal';
import { ROTATION_OVERLAP_HOURS, rotationRefusal, type Rotation } from '../../../lib/identityPolicy';

interface Props {
    apiKey: { id: string; name: string; expires_at?: string | null };
    onClose: () => void;
    /** Called once the successor exists, before its secret is dismissed. */
    onRotated: (rotation: Rotation) => void;
}

const when = (iso: string): string => new Date(iso).toLocaleString();

const RotateKeyModal: React.FC<Props> = ({ apiKey, onClose, onRotated }) => {
    const { gatewayClient } = useGateway();
    const [overlap, setOverlap] = useState<string>(String(ROTATION_OVERLAP_HOURS.default));
    const [expiresAt, setExpiresAt] = useState('');
    const [rotating, setRotating] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [rotated, setRotated] = useState<Rotation | null>(null);

    const hours = Number(overlap);
    const overlapProblem =
        !Number.isInteger(hours) || hours < ROTATION_OVERLAP_HOURS.min || hours > ROTATION_OVERLAP_HOURS.max
            ? `Between ${ROTATION_OVERLAP_HOURS.min} and ${ROTATION_OVERLAP_HOURS.max} hours.`
            : null;

    const rotate = async () => {
        setRotating(true);
        setError(null);
        try {
            const answer = await gatewayClient.rotateGroupAPIKey(apiKey.id, {
                overlap_hours: hours,
                expires_at: expiresAt ? new Date(expiresAt).toISOString() : null,
            });
            setRotated(answer);
            onRotated(answer);
        } catch (err) {
            setError(rotationRefusal(err) ?? errorMessage(err, 'The key was not rotated'));
        } finally {
            setRotating(false);
        }
    };

    const close = () => {
        // The secret leaves the screen with the dialog.
        setRotated(null);
        onClose();
    };

    return (
        <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-[60]" role="dialog" aria-label="Rotate API key">
            <div className="bg-surface rounded-lg shadow-xl max-w-lg w-full mx-4">
                <div className="flex items-center justify-between px-6 py-4 border-b border-default">
                    <div className="flex items-center gap-2">
                        <RotateCw className="w-5 h-5 text-primary-600" />
                        <h3 className="text-lg font-semibold text-default">Rotate {apiKey.name}</h3>
                    </div>
                    <button type="button" onClick={close} className="text-muted hover:text-secondary" aria-label="Close">
                        <X className="w-5 h-5" />
                    </button>
                </div>

                {rotated ? (
                    <div className="p-6 space-y-4">
                        <SecretShownOnce
                            secret={rotated.secret}
                            label="The new key"
                            warning="This is the only time the new key is shown. Copy it and store it securely."
                            testId="rotated-secret"
                        />
                        <p className="text-sm text-secondary" data-testid="rotated-predecessor">
                            The old key stops working at {when(rotated.predecessor.rotation_overlap_until)}. Move every client to the new key before then.
                        </p>
                        <div className="flex justify-end">
                            <button type="button" onClick={close} className="px-4 py-2 bg-primary-600 text-white rounded-lg hover:bg-primary-700 text-sm">
                                Done
                            </button>
                        </div>
                    </div>
                ) : (
                    <div className="p-6 space-y-4">
                        <p className="text-sm text-secondary">
                            A new key is minted with this key&apos;s bindings and allowed networks. This key keeps working for the overlap, then
                            ends{apiKey.expires_at ? ` (or at its own expiry, ${when(apiKey.expires_at)}, if that is sooner)` : ''}. A key can be rotated once.
                        </p>
                        {error && (
                            <div className="flex items-start gap-2 p-3 border border-default rounded-lg bg-surface-alt text-sm text-red-700">
                                <AlertCircle className="w-4 h-4 mt-0.5 shrink-0" />
                                <span>{error}</span>
                            </div>
                        )}
                        <div>
                            <label htmlFor="rotate-overlap" className="block text-sm font-medium text-secondary mb-1">
                                Overlap (hours)
                            </label>
                            <input
                                id="rotate-overlap"
                                type="number"
                                min={ROTATION_OVERLAP_HOURS.min}
                                max={ROTATION_OVERLAP_HOURS.max}
                                value={overlap}
                                onChange={(e) => setOverlap(e.target.value)}
                                className="w-32 px-2 py-1 text-sm border border-strong rounded"
                            />
                            {overlapProblem && <p className="text-xs text-red-700 mt-1">{overlapProblem}</p>}
                        </div>
                        <div>
                            <label htmlFor="rotate-expires-at" className="block text-sm font-medium text-secondary mb-1">
                                New key expires (optional)
                            </label>
                            <input
                                id="rotate-expires-at"
                                type="datetime-local"
                                value={expiresAt}
                                onChange={(e) => setExpiresAt(e.target.value)}
                                className="px-2 py-1 text-sm border border-strong rounded"
                            />
                            <p className="text-xs text-muted mt-1">Empty: the new key lives as long as this one was given to live.</p>
                        </div>
                        <div className="flex justify-end gap-2">
                            <button type="button" onClick={close} className="px-4 py-2 border border-strong text-secondary rounded-lg text-sm">
                                Cancel
                            </button>
                            <button
                                type="button"
                                disabled={rotating || overlapProblem !== null}
                                onClick={asyncHandler(rotate, 'rotate key')}
                                className="px-4 py-2 bg-primary-600 text-white rounded-lg hover:bg-primary-700 text-sm disabled:opacity-50 flex items-center gap-1.5"
                            >
                                {rotating && <Loader2 className="w-4 h-4 animate-spin" />}
                                Rotate key
                            </button>
                        </div>
                    </div>
                )}
            </div>
        </div>
    );
};

export default RotateKeyModal;
