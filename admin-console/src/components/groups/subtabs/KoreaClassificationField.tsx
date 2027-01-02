/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * An AI System's Korea AI Basic Act classification, beside its EU AI Act
 * risk tier: the other input of the high-risk rule. A `high_impact` system is
 * high risk, and in production its credential floor is workload with proof
 * of possession.
 *
 * The classification lives in the system's compliance profile (the `korea`
 * block's `classification` field), so it is read from the profile and
 * written back with the rest of the profile as it is. A change is previewed
 * first (a dry run of the same declaration): when the floor would rise, the
 * credentials the gateway would refuse are shown and nothing is written
 * until the operator confirms. The full profile is edited under Compliance →
 * Profiles.
 */

import React, { useCallback, useEffect, useState } from 'react';
import { Loader, Save } from 'lucide-react';

import { useGateway } from '../../../hooks/useGateway';
import { useToast } from '../../common/Toast';
import { asyncHandler, runBackground } from '../../../lib/asyncSafe';
import { errorMessage, getRecord, getString, isRecord } from '../../../lib/narrow';
import { HIGH_RISK_CLASSIFICATIONS } from '../../../lib/aiAssetTypes';
import { useIdentityFloorPreview } from '../../identity/useIdentityFloorPreview';
import type { AISystemComplianceProfile } from '../../../lib/complianceEvidenceTypes';
import { RoleButton } from '../../common/RoleButton';

const KOREA = 'korea';
const FIELD = HIGH_RISK_CLASSIFICATIONS[KOREA]?.field ?? 'classification';
/** The classifications the Act knows; the Control Plane validates the value against its catalog. */
const CLASSIFICATIONS: ReadonlyArray<[string, string]> = [
    ['high_impact', 'High impact'],
    ['not_high_impact', 'Not high impact'],
];
const HIGH = HIGH_RISK_CLASSIFICATIONS[KOREA]?.values ?? ['high_impact'];

interface Props {
    aiSystemId: string;
    /** Whether the tenant declares the Korea AI Basic Act; null while unknown. */
    declared: boolean | null;
}

const classificationOf = (profile: AISystemComplianceProfile | null): string => getString(getRecord(profile?.frameworks, KOREA), FIELD) ?? '';

const KoreaClassificationField: React.FC<Props> = ({ aiSystemId, declared }) => {
    const { gatewayClient } = useGateway();
    const toast = useToast();
    const floorPreview = useIdentityFloorPreview();
    const [profile, setProfile] = useState<AISystemComplianceProfile | null>(null);
    const [error, setError] = useState<string | null>(null);
    const [value, setValue] = useState<string | null>(null);
    const [saving, setSaving] = useState(false);

    const load = useCallback(
        () =>
            gatewayClient.getAISystemComplianceProfile(aiSystemId).then(
                (read) => {
                    setProfile(read);
                    setError(null);
                },
                (err: unknown) => setError(errorMessage(err, 'Failed to load the compliance profile')),
            ),
        [gatewayClient, aiSystemId],
    );

    useEffect(() => {
        runBackground(load(), 'compliance profile');
    }, [load]);

    const stored = classificationOf(profile);
    const current = value ?? stored;
    const becomesHigh = HIGH.includes(current) && !HIGH.includes(stored);

    /** The profile as stored, with the classification changed and nothing else. */
    const body = () => {
        const frameworks = isRecord(profile?.frameworks) ? { ...profile.frameworks } : {};
        const block = { ...(getRecord(frameworks, KOREA) ?? {}) };
        if (current === '') delete block[FIELD];
        else block[FIELD] = current;
        return { core: isRecord(profile?.core) ? profile.core : {}, frameworks: { ...frameworks, [KOREA]: block } };
    };

    const write = async (): Promise<boolean> => {
        setSaving(true);
        try {
            const saved = await gatewayClient.putAISystemComplianceProfile(aiSystemId, body());
            setProfile(saved);
            setValue(null);
            toast.success('Korea classification declared', saved.sealed ? 'The declaration is sealed.' : 'The declaration was saved but not sealed.');
            return true;
        } catch (err) {
            toast.error('Save failed', errorMessage(err, 'Unknown error'));
            return false;
        } finally {
            setSaving(false);
        }
    };

    const save = () => floorPreview.guard(() => gatewayClient.previewAISystemComplianceProfile(aiSystemId, body()), write);

    return (
        <section className="bg-surface border border-default rounded-md p-4 space-y-3" data-testid="rg-korea-classification">
            <div className="flex items-baseline justify-between">
                <h4 className="text-sm font-semibold text-default">Korea AI Basic Act classification</h4>
                {declared === false && <span className="text-[11px] text-muted italic">Tenant has not declared the Korea AI Basic Act</span>}
            </div>
            <p className="text-xs text-secondary">
                Declared in the AI System’s compliance profile. A high-impact system is high risk: in production it requires workload identity with proof of possession.
            </p>
            {error && <p className="text-xs text-red-700">{error}</p>}
            {profile && (
                <>
                    <select
                            aria-label="Korea AI Basic Act classification"
                            value={current}
                            onChange={(e) => setValue(e.target.value)}
                            className="w-full px-3 py-2 text-sm border border-strong rounded bg-surface text-default focus:ring-2 focus:ring-primary-500"
                        >
                            <option value="">— Unclassified —</option>
                            {CLASSIFICATIONS.map(([v, label]) => (
                                <option key={v} value={v}>
                                    {label}
                                </option>
                            ))}
                    </select>
                    {becomesHigh && (
                        <p className="text-xs text-secondary" data-testid="rg-korea-floor-note">
                            High impact: if this AI System is in production, its credential floor rises to Workload + proof of possession at once, and the gateway refuses its
                            lower credentials from its next refresh. Before the save, the credentials that would be refused are previewed.
                        </p>
                    )}
                    <div className="flex justify-end">
                        <RoleButton needs="compliance:manage"
                            type="button"
                            onClick={asyncHandler(save, 'save Korea classification')}
                            disabled={current === stored || saving || floorPreview.busy}
                            className="inline-flex items-center gap-2 px-3 py-1.5 text-sm font-medium bg-primary-500 text-white rounded-md hover:bg-primary-600 disabled:opacity-50 disabled:cursor-not-allowed"
                        >
                            {saving || floorPreview.busy ? <Loader className="w-4 h-4 animate-spin" /> : <Save className="w-4 h-4" />}
                            Save classification
                        </RoleButton>
                    </div>
                </>
            )}
            {floorPreview.element}
        </section>
    );
};

export default KoreaClassificationField;
