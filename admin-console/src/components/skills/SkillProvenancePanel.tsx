/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The skill page's Provenance tab: where the version came from (origin type,
 * and the lineage origin of a new version), what it was imported from (source
 * digest, redacted locator), its parent version, whether its publisher was
 * verified, its content hash and bundle digest, and its dependency inventory.
 *
 * A digest is integrity evidence, never publisher authentication: no
 * signature is verified in this release, so a version never reads "verified".
 */

import React, { useEffect, useState } from 'react';
import { useGateway } from '../../hooks/useGateway';
import { failureSentence } from '../../lib/narrow';
import {
    ORIGIN_TYPE_LABELS,
    VERIFICATION_HELP,
    VERIFICATION_LABELS,
    provenanceValue,
    type ProvenanceFields,
} from '../../lib/skillProvenance';
import { ORIGIN_LABELS, type SkillOrigin } from '../../lib/skillAdmission';
import SkillDependencyInventory from './SkillDependencyInventory';

const Row: React.FC<{ label: string; testId: string; children: React.ReactNode }> = ({ label, testId, children }) => (
    <div className="grid grid-cols-1 sm:grid-cols-[11rem_1fr] gap-1 text-xs" data-testid={testId}>
        <dt className="text-muted">{label}</dt>
        <dd className="text-default break-all">{children}</dd>
    </div>
);

const SkillProvenancePanel: React.FC<{ skillId: string; fields: ProvenanceFields }> = ({ skillId, fields }) => {
    const { gatewayClient } = useGateway();
    const [lineage, setLineage] = useState<SkillOrigin | null>(null);
    const [lineageError, setLineageError] = useState('');
    const isCopy = fields.origin_type === 'new_version';

    // A new version is judged by its lineage's origin: the admission decision names it.
    useEffect(() => {
        if (!isCopy) return undefined;
        let cancelled = false;
        gatewayClient.getAgentSkillAdmission(skillId).then(
            (d) => {
                if (!cancelled) setLineage(d.origin);
            },
            (err: unknown) => {
                if (!cancelled) setLineageError(failureSentence('The lineage origin could not be read', err));
            },
        );
        return () => {
            cancelled = true;
        };
    }, [gatewayClient, skillId, isCopy]);

    const none = 'none (written here)';
    return (
        <div className="p-6 space-y-6 max-w-5xl" data-testid="skill-provenance">
            <section className="space-y-2">
                <h4 className="text-sm font-semibold text-default">Provenance and identity</h4>
                <dl className="space-y-1.5">
                    <Row label="Origin type" testId="prov-origin">
                        {fields.origin_type ? ORIGIN_TYPE_LABELS[fields.origin_type] ?? fields.origin_type : 'Not recorded'}
                        {isCopy && lineage && <span className="text-muted" data-testid="prov-lineage"> · lineage origin: {ORIGIN_LABELS[lineage] ?? lineage}</span>}
                        {isCopy && lineageError && <span className="text-red-700" data-testid="prov-lineage-error"> · {lineageError}</span>}
                    </Row>
                    <Row label="Source digest" testId="prov-source-digest">
                        {fields.source_digest ? <code className="font-mono">{fields.source_digest}</code> : none}
                    </Row>
                    <Row label="Source locator" testId="prov-locator">
                        {provenanceValue(fields.source_locator, none)}
                        {fields.source_locator && <span className="text-muted"> (redacted: no credentials, query or fragment)</span>}
                    </Row>
                    <Row label="Parent version" testId="prov-parent">
                        {fields.parent_version_id ? <code className="font-mono">{fields.parent_version_id}</code> : 'none (an original, or its parent was deleted)'}
                    </Row>
                    <Row label="Verification" testId="prov-verification">
                        <span title={VERIFICATION_HELP}>{fields.verification_status ? VERIFICATION_LABELS[fields.verification_status] ?? fields.verification_status : 'Not recorded'}</span>
                    </Row>
                    <Row label="Content hash" testId="prov-content-hash">
                        {fields.content_hash ? <code className="font-mono">{fields.content_hash}</code> : 'none yet: a draft has no content hash'}
                    </Row>
                    <Row label="Bundle digest" testId="prov-bundle-digest">
                        {fields.bundle_digest ? <code className="font-mono">{fields.bundle_digest}</code> : 'none yet: a draft has no bundle digest'}
                    </Row>
                </dl>
                <p className="text-xs text-muted">{VERIFICATION_HELP}</p>
            </section>
            <SkillDependencyInventory skillId={skillId} />
        </div>
    );
};

export default SkillProvenancePanel;
