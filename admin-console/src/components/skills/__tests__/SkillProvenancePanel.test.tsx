/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Provenance tab: origin type (a new version's lineage origin too),
 * source digest, redacted locator, parent version, verification (never
 * "verified"), content hash and bundle digest, and the dependency inventory
 * with its flags, completeness and publisher trust.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup, within } from '@testing-library/react';

import SkillProvenancePanel from '../SkillProvenancePanel';
import type { DependencyInventory, InventoryDependency } from '../../../lib/skillProvenance';

const client = { getAgentSkillAdmission: vi.fn(), getAgentSkillDependencyInventory: vi.fn() };
vi.mock('../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: client }) }));

const HASH = 'a'.repeat(64);
const dep = (over: Partial<InventoryDependency> = {}): InventoryDependency => ({
    ecosystem: 'pypi', name: 'requests', version_spec: '==2.31.0', source_kind: 'registry', pinned: true, hashed: false, locked_by: null,
    effectively_pinned: true, effectively_hashed: false, scope: 'runtime', lockfile: false, source_file: 'requirements.txt', line: 3, ...over,
});
const inventory = (over: Partial<DependencyInventory> = {}): DependencyInventory => ({
    stored: true, content_hash: HASH, publisher_trust: 'unsigned', signature_files: [], complete: true, truncated: false,
    manifest_count: 1, dependency_count: 2, unpinned_count: 1, unhashed_count: 2,
    manifests: [{ path: 'requirements.txt', kind: 'requirements', status: 'parsed', error: null, dependency_count: 2, flags: [] }],
    dependencies: [dep(), dep({ name: 'flask', version_spec: '>=2', effectively_pinned: false, pinned: false, line: 4 })],
    ...over,
});

const fields = {
    origin_type: 'zip' as const, source_digest: `sha256:${'d'.repeat(64)}`, source_locator: 'zip:refund.zip', parent_version_id: null,
    verification_status: 'unknown' as const, content_hash: HASH, bundle_digest: `sha256:${'e'.repeat(64)}`,
};

beforeEach(() => {
    vi.clearAllMocks();
    client.getAgentSkillDependencyInventory.mockResolvedValue(inventory());
    client.getAgentSkillAdmission.mockResolvedValue({ origin: 'git' });
});
afterEach(cleanup);

describe('SkillProvenancePanel', () => {
    it('shows the origin, source digest, redacted locator, verification, content hash and bundle digest', async () => {
        render(<SkillProvenancePanel skillId="s1" fields={fields} />);
        expect(screen.getByTestId('prov-origin')).toHaveTextContent('Imported from a zip');
        expect(screen.getByTestId('prov-source-digest')).toHaveTextContent(`sha256:${'d'.repeat(64)}`);
        expect(screen.getByTestId('prov-locator')).toHaveTextContent('zip:refund.zip');
        expect(screen.getByTestId('prov-locator')).toHaveTextContent('redacted');
        expect(screen.getByTestId('prov-parent')).toHaveTextContent('none');
        expect(screen.getByTestId('prov-content-hash')).toHaveTextContent(HASH);
        expect(screen.getByTestId('prov-bundle-digest')).toHaveTextContent(`sha256:${'e'.repeat(64)}`);
        await screen.findByTestId('skill-inventory-summary');
    });

    it('never reads an imported version as verified', async () => {
        render(<SkillProvenancePanel skillId="s1" fields={fields} />);
        const v = screen.getByTestId('prov-verification');
        expect(v).toHaveTextContent('Publisher not verified (imported)');
        expect(v).not.toHaveTextContent(/^Verified/);
        await screen.findByTestId('skill-inventory-summary');
    });

    it('shows a version written here as unsigned, with stand-ins for what it does not have', async () => {
        render(<SkillProvenancePanel skillId="s1" fields={{ origin_type: 'manual', verification_status: 'unsigned', content_hash: null, bundle_digest: null }} />);
        expect(screen.getByTestId('prov-verification')).toHaveTextContent('Unsigned (written here)');
        expect(screen.getByTestId('prov-source-digest')).toHaveTextContent('none (written here)');
        expect(screen.getByTestId('prov-content-hash')).toHaveTextContent('a draft has no content hash');
        await screen.findByTestId('skill-inventory-summary');
    });

    it('names the lineage origin and the parent of a new version', async () => {
        render(<SkillProvenancePanel skillId="s2" fields={{ ...fields, origin_type: 'new_version', parent_version_id: 'skill-parent' }} />);
        expect(screen.getByTestId('prov-origin')).toHaveTextContent('A new version');
        expect(await screen.findByTestId('prov-lineage')).toHaveTextContent('lineage origin: Synchronised from a skill source');
        expect(screen.getByTestId('prov-parent')).toHaveTextContent('skill-parent');
        expect(client.getAgentSkillAdmission).toHaveBeenCalledWith('s2');
    });

    it('says when the lineage origin of a new version cannot be read', async () => {
        client.getAgentSkillAdmission.mockRejectedValue(new Error('forbidden'));
        render(<SkillProvenancePanel skillId="s2" fields={{ ...fields, origin_type: 'new_version', parent_version_id: 'p' }} />);
        expect(await screen.findByTestId('prov-lineage-error')).toHaveTextContent('The lineage origin could not be read: forbidden');
        expect(screen.queryByTestId('prov-lineage')).toBeNull();
    });

    it('does not ask for a lineage origin of a version that is not a copy', async () => {
        render(<SkillProvenancePanel skillId="s1" fields={fields} />);
        await screen.findByTestId('skill-inventory-summary');
        expect(client.getAgentSkillAdmission).not.toHaveBeenCalled();
    });
});

describe('dependency inventory', () => {
    it('shows the counts, the trust status and each dependency with its flags', async () => {
        render(<SkillProvenancePanel skillId="s1" fields={fields} />);
        expect(await screen.findByTestId('skill-inventory-unpinned')).toHaveTextContent('1 unpinned');
        expect(screen.getByTestId('skill-inventory-unhashed')).toHaveTextContent('2 unhashed');
        expect(screen.getByTestId('skill-inventory-trust')).toHaveTextContent('Unsigned');
        const rows = screen.getAllByTestId('skill-inventory-dependency');
        expect(rows).toHaveLength(2);
        expect(within(rows[0]).queryByTestId('dependency-flag-unpinned')).toBeNull();
        expect(within(rows[0]).getByTestId('dependency-flag-unhashed')).toBeInTheDocument();
        expect(within(rows[1]).getByTestId('dependency-flag-unpinned')).toBeInTheDocument();
        expect(rows[1]).toHaveTextContent('requirements.txt:4');
        expect(screen.getByTestId('skill-inventory-completeness')).toHaveTextContent('Every manifest was read.');
    });

    it('says an incomplete inventory is incomplete, and lists the manifest it could not read', async () => {
        client.getAgentSkillDependencyInventory.mockResolvedValue(inventory({
            complete: false,
            manifests: [{ path: 'Pipfile', kind: 'pipfile', status: 'unsupported', error: null, dependency_count: 0, flags: [] }, { path: 'x/requirements.txt', kind: 'requirements', status: 'refused', error: 'parse_error', dependency_count: 0, flags: [] }],
        }));
        render(<SkillProvenancePanel skillId="s1" fields={fields} />);
        expect(await screen.findByTestId('skill-inventory-completeness')).toHaveTextContent('Incomplete: 2 manifests were not fully read');
        const manifests = screen.getAllByTestId('skill-inventory-manifest');
        expect(manifests[0]).toHaveTextContent('Not supported');
        expect(manifests[1]).toHaveTextContent('parse_error');
    });

    it('says signature files are not verified: the publisher stays unverified', async () => {
        client.getAgentSkillDependencyInventory.mockResolvedValue(inventory({ publisher_trust: 'unknown', signature_files: ['SKILL.md.sig'] }));
        render(<SkillProvenancePanel skillId="s1" fields={fields} />);
        expect(await screen.findByTestId('skill-inventory-trust')).toHaveTextContent('Publisher not verified');
        expect(screen.getByTestId('skill-inventory-signatures')).toHaveTextContent('SKILL.md.sig');
        expect(screen.getByTestId('skill-inventory-signatures')).toHaveTextContent('not verified');
    });

    it('says a draft inventory is not stored, and an empty one has no manifests', async () => {
        client.getAgentSkillDependencyInventory.mockResolvedValue(inventory({ stored: false, content_hash: null, dependency_count: 0, unpinned_count: 0, unhashed_count: 0, manifests: [], dependencies: [] }));
        render(<SkillProvenancePanel skillId="s1" fields={fields} />);
        expect(await screen.findByTestId('skill-inventory-unstored')).toHaveTextContent('not stored');
        expect(screen.getByTestId('skill-inventory-manifests')).toHaveTextContent('No dependency manifest');
        expect(screen.queryByTestId('skill-inventory-dependency')).toBeNull();
    });

    it('shows a load failure', async () => {
        client.getAgentSkillDependencyInventory.mockRejectedValue(new Error('boom'));
        render(<SkillProvenancePanel skillId="s1" fields={fields} />);
        expect(await screen.findByTestId('skill-inventory-error')).toHaveTextContent('boom');
    });
});
