/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** Provenance and inventory words: a version never reads verified, an incomplete inventory never reads complete. */

import { describe, expect, it } from 'vitest';

import {
    ORIGIN_TYPE_LABELS,
    VERIFICATION_LABELS,
    completenessSentence,
    dependencyFlags,
    incompleteReasonWords,
    provenanceValue,
    type InventoryDependency,
    type InventoryManifest,
} from '../skillProvenance';

const dep = (over: Partial<InventoryDependency> = {}): InventoryDependency => ({
    ecosystem: 'pypi', name: 'requests', version_spec: '==2.31.0', source_kind: 'registry', pinned: true, hashed: false, locked_by: null,
    effectively_pinned: true, effectively_hashed: false, scope: 'runtime', lockfile: false, source_file: 'requirements.txt', line: 1, ...over,
});

const manifest = (over: Partial<InventoryManifest> = {}): InventoryManifest => ({ path: 'requirements.txt', kind: 'requirements', status: 'parsed', error: null, dependency_count: 1, flags: [], ...over });

describe('provenance words', () => {
    it('labels every origin type, a new version included', () => {
        expect(Object.keys(ORIGIN_TYPE_LABELS).sort()).toEqual(['git', 'manual', 'new_version', 'zip']);
    });

    it('says an imported version is not verified, and never invents verification', () => {
        expect(VERIFICATION_LABELS.unknown).toMatch(/not verified/i);
        expect(VERIFICATION_LABELS.unsigned).toMatch(/Unsigned/);
    });

    it('shows a stand-in for an absent value, never an empty cell', () => {
        expect(provenanceValue(null, 'none')).toBe('none');
        expect(provenanceValue('', 'none')).toBe('none');
        expect(provenanceValue('zip:a.zip', 'none')).toBe('zip:a.zip');
    });
});

describe('dependency flags', () => {
    it('flags what is not effectively pinned or hashed, and where it comes from when not a registry', () => {
        expect(dependencyFlags(dep())).toEqual(['unhashed']);
        expect(dependencyFlags(dep({ effectively_pinned: false, effectively_hashed: false, version_spec: '>=2' }))).toEqual(['unpinned', 'unhashed']);
        expect(dependencyFlags(dep({ effectively_hashed: true, source_kind: 'vcs', version_spec: null }))).toEqual(['from vcs']);
    });

    it('treats a dependency a lockfile resolves as pinned and hashed', () => {
        expect(dependencyFlags(dep({ effectively_pinned: true, effectively_hashed: true, locked_by: 'poetry.lock' }))).toEqual([]);
    });
});

describe('completeness', () => {
    it('is complete only when every manifest was read', () => {
        expect(completenessSentence({ complete: true, truncated: false, manifests: [manifest()] })).toBe('Every manifest was read.');
    });

    it('says what was not read, and that the dependencies cannot be shown pinned', () => {
        const s = completenessSentence({ complete: false, truncated: true, manifests: [manifest({ status: 'unsupported' }), manifest({ status: 'refused' })] });
        expect(s).toMatch(/^Incomplete: the inventory was cut at its limit and 2 manifests were not fully read/);
        expect(s).toMatch(/cannot be shown to be pinned/);
    });
});

describe('incomplete reasons', () => {
    it('puts a known code in words and shows an unknown one as it is', () => {
        expect(incompleteReasonWords('runtime_limit')).toMatch(/out of time/);
        expect(incompleteReasonWords('size_limit')).toMatch(/larger/);
        expect(incompleteReasonWords('reference_missing')).toMatch(/not in the bundle/);
        expect(incompleteReasonWords('something_new')).toBe('something_new');
    });
});
