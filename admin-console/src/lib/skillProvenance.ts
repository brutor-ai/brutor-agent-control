/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Where a skill version came from and what it depends on, as the Control
 * Plane serves it: provenance and identity (origin type, source digest,
 * redacted locator, parent version, verification status, content hash and
 * bundle digest) and the dependency inventory.
 *
 * The inventory's answer is read at the boundary (`lib/narrow.ts`)
 * into the types here.
 */

import type { SkillOriginType } from './skillAdmission';

// ---------------------------------------------------------------------------
// Provenance and identity
// ---------------------------------------------------------------------------

/**
 * Whether a publisher signature was verified. `unsigned`: written here;
 * `unknown`: imported, the publisher is not verified. `verified` and
 * `invalid` are reserved: this release verifies no signature, and a version
 * never reads as verified.
 */
export type SkillVerificationStatus = 'unsigned' | 'unknown' | 'verified' | 'invalid';

export const ORIGIN_TYPE_LABELS: Record<SkillOriginType, string> = {
    manual: 'Written in the console or API',
    zip: 'Imported from a zip',
    git: 'Synchronised from a skill source',
    new_version: 'A new version (a copy of another version)',
};

export const VERIFICATION_LABELS: Record<SkillVerificationStatus, string> = {
    unsigned: 'Unsigned (written here)',
    unknown: 'Publisher not verified (imported)',
    verified: 'Verified',
    invalid: 'Signature invalid',
};

export const VERIFICATION_HELP =
    'Brutor records where a skill came from; it does not authenticate who published it. A digest is integrity evidence, never publisher authentication, '
    + 'and no signature is verified in this release: an imported version reads "not verified", never "verified".';

/** The fields of a version the provenance card reads. */
export interface ProvenanceFields {
    origin_type?: SkillOriginType | null;
    source_digest?: string | null;
    source_locator?: string | null;
    parent_version_id?: string | null;
    verification_status?: SkillVerificationStatus | null;
    content_hash?: string | null;
    bundle_digest?: string | null;
}

/** The text of a field that may be absent: never an empty cell. */
export function provenanceValue(value: string | null | undefined, whenAbsent: string): string {
    return value && value.length > 0 ? value : whenAbsent;
}

// ---------------------------------------------------------------------------
// Dependency inventory
// ---------------------------------------------------------------------------

export type DependencyEcosystem = 'pypi' | 'npm';
export type DependencyScope = 'runtime' | 'optional' | 'dev' | 'build' | 'peer';
export type DependencySourceKind = 'registry' | 'vcs' | 'url' | 'path' | 'workspace' | 'alias';
export type ManifestStatus = 'parsed' | 'partial' | 'refused' | 'unsupported';

export interface InventoryManifest {
    path: string;
    kind: string;
    status: ManifestStatus;
    error: string | null;
    dependency_count: number;
    flags: string[];
}

export interface InventoryDependency {
    ecosystem: DependencyEcosystem;
    name: string;
    /** Only for a registry dependency: nothing of a URL is kept. */
    version_spec: string | null;
    source_kind: DependencySourceKind;
    pinned: boolean;
    hashed: boolean;
    /** The lockfile that resolves it, when one does. */
    locked_by: string | null;
    effectively_pinned: boolean;
    effectively_hashed: boolean;
    scope: DependencyScope;
    lockfile: boolean;
    source_file: string | null;
    line: number | null;
}

/** The counts and the trust status: what the admission decision carries as `dependencies`. */
export interface InventorySummary {
    stored: boolean;
    content_hash: string | null;
    format?: number;
    /** `unsigned` or `unknown` (signatures are not verified yet). */
    publisher_trust: SkillVerificationStatus;
    signature_files: string[];
    /** False when a manifest could not be read or is not supported, or the inventory was cut. */
    complete: boolean;
    truncated: boolean;
    manifest_count: number;
    dependency_count: number;
    unpinned_count: number;
    unhashed_count: number;
    manifests: InventoryManifest[];
}

/** `GET /v1/admin/agent-skills/{id}/dependency-inventory`. */
export interface DependencyInventory extends InventorySummary {
    dependencies: InventoryDependency[];
}

export interface InventoryResponse {
    skill_id: string;
    inventory: DependencyInventory;
}

export const MANIFEST_STATUS_WORDS: Record<ManifestStatus, string> = {
    parsed: 'Read',
    partial: 'Partly read (an entry did not validate)',
    refused: 'Not read (the file did not parse)',
    unsupported: 'Not supported (listed, not read)',
};

/** A manifest the inventory could not fully read: its dependencies are not all known. */
export function manifestIncomplete(m: InventoryManifest): boolean {
    return m.status !== 'parsed';
}

/** The flags of a dependency, in words: why it is not pinned or not hashed. */
export function dependencyFlags(d: InventoryDependency): string[] {
    const flags: string[] = [];
    if (!d.effectively_pinned) flags.push('unpinned');
    if (!d.effectively_hashed) flags.push('unhashed');
    if (d.source_kind !== 'registry') flags.push(`from ${d.source_kind}`);
    return flags;
}

/** One sentence on the inventory's completeness: never "complete" for a cut or partly read one. */
export function completenessSentence(s: Pick<InventorySummary, 'complete' | 'truncated' | 'manifests'>): string {
    if (s.complete) return 'Every manifest was read.';
    const parts: string[] = [];
    if (s.truncated) parts.push('the inventory was cut at its limit');
    const bad = s.manifests.filter(manifestIncomplete).length;
    if (bad > 0) parts.push(`${bad} manifest${bad === 1 ? ' was' : 's were'} not fully read`);
    return `Incomplete: ${parts.join(' and ') || 'not every manifest was read'}. Its dependencies cannot be shown to be pinned.`;
}

// ---------------------------------------------------------------------------
// SkillSpector `incomplete`
// ---------------------------------------------------------------------------

const INCOMPLETE_REASON_WORDS: Record<string, string> = {
    runtime_limit: 'the scan ran out of time before it finished',
    size_limit: 'the content was larger than the scanner reads',
    reference_missing: 'a file the skill refers to is not in the bundle',
};

/** An `incomplete` scan's reason code, in words; an unknown code is shown as it is. */
export function incompleteReasonWords(code: string): string {
    return INCOMPLETE_REASON_WORDS[code] ?? code;
}
