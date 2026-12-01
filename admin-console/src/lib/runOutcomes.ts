/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Declared outcomes — the vocabularies, labels and pure helpers
 * every surface reads: the run list, run details, the Signals sub-tabs, the
 * Contract tab's Outcomes editor and the dependency dialog.
 *
 * A finished run is judged on three separate questions, and every label here
 * says which one it answers:
 *
 *   1. did the run complete without errors? — the terminal state, and when
 *      it did not, the ERROR CAUSE (the gateway's word);
 *   2. was the outcome one the contract declares? — the CONFORMANCE of the
 *      agent's reported outcome id (the gateway checking the agent's word);
 *   3. does that outcome count toward the operating baseline? — the
 *      contract's word, per declared outcome.
 *
 * The control plane combines the three ONCE into the RUN CLASS; nothing here
 * re-derives it. `no_work` (an empty poll that ended as designed) is never
 * success and is never painted green.
 *
 * The catalogue editor's validation mirrors the control plane's
 * `validate_catalogue` so the form can say what is wrong before the server
 * does; the server's 422 (`{loc, msg}` per field) is still read back onto the
 * same field paths.
 */

import type { OutcomeConformance, RunClass } from './aiSystemTypes';
import type { components } from './generated/control-plane-api';
import { getArray, getBoolean, getNumber, getRecord, getString, isRecord } from './narrow';

export type OutcomeDecl = components['schemas']['OutcomeDecl'];
export type OutcomeVariantDecl = components['schemas']['OutcomeVariantDecl'];
export type OutcomeExpect = components['schemas']['OutcomeExpect'];
export type OutcomesResponse = components['schemas']['OutcomesResponse'];

// ---------------------------------------------------------------------------
// Outcome ids — `<outcome>[.<variant>]`
// ---------------------------------------------------------------------------

/** One part of an outcome id: an outcome or a variant. */
export const OUTCOME_PART_RE = /^[a-z0-9_-]{1,48}$/;
/** A full outcome id, as sent in the outcome header. */
export const OUTCOME_ID_RE = /^[a-z0-9_-]{1,48}(\.[a-z0-9_-]{1,48})?$/;

export interface ParsedOutcomeId {
    outcome: string;
    variant: string | null;
}

/** `application_processed.loan_approved` → outcome + variant; null when the
 *  value is not a well-formed id (a malformed report is still shown verbatim
 *  elsewhere — it is a finding, not something to hide). */
export function parseOutcomeId(id: string | null | undefined): ParsedOutcomeId | null {
    if (!id || !OUTCOME_ID_RE.test(id)) return null;
    const dot = id.indexOf('.');
    return dot < 0 ? { outcome: id, variant: null } : { outcome: id.slice(0, dot), variant: id.slice(dot + 1) };
}

/** The declared outcome (and variant) an id names, mirroring the gateway's
 *  rule: an outcome with variants must be reported with one, an outcome
 *  without variants must be reported bare. Null when not declared. */
export function findDeclared(
    catalogue: OutcomeDecl[] | null | undefined,
    id: string | null | undefined,
): { outcome: OutcomeDecl; variant: OutcomeVariantDecl | null } | null {
    const parsed = parseOutcomeId(id);
    if (!parsed || !catalogue) return null;
    const outcome = catalogue.find((o) => o.id === parsed.outcome);
    if (!outcome) return null;
    const variants = outcome.variants ?? [];
    if (variants.length > 0) {
        const variant = parsed.variant ? variants.find((v) => v.id === parsed.variant) : undefined;
        return variant ? { outcome, variant } : null;
    }
    return parsed.variant ? null : { outcome, variant: null };
}

/** Every id the catalogue lets an agent report: `<outcome>` for an outcome
 *  without variants, `<outcome>.<variant>` for each variant. Sorted. */
export function reportableIds(catalogue: OutcomeDecl[] | null | undefined): string[] {
    const out: string[] = [];
    for (const o of catalogue ?? []) {
        const variants = o.variants ?? [];
        if (variants.length > 0) out.push(...variants.map((v) => `${o.id}.${v.id}`));
        else out.push(o.id);
    }
    return out.sort();
}

/** "Application processed · Recommended: approve" when the catalogue
 *  declares the id, else the id itself. */
export function outcomeLabel(id: string | null | undefined, catalogue?: OutcomeDecl[] | null): string {
    if (!id) return 'No outcome reported';
    const found = findDeclared(catalogue, id);
    if (!found) return id;
    return found.variant ? `${found.outcome.label} · ${found.variant.label}` : found.outcome.label;
}

/** What separates two catalogues, as reportable ids: what the live
 *  catalogue adds to the one the gateway judges against, and what it drops. */
export function catalogueIdChanges(
    active: OutcomeDecl[] | null | undefined,
    live: OutcomeDecl[] | null | undefined,
): { added: string[]; removed: string[] } {
    const a = new Set(reportableIds(active));
    const l = new Set(reportableIds(live));
    return {
        added: [...l].filter((id) => !a.has(id)).sort(),
        removed: [...a].filter((id) => !l.has(id)).sort(),
    };
}

/** True when two normalised catalogues differ in anything the contract
 *  carries (ids, labels, baseline flags, expectations). */
export function cataloguesDiffer(a: OutcomeDecl[] | null | undefined, b: OutcomeDecl[] | null | undefined): boolean {
    return JSON.stringify(a ?? null) !== JSON.stringify(b ?? null);
}

function readExpect(raw: unknown): OutcomeExpect | null {
    if (!isRecord(raw)) return null;
    const out: OutcomeExpect = {};
    for (const key of ['max_actions', 'max_model_calls', 'max_cost_usd'] as const) {
        const v = raw[key];
        if (typeof v === 'number' && Number.isFinite(v)) out[key] = v;
    }
    for (const key of ['requires_capabilities', 'forbids_capabilities'] as const) {
        const v = getArray(raw, key)?.filter((x): x is string => typeof x === 'string');
        if (v?.length) out[key] = v;
    }
    return Object.keys(out).length ? out : null;
}

/** A catalogue read from somewhere the type system cannot vouch for (a
 *  contract's sealed closure): entries without an id or label, or without a
 *  boolean baseline flag, declare nothing — the gateway's own rule. */
export function readCatalogue(raw: unknown): OutcomeDecl[] {
    if (!Array.isArray(raw)) return [];
    const out: OutcomeDecl[] = [];
    for (const item of raw as unknown[]) {
        const id = getString(item, 'id');
        const label = getString(item, 'label');
        const counts = isRecord(item) ? item.counts_toward_baseline : undefined;
        if (!id || !label || typeof counts !== 'boolean') continue;
        const variants = (getArray(item, 'variants') ?? []).flatMap((v): OutcomeVariantDecl[] => {
            const vid = getString(v, 'id');
            const vlabel = getString(v, 'label');
            if (!vid || !vlabel) return [];
            return [{ id: vid, label: vlabel, description: getString(v, 'description') ?? null, expect: readExpect(getRecord(v, 'expect')) }];
        });
        out.push({
            id,
            label,
            counts_toward_baseline: counts,
            description: getString(item, 'description') ?? null,
            expect: readExpect(getRecord(item, 'expect')),
            variants: variants.length ? variants : null,
        });
    }
    return out;
}

/** "≤ 2 actions · no model calls · ≤ $0.0000 · requires a, b · forbids c";
 *  empty when nothing is expected. */
export function expectSummary(expect: OutcomeExpect | null | undefined): string {
    if (!expect) return '';
    const parts: string[] = [];
    const bound = (n: number, one: string, many: string) => (n === 0 ? `no ${many}` : `≤ ${n} ${n === 1 ? one : many}`);
    if (typeof expect.max_actions === 'number') parts.push(bound(expect.max_actions, 'action', 'actions'));
    if (typeof expect.max_model_calls === 'number') parts.push(bound(expect.max_model_calls, 'model call', 'model calls'));
    if (typeof expect.max_cost_usd === 'number') parts.push(expect.max_cost_usd === 0 ? 'costs nothing' : `≤ $${expect.max_cost_usd}`);
    if (expect.requires_capabilities?.length) parts.push(`requires ${expect.requires_capabilities.join(', ')}`);
    if (expect.forbids_capabilities?.length) parts.push(`forbids ${expect.forbids_capabilities.join(', ')}`);
    return parts.join(' · ');
}

// ---------------------------------------------------------------------------
// Question 2 — conformance
// ---------------------------------------------------------------------------

export const CONFORMANCE_LABELS: Record<OutcomeConformance, string> = {
    declared: 'Declared',
    undeclared: 'Undeclared',
    unreported: 'Not reported',
};

export const CONFORMANCE_HELP: Record<OutcomeConformance, string> = {
    declared: 'The outcome the agent reported is one the active contract declares.',
    undeclared:
        'The agent reported an outcome the active contract does not declare (or a malformed one). A completed run ending there is a deviation, not a success.',
    unreported: 'The run finished without reporting an outcome. A completed run with no outcome is a deviation, not a success.',
};

export const CONFORMANCE_CLASSES: Record<OutcomeConformance, string> = {
    declared: 'bg-surface-alt text-default border border-default',
    undeclared: 'bg-red-100 text-red-800',
    unreported: 'bg-amber-100 text-amber-800',
};

// ---------------------------------------------------------------------------
// The basis of a delegated outcome — what the delegate reports beside its
// outcome id, and how the gateway judged it. The gateway records and judges
// what the delegate asserts; it does not check the system of record.
// ---------------------------------------------------------------------------

export type BasisConformance = 'none' | 'ok' | 'capped' | 'missing' | 'invalid';

export const BASIS_CONFORMANCES: BasisConformance[] = ['none', 'ok', 'capped', 'missing', 'invalid'];

export const BASIS_CONFORMANCE_LABELS: Record<BasisConformance, string> = {
    none: 'No basis required',
    ok: 'Basis ok',
    capped: 'Basis ok · expiry capped',
    missing: 'Basis missing',
    invalid: 'Basis invalid',
};

export const BASIS_CONFORMANCE_HELP: Record<BasisConformance, string> = {
    none: 'The delegate’s contract asks for no basis on this outcome.',
    ok: 'The delegate reported every field its contract asks for, and the gateway found them well formed and fresh enough.',
    capped:
        'The basis was accepted, but the delegate’s reported expiry is later than its contract allows, so the gateway recorded the shorter effective expiry.',
    missing: 'The delegate’s contract asks for a basis (or some of its fields) and the delegate did not report it. A deviation.',
    invalid: 'The delegate reported a basis the gateway could not accept (malformed, out of range or from the future). A deviation.',
};

/** missing and invalid read as an undeclared outcome (a deviation), capped as a warning, the rest neutral. */
export const BASIS_CONFORMANCE_CLASSES: Record<BasisConformance, string> = {
    none: CONFORMANCE_CLASSES.declared,
    ok: CONFORMANCE_CLASSES.declared,
    capped: CONFORMANCE_CLASSES.unreported,
    missing: CONFORMANCE_CLASSES.undeclared,
    invalid: CONFORMANCE_CLASSES.undeclared,
};

export function isBasisConformance(v: unknown): v is BasisConformance {
    return typeof v === 'string' && (BASIS_CONFORMANCES as string[]).includes(v);
}

/** A basis the delegate owes and did not give. */
export function isBasisDeviation(v: unknown): boolean {
    return v === 'missing' || v === 'invalid';
}

function readBasisConformance(v: unknown): BasisConformance | null {
    return isBasisConformance(v) ? v : null;
}

/** The four fields a catalogue may require, in the canonical order. */
export const BASIS_FIELDS = ['record', 'as_of', 'ruleset', 'expires'] as const;
export type BasisField = (typeof BASIS_FIELDS)[number];

export const BASIS_FIELD_LABELS: Record<BasisField, string> = {
    record: 'Record and version',
    as_of: 'As of',
    ruleset: 'Ruleset',
    expires: 'Expires',
};

export const BASIS_MAX_VALIDITY_SECONDS = 86_400;
export const BASIS_REQUIRE_MESSAGE = 'require must list 1–4 distinct basis fields: record, as_of, ruleset, expires';
export const BASIS_VALIDITY_MESSAGE = 'max_validity_seconds must be a whole number from 1 to 86400';

export const BASIS_HELP =
    'The gateway records and judges what the delegate asserts; it does not check the system of record. ' +
    'Record ids are sealed as keyed hashes; the clear id is kept outside the audit chain and can be erased.';

export const BASIS_SIGNATURE_HELP =
    'A detached JWS over the basis, verified against the public keys registered on the delegate’s agent card ' +
    '(outcome_signing_jwks). An outcome whose basis is unsigned or fails verification counts as a deviation; only the verdict is sealed.';

/** The catalogue's `basis` on an outcome. */
export interface BasisSpec {
    require: BasisField[];
    max_validity_seconds: number;
    /** The delegate must sign its basis (a detached JWS); present only when true. */
    requireSignature?: boolean;
}

function isBasisField(v: unknown): v is BasisField {
    return typeof v === 'string' && (BASIS_FIELDS as readonly string[]).includes(v);
}

/** One outcome's `basis` from a document the type system cannot vouch for;
 *  null when absent or malformed. Fields come back in canonical order. */
export function readBasisSpec(raw: unknown): BasisSpec | null {
    const req = getArray(raw, 'require');
    const max = getNumber(raw, 'max_validity_seconds');
    if (!req || max === undefined || !Number.isInteger(max) || max < 1 || max > BASIS_MAX_VALIDITY_SECONDS) return null;
    const asked = new Set(req.filter(isBasisField));
    if (asked.size === 0 || asked.size !== req.length) return null;
    const signed = getBoolean(raw, 'require_signature');
    if (isRecord(raw) && 'require_signature' in raw && signed === undefined) return null;
    return {
        require: BASIS_FIELDS.filter((f) => asked.has(f)),
        max_validity_seconds: max,
        ...(signed === true ? { requireSignature: true } : {}),
    };
}

/** The basis of every outcome of a sealed closure's `outcomes`, by outcome id. */
export function readBasisSpecs(raw: unknown): Record<string, BasisSpec> {
    const out: Record<string, BasisSpec> = {};
    if (!Array.isArray(raw)) return out;
    for (const item of raw as unknown[]) {
        const id = getString(item, 'id');
        const spec = id ? readBasisSpec(getRecord(item, 'basis')) : null;
        if (id && spec) out[id] = spec;
    }
    return out;
}

/** "Basis: record, as_of, ruleset · valid ≤ 900 s". */
export function basisSpecSummary(spec: BasisSpec): string {
    return `Basis: ${spec.require.join(', ')} · valid ≤ ${spec.max_validity_seconds} s${spec.requireSignature ? ' · signed' : ''}`;
}

/** The sealed form of a reported basis (`outcome_basis`): kinds and versions
 *  in clear, every record id as a keyed hash. */
export interface SealedBasis {
    carrier: string | null;
    receivedAt: string | null;
    rawHmac: string | null;
    problem: string | null;
    records: { kind: string; idHmac: string; version: string }[];
    asOf: string | null;
    ruleset: string | null;
    expires: string | null;
    expiresEffective: string | null;
    missing: string[];
    /** The verdict on the delegate's signature over its basis; null when the basis carries none. */
    signature: BasisSignature | null;
}

export type SignatureVerdict = 'verified' | 'invalid' | 'absent';

/** `basis_signature`: the verdict and, for verified and invalid, the key id it was judged under. */
export interface BasisSignature {
    verdict: SignatureVerdict;
    kid: string | null;
}

export const SIGNATURE_VERDICT_HELP: Record<SignatureVerdict, string> = {
    verified: 'The delegate signed its basis and the signature verified against a key registered on its agent card.',
    invalid: 'The delegate signed its basis and the signature did not verify (or its key is not registered). A deviation where the contract requires a signature.',
    absent: 'The delegate did not sign its basis.',
};

function readSignature(raw: unknown): BasisSignature | null {
    const verdict = getString(raw, 'verdict');
    if (verdict !== 'verified' && verdict !== 'invalid' && verdict !== 'absent') return null;
    return { verdict, kid: verdict === 'absent' ? null : (getString(raw, 'kid') ?? null) };
}

/** "Signature verified · key k-1", "Signature invalid", "No signature". */
export function signatureVerdictText(sig: BasisSignature): string {
    if (sig.verdict === 'absent') return 'No signature';
    return `Signature ${sig.verdict}${sig.kid ? ` · key ${sig.kid}` : ''}`;
}

export function readSealedBasis(raw: unknown): SealedBasis | null {
    if (!isRecord(raw)) return null;
    const records = (getArray(raw, 'records') ?? []).flatMap((r) => {
        const kind = getString(r, 'kind');
        const idHmac = getString(r, 'id_hmac');
        const version = getString(r, 'version');
        return kind !== undefined && idHmac !== undefined && version !== undefined ? [{ kind, idHmac, version }] : [];
    });
    return {
        carrier: getString(raw, 'carrier') ?? null,
        receivedAt: getString(raw, 'received_at') ?? null,
        rawHmac: getString(raw, 'raw_hmac') ?? null,
        problem: getString(raw, 'problem') ?? null,
        records,
        asOf: getString(raw, 'as_of') ?? null,
        ruleset: getString(raw, 'ruleset') ?? null,
        expires: getString(raw, 'expires') ?? null,
        expiresEffective: getString(raw, 'expires_effective') ?? null,
        missing: (getArray(raw, 'missing') ?? []).filter((m): m is string => typeof m === 'string'),
        signature: readSignature(raw.basis_signature),
    };
}

/** The first 12 hex digits of a sealed id (`rid1:k<n>:<hex>`). */
export function sealedIdDigits(idHmac: string, digits = 12): string {
    return idHmac.slice(idHmac.lastIndexOf(':') + 1).slice(0, digits);
}

/** The clear form (`outcome_basis_clear`): the raw text and the record ids,
 *  index-aligned with the sealed records (null where one is unreadable). */
export interface ClearBasis {
    raw: string | null;
    records: ({ kind: string; id: string; version: string } | null)[];
}

export function readClearBasis(raw: unknown): ClearBasis | null {
    if (!isRecord(raw)) return null;
    return {
        raw: getString(raw, 'raw') ?? null,
        records: (getArray(raw, 'records') ?? []).map((r) => {
            const kind = getString(r, 'kind');
            const id = getString(r, 'id');
            const version = getString(r, 'version');
            return kind !== undefined && id !== undefined && version !== undefined ? { kind, id, version } : null;
        }),
    };
}

/** What an outbound A2A action carries of the delegate's report. */
export interface ActionBasis {
    outcomeId: string | null;
    conformance: BasisConformance | null;
    sealed: SealedBasis | null;
    clear: ClearBasis | null;
    /** The clear basis was erased; the sealed keyed hashes stay. */
    erased: boolean;
    /** The clear basis is stored and the caller may not read stored bodies. */
    withheld: boolean;
    /** The stored basis is not of the stored form; nothing of it is shown. */
    unreadable: boolean;
}

/** Null on every action that is not a delegate's report. */
export function readActionBasis(action: unknown): ActionBasis | null {
    if (!isRecord(action)) return null;
    const outcomeId = getString(action, 'outcome_id') ?? null;
    const sealed = readSealedBasis(action.outcome_basis);
    const conformance = readBasisConformance(action.outcome_basis_conformance);
    if (outcomeId === null && sealed === null && conformance === null) return null;
    return {
        outcomeId,
        conformance,
        sealed,
        clear: readClearBasis(action.outcome_basis_clear),
        erased: getBoolean(action, 'outcome_basis_erased') === true,
        withheld: getBoolean(action, 'outcome_basis_clear_withheld') === true,
        unreadable: getBoolean(action, 'outcome_basis_unreadable') === true,
    };
}

/** A served call's basis: the segment's re-judged values, sealed form only
 *  (a segment never holds a clear id, so none is read). */
export function readServedBasis(call: unknown): { conformance: BasisConformance | null; sealed: SealedBasis | null } | null {
    if (!isRecord(call)) return null;
    const sealed = readSealedBasis(call.outcome_basis);
    const conformance = readBasisConformance(call.outcome_basis_conformance);
    return sealed === null && conformance === null ? null : { conformance, sealed };
}

/** A run's count of delegated outcomes without a valid basis. */
export function delegateBasisDeviationCount(run: unknown): number {
    return getNumber(run, 'delegate_basis_deviation_count') ?? 0;
}

// --- the opt-in `delegate_basis` health signal -----------------------------

export interface DelegateBasisSignal {
    enabled: boolean;
    measuredSegments: number | null;
    deviations: number | null;
    deviationShare: number | null;
    score: number | null;
    minSegments: number;
    warnShare: number;
    failShare: number;
}

export const DELEGATE_BASIS_DEFAULTS = { minSegments: 20, warnShare: 0.01, failShare: 0.05 };

export const DELEGATE_BASIS_HEALTH_HELP =
    'Off by default. When on, the outcomes this system returns as a delegate without a valid basis count in its health: ' +
    'scored once at least 20 served outcomes are measured, 100% at 1% or fewer deviating, 50% up to 5%, 0% above. ' +
    'Callers see it through their dependency health, never in their own run results. The Inbox finding is raised either way.';

/** The signal of a health payload; null when the payload has neither the object nor the score. */
export function readDelegateBasisSignal(health: unknown): DelegateBasisSignal | null {
    const o = getRecord(health, 'delegate_basis');
    const flat = getNumber(health, 'delegate_basis_score');
    if (!o) {
        return flat === undefined
            ? null
            : { enabled: true, measuredSegments: null, deviations: null, deviationShare: null, score: flat, ...DELEGATE_BASIS_DEFAULTS };
    }
    return {
        enabled: getBoolean(o, 'enabled') === true,
        measuredSegments: getNumber(o, 'measured_segments') ?? null,
        deviations: getNumber(o, 'deviations') ?? null,
        deviationShare: getNumber(o, 'deviation_share') ?? null,
        score: getNumber(o, 'score') ?? flat ?? null,
        minSegments: getNumber(o, 'min_segments') ?? DELEGATE_BASIS_DEFAULTS.minSegments,
        warnShare: getNumber(o, 'warn_share') ?? DELEGATE_BASIS_DEFAULTS.warnShare,
        failShare: getNumber(o, 'fail_share') ?? DELEGATE_BASIS_DEFAULTS.failShare,
    };
}

/** "n/a" when off, "not measured" under the minimum, else the score and the deviations. */
export function delegateBasisSignalText(s: DelegateBasisSignal | null): string {
    if (!s || !s.enabled) return 'n/a';
    if (s.score === null) return 'not measured';
    const pct = `${Math.round(s.score * 100)}%`;
    return s.measuredSegments !== null && s.deviations !== null
        ? `${pct} · ${s.deviations} of ${s.measuredSegments} served outcomes deviated`
        : pct;
}

// --- composition edge figures and the report block --------------------------

function readCounts(raw: unknown): Record<BasisConformance, number> {
    return {
        none: getNumber(raw, 'none') ?? 0,
        ok: getNumber(raw, 'ok') ?? 0,
        capped: getNumber(raw, 'capped') ?? 0,
        missing: getNumber(raw, 'missing') ?? 0,
        invalid: getNumber(raw, 'invalid') ?? 0,
    };
}

export interface EdgeBasis {
    windowHours: number;
    outcomes: number;
    byConformance: Record<BasisConformance, number>;
    age: { count: number; p50: number | null; p95: number | null };
}

/** A caller's delegate verdicts on one shared-service edge; null on external edges and edges without a segment. */
export function readEdgeBasis(raw: unknown): EdgeBasis | null {
    if (!isRecord(raw)) return null;
    const age = getRecord(raw, 'recorded_age_seconds');
    return {
        windowHours: getNumber(raw, 'window_hours') ?? 0,
        outcomes: getNumber(raw, 'outcomes') ?? 0,
        byConformance: readCounts(getRecord(raw, 'by_conformance')),
        age: { count: getNumber(age, 'count') ?? 0, p50: getNumber(age, 'p50') ?? null, p95: getNumber(age, 'p95') ?? null },
    };
}

const EDGE_COUNT_WORDS: [BasisConformance, string][] = [
    ['ok', 'ok'],
    ['capped', 'capped'],
    ['missing', 'missing'],
    ['invalid', 'invalid'],
    ['none', 'no basis required'],
];

function windowWords(hours: number): string {
    if (hours > 0 && hours % 24 === 0) {
        const d = hours / 24;
        return d === 1 ? '1 day' : `${d} days`;
    }
    return `${hours} hours`;
}

/** "Delegate verdicts: 95 ok · 1 capped · 1 missing; basis age at receipt p50 1 s, p95 4 s (last 7 days)". */
export function edgeBasisText(b: EdgeBasis | null): string {
    if (!b) return '';
    const counts = EDGE_COUNT_WORDS.filter(([k]) => b.byConformance[k] > 0)
        .map(([k, word]) => `${b.byConformance[k]} ${word}`)
        .join(' · ');
    const age =
        b.age.count > 0 && b.age.p50 !== null && b.age.p95 !== null
            ? `; basis age at receipt p50 ${b.age.p50} s, p95 ${b.age.p95} s`
            : '';
    return `Delegate verdicts: ${counts || 'none'}${age} (last ${windowWords(b.windowHours)})`;
}

export interface DelegateOutcomeBasis {
    title: string;
    statement: string;
    segmentsJudged: number;
    requiringBasis: number;
    byConformance: Record<BasisConformance, number>;
    deviations: number;
    keyUnavailable: number;
    byOutcome: { outcomeId: string; ok: number; capped: number; missing: number; invalid: number }[];
    health: { enabled: boolean; measuredSegments: number | null; deviationShare: number | null; score: number | null };
    inbox: { open: number; raisedInPeriod: number };
}

/** The report's `delegate_outcome_basis`; null where the report carries none. Counts only: no record id. */
export function readDelegateOutcomeBasis(report: unknown): DelegateOutcomeBasis | null {
    const b = getRecord(report, 'delegate_outcome_basis');
    if (!b) return null;
    const h = getRecord(b, 'health_dimension');
    const f = getRecord(b, 'inbox_findings');
    return {
        title: getString(b, 'title') ?? 'Delegate outcomes missing a required basis',
        statement: getString(b, 'statement') ?? '',
        segmentsJudged: getNumber(b, 'segments_judged') ?? 0,
        requiringBasis: getNumber(b, 'requiring_basis') ?? 0,
        byConformance: readCounts(getRecord(b, 'by_conformance')),
        deviations: getNumber(b, 'deviations') ?? 0,
        keyUnavailable: getNumber(b, 'key_unavailable') ?? 0,
        byOutcome: (getArray(b, 'by_outcome') ?? []).flatMap((o) => {
            const outcomeId = getString(o, 'outcome_id');
            return outcomeId === undefined
                ? []
                : [{
                      outcomeId,
                      ok: getNumber(o, 'ok') ?? 0,
                      capped: getNumber(o, 'capped') ?? 0,
                      missing: getNumber(o, 'missing') ?? 0,
                      invalid: getNumber(o, 'invalid') ?? 0,
                  }];
        }),
        health: {
            enabled: getBoolean(h, 'enabled') === true,
            measuredSegments: getNumber(h, 'measured_segments') ?? null,
            deviationShare: getNumber(h, 'deviation_share') ?? null,
            score: getNumber(h, 'score') ?? null,
        },
        inbox: { open: getNumber(f, 'open') ?? 0, raisedInPeriod: getNumber(f, 'raised_in_period') ?? 0 },
    };
}

// ---------------------------------------------------------------------------
// The run class — THE classification, read never re-derived
// ---------------------------------------------------------------------------

export const RUN_CLASSES: RunClass[] = ['success', 'no_work', 'deviation', 'failed', 'not_decisive'];

export const RUN_CLASS_LABELS: Record<RunClass, string> = {
    success: 'Success',
    no_work: 'No work',
    deviation: 'Deviation',
    failed: 'Failed',
    not_decisive: 'Not decisive',
};

export const RUN_CLASS_HELP: Record<RunClass, string> = {
    success:
        'Completed without errors and ended in a declared outcome that counts toward the baseline: the work the system exists to do.',
    no_work:
        'Completed and ended in a declared outcome that does not count toward the baseline — for example a poll that found nothing to do. ' +
        'Not a success and not a failure: left out of the success rate, the cost of the work and run length, and reported as no-work overhead.',
    deviation:
        'Completed, but the outcome was undeclared or not reported. Counts against the success rate: the run ended somewhere the contract never approved.',
    failed:
        'Errored or exhausted (a policy block included), whatever it was doing. Counts against the success rate; its error cause says why.',
    not_decisive: 'Abandoned or cancelled. Neither a success nor a failure, so it is left out of the success rate.',
};

/** Chip classes. No-work is a neutral grey — never green: an empty poll is
 *  the system checking, not the system working. */
export const RUN_CLASS_CLASSES: Record<RunClass, string> = {
    success: 'bg-emerald-100 text-emerald-800',
    no_work: 'bg-slate-100 text-slate-700',
    deviation: 'bg-amber-100 text-amber-800',
    failed: 'bg-red-100 text-red-800',
    not_decisive: 'bg-surface-alt text-muted border border-default',
};

/** Chart colours per class (the trend bars). */
export const RUN_CLASS_COLORS: Record<RunClass, string> = {
    success: '#10b981',
    no_work: '#94a3b8',
    deviation: '#f59e0b',
    failed: '#ef4444',
    not_decisive: '#cbd5e1',
};

/** What the success rate is, in the operator's words — shared with the
 *  Overview's reliability help and the Outcomes tile. */
export const SUCCESS_RATE_HELP =
    'Success = runs that completed without errors AND ended in a declared outcome that counts toward the baseline. ' +
    'The rate is success ÷ (success + deviations + every failed run). Deviations are completed runs whose outcome was undeclared or not reported; ' +
    'failed runs are every errored or exhausted run, policy blocks included. Runs whose declared outcome does not count (an empty poll) are in neither, ' +
    'so they cannot inflate the rate; abandoned and cancelled runs are not decisive.';

/** The no-work overhead card's "?". */
export const NO_WORK_HELP =
    'Runs that completed in a declared outcome that does not count toward the baseline — for example a poll that found nothing to do. ' +
    'They are the system checking, not the system working: never averaged into cost per processed outcome or run length, never counted as successes. ' +
    'This is what they cost in this range, reported on its own so it is neither hidden nor mistaken for the work.';

export function isRunClass(v: unknown): v is RunClass {
    return typeof v === 'string' && (RUN_CLASSES as string[]).includes(v);
}

// ---------------------------------------------------------------------------
// Question 1 — why an execution failed
// ---------------------------------------------------------------------------

/** In the gateway's order of precedence. */
export const ERROR_CAUSES = [
    'blocked_by_policy',
    'rate_limited',
    'model_unavailable',
    'model_rejected',
    'tool_failed',
    'skill_failed',
    'agent_unreachable',
    'delegate_deviated',
    'iteration_limit',
    'client_reported',
] as const;

export type ErrorCause = (typeof ERROR_CAUSES)[number];

export const ERROR_CAUSE_LABELS: Record<ErrorCause, string> = {
    blocked_by_policy: 'Blocked by policy',
    rate_limited: 'Rate limited',
    model_unavailable: 'Model unavailable',
    model_rejected: 'Model rejected the request',
    tool_failed: 'Tool failed',
    skill_failed: 'Skill failed',
    agent_unreachable: 'Delegate agent unreachable',
    delegate_deviated: 'Delegate answered outside its contract',
    iteration_limit: 'Iteration limit reached',
    client_reported: 'Client reported an error',
};

export const ERROR_CAUSE_HELP: Record<ErrorCause, string> = {
    blocked_by_policy:
        'The gateway refused a call — a guardrail, an argument policy, an access rule, or an approval denied or expired. The system could not do its job, so it counts against the success rate; look at governance configuration rather than at an outage.',
    rate_limited: 'A call was refused with 429 (too many requests), by a model provider, a tool or a gateway limit.',
    model_unavailable: 'A model call failed with a server error, a connection error or a timeout — usually a provider outage.',
    model_rejected: 'A model call was refused with a client error (4xx other than 429) — a bad request, an unknown model or missing access.',
    tool_failed: 'A tool (MCP) call failed — it returned an error or the connection to the server failed.',
    skill_failed: 'A skill run failed.',
    agent_unreachable: 'A call to another agent failed or timed out.',
    delegate_deviated: 'Another agent answered with an outcome its own contract does not declare, or with none.',
    iteration_limit: 'The client closed the run as exhausted: it hit its own iteration limit without an answer.',
    client_reported: 'The client closed the run as errored, and no failing call explains it.',
};

/** Keys the health verdict uses beside the error causes for deviations. */
const EXTRA_CAUSE_LABELS: Record<string, string> = {
    unknown: 'Cause not recorded',
    outcome_undeclared: 'Ended in an undeclared outcome',
    outcome_unreported: 'Reported no outcome',
};

export function isErrorCause(v: unknown): v is ErrorCause {
    return typeof v === 'string' && (ERROR_CAUSES as readonly string[]).includes(v);
}

/** A human label for any cause key the API sends — the ten error causes,
 *  `unknown`, and the two deviation keys; anything else is humanised. */
export function errorCauseLabel(cause: string | null | undefined): string {
    if (!cause) return '—';
    if (isErrorCause(cause)) return ERROR_CAUSE_LABELS[cause];
    const extra = EXTRA_CAUSE_LABELS[cause];
    if (extra) return extra;
    const words = cause.replace(/[_-]+/g, ' ').trim();
    return words ? words.charAt(0).toUpperCase() + words.slice(1) : cause;
}

// ---------------------------------------------------------------------------
// The outcome mix — rows grouped by outcome, variants underneath
// ---------------------------------------------------------------------------

export type OutcomeRow = components['schemas']['OutcomeRow'];

export interface OutcomeMixGroup {
    /** The outcome part of the id; null for runs that reported none. */
    outcome: string | null;
    runs: number;
    share: number;
    cost_usd: number;
    rows: OutcomeRow[];
}

/** The outcome signal's rows grouped by outcome (variants under their
 *  outcome), largest first; runs with no outcome last — listed, never
 *  dropped. A malformed id is its own group under its verbatim value. */
export function outcomeMixGroups(rows: OutcomeRow[] | null | undefined): OutcomeMixGroup[] {
    const groups = new Map<string, OutcomeMixGroup>();
    for (const row of rows ?? []) {
        const outcome = row.outcome_id ? (parseOutcomeId(row.outcome_id)?.outcome ?? row.outcome_id) : null;
        const key = outcome ?? '';
        let g = groups.get(key);
        if (!g) {
            g = { outcome, runs: 0, share: 0, cost_usd: 0, rows: [] };
            groups.set(key, g);
        }
        g.runs += row.runs ?? 0;
        g.share += row.share ?? 0;
        g.cost_usd += row.cost_usd ?? 0;
        g.rows.push(row);
    }
    for (const g of groups.values()) {
        g.rows.sort((a, b) => (b.runs ?? 0) - (a.runs ?? 0) || (a.outcome_id ?? '').localeCompare(b.outcome_id ?? ''));
    }
    return [...groups.values()].sort((a, b) => {
        if ((a.outcome === null) !== (b.outcome === null)) return a.outcome === null ? 1 : -1;
        return (b.runs ?? 0) - (a.runs ?? 0) || (a.outcome ?? '').localeCompare(b.outcome ?? '');
    });
}

/** The class counts in display order, with each class's share of all runs. */
export function runClassBreakdown(
    byClass: Record<string, number> | null | undefined,
): { cls: RunClass; runs: number; share: number }[] {
    const counts = byClass ?? {};
    const total = RUN_CLASSES.reduce((n, c) => n + (counts[c] ?? 0), 0);
    return RUN_CLASSES.map((cls) => {
        const runs = counts[cls] ?? 0;
        return { cls, runs, share: total ? runs / total : 0 };
    });
}

// ---------------------------------------------------------------------------
// The catalogue editor — drafts, validation, payload
// ---------------------------------------------------------------------------

export const MAX_OUTCOMES = 32;
export const MAX_VARIANTS = 32;
export const LABEL_MAX = 128;
export const DESCRIPTION_MAX = 2000;

/** The form keeps raw text; numbers and lists are parsed on save. */
export interface ExpectDraft {
    max_actions: string;
    max_model_calls: string;
    max_cost_usd: string;
    /** Comma- or newline-separated capability names. */
    requires_capabilities: string;
    forbids_capabilities: string;
}

export interface VariantDraft {
    id: string;
    label: string;
    description: string;
    expect: ExpectDraft;
}

/** The basis a delegate must report with an outcome (the catalogue's
 *  `basis`), as the form keeps it: off = no `basis` member. */
export interface BasisDraft {
    enabled: boolean;
    require: Record<BasisField, boolean>;
    /** Raw text; parsed on save. */
    max_validity_seconds: string;
    /** The delegate must sign its basis. */
    requireSignature: boolean;
}

export interface OutcomeDraft {
    id: string;
    label: string;
    description: string;
    counts_toward_baseline: boolean;
    expect: ExpectDraft;
    basis: BasisDraft;
    variants: VariantDraft[];
}

/** Field path → message, keyed like the server's `loc`
 *  (`outcomes.0.variants.1.expect.max_actions`). */
export type CatalogueErrors = Record<string, string>;

export function emptyExpectDraft(): ExpectDraft {
    return { max_actions: '', max_model_calls: '', max_cost_usd: '', requires_capabilities: '', forbids_capabilities: '' };
}

export function emptyVariantDraft(): VariantDraft {
    return { id: '', label: '', description: '', expect: emptyExpectDraft() };
}

export function emptyBasisDraft(): BasisDraft {
    return { enabled: false, require: { record: false, as_of: false, ruleset: false, expires: false }, max_validity_seconds: '', requireSignature: false };
}

export function emptyOutcomeDraft(): OutcomeDraft {
    return { id: '', label: '', description: '', counts_toward_baseline: true, expect: emptyExpectDraft(), basis: emptyBasisDraft(), variants: [] };
}

function basisToDraft(spec: BasisSpec | null): BasisDraft {
    if (!spec) return emptyBasisDraft();
    return {
        enabled: true,
        require: {
            record: spec.require.includes('record'),
            as_of: spec.require.includes('as_of'),
            ruleset: spec.require.includes('ruleset'),
            expires: spec.require.includes('expires'),
        },
        max_validity_seconds: String(spec.max_validity_seconds),
        requireSignature: spec.requireSignature === true,
    };
}

function expectToDraft(e: OutcomeExpect | null | undefined): ExpectDraft {
    const n = (v: number | null | undefined) => (v === null || v === undefined ? '' : String(v));
    return {
        max_actions: n(e?.max_actions),
        max_model_calls: n(e?.max_model_calls),
        max_cost_usd: n(e?.max_cost_usd),
        requires_capabilities: (e?.requires_capabilities ?? []).join(', '),
        forbids_capabilities: (e?.forbids_capabilities ?? []).join(', '),
    };
}

export function catalogueToDrafts(catalogue: OutcomeDecl[] | null | undefined): OutcomeDraft[] {
    return (catalogue ?? []).map((o) => ({
        id: o.id,
        label: o.label,
        description: o.description ?? '',
        counts_toward_baseline: o.counts_toward_baseline,
        expect: expectToDraft(o.expect),
        basis: basisToDraft(readBasisSpec(getRecord(o, 'basis'))),
        variants: (o.variants ?? []).map((v) => ({
            id: v.id,
            label: v.label,
            description: v.description ?? '',
            expect: expectToDraft(v.expect),
        })),
    }));
}

/** "a, b\nc" → ["a", "b", "c"] — trimmed, empties dropped, de-duplicated. */
export function capabilityList(raw: string): string[] {
    return [...new Set(raw.split(/[,\n]/).map((s) => s.trim()).filter(Boolean))];
}

const WHOLE = /^\d+$/;
const DECIMAL = /^\d+(\.\d+)?$/;

function validateExpect(e: ExpectDraft, path: string, errors: CatalogueErrors): void {
    for (const key of ['max_actions', 'max_model_calls'] as const) {
        const v = e[key].trim();
        if (v && !WHOLE.test(v)) errors[`${path}.${key}`] = `${key} must be a whole number ≥ 0`;
    }
    const cost = e.max_cost_usd.trim();
    if (cost && !DECIMAL.test(cost)) errors[`${path}.max_cost_usd`] = 'max_cost_usd must be a number ≥ 0';
    const required = new Set(capabilityList(e.requires_capabilities));
    const both = capabilityList(e.forbids_capabilities).filter((c) => required.has(c)).sort();
    if (both.length) errors[path] = `capabilities both required and forbidden: ${both.join(', ')}`;
}

const BASIS_VALIDITY_RE = /^\d{1,9}$/;

/** The control plane's `_basis` rules: 1–4 distinct fields, a whole
 *  validity from 1 to 86 400 seconds. Off = nothing to check. */
function validateBasis(b: BasisDraft, path: string, errors: CatalogueErrors): void {
    if (!b.enabled) return;
    if (!BASIS_FIELDS.some((f) => b.require[f])) errors[`${path}.require`] = BASIS_REQUIRE_MESSAGE;
    const v = b.max_validity_seconds.trim();
    const n = BASIS_VALIDITY_RE.test(v) ? Number(v) : NaN;
    if (!(n >= 1 && n <= BASIS_MAX_VALIDITY_SECONDS)) errors[`${path}.max_validity_seconds`] = BASIS_VALIDITY_MESSAGE;
}

function validateText(
    d: { id: string; label: string; description: string },
    path: string,
    errors: CatalogueErrors,
): void {
    if (!OUTCOME_PART_RE.test(d.id)) errors[`${path}.id`] = 'id must match [a-z0-9_-]{1,48}';
    const label = d.label.trim();
    if (!label) errors[`${path}.label`] = 'label is required (1–128 characters)';
    else if (label.length > LABEL_MAX) errors[`${path}.label`] = `label must be at most ${LABEL_MAX} characters`;
    if (d.description.trim().length > DESCRIPTION_MAX) {
        errors[`${path}.description`] = `description must be at most ${DESCRIPTION_MAX} characters`;
    }
}

/** The control plane's catalogue rules, on the form: ids `[a-z0-9_-]{1,48}`
 *  and unique (per catalogue, per outcome's variants), labels 1–128
 *  characters, at most 32 outcomes and 32 variants each, `expect` maxima
 *  whole numbers (cost: a number) ≥ 0, and no capability both required and
 *  forbidden. Empty = valid. */
export function validateCatalogueDraft(drafts: OutcomeDraft[]): CatalogueErrors {
    const errors: CatalogueErrors = {};
    if (drafts.length > MAX_OUTCOMES) errors.outcomes = `at most ${MAX_OUTCOMES} outcomes`;
    const seen = new Set<string>();
    drafts.forEach((o, i) => {
        const path = `outcomes.${i}`;
        validateText(o, path, errors);
        if (OUTCOME_PART_RE.test(o.id)) {
            if (seen.has(o.id)) errors[`${path}.id`] = `duplicate outcome id '${o.id}'`;
            seen.add(o.id);
        }
        validateExpect(o.expect, `${path}.expect`, errors);
        validateBasis(o.basis, `${path}.basis`, errors);
        if (o.variants.length > MAX_VARIANTS) errors[`${path}.variants`] = `at most ${MAX_VARIANTS} variants per outcome`;
        const vseen = new Set<string>();
        o.variants.forEach((v, j) => {
            const vpath = `${path}.variants.${j}`;
            validateText(v, vpath, errors);
            if (OUTCOME_PART_RE.test(v.id)) {
                if (vseen.has(v.id)) errors[`${vpath}.id`] = `duplicate variant id '${v.id}'`;
                vseen.add(v.id);
            }
            validateExpect(v.expect, `${vpath}.expect`, errors);
        });
    });
    return errors;
}

function expectPayload(e: ExpectDraft): Record<string, unknown> | undefined {
    const out: Record<string, unknown> = {};
    for (const key of ['max_actions', 'max_model_calls', 'max_cost_usd'] as const) {
        const v = e[key].trim();
        if (v) out[key] = Number(v);
    }
    for (const key of ['requires_capabilities', 'forbids_capabilities'] as const) {
        const list = capabilityList(e[key]);
        if (list.length) out[key] = list;
    }
    return Object.keys(out).length ? out : undefined;
}

/** The PUT body's `outcomes`: the drafts as the catalogue document, empty
 *  optional members omitted (the server normalises the rest). */
export function draftsToCatalogue(drafts: OutcomeDraft[]): Record<string, unknown>[] {
    return drafts.map((o) => {
        const out: Record<string, unknown> = {
            id: o.id.trim(),
            label: o.label.trim(),
            counts_toward_baseline: o.counts_toward_baseline,
        };
        if (o.description.trim()) out.description = o.description.trim();
        const expect = expectPayload(o.expect);
        if (expect) out.expect = expect;
        if (o.basis.enabled) {
            out.basis = {
                require: BASIS_FIELDS.filter((f) => o.basis.require[f]),
                max_validity_seconds: Number(o.basis.max_validity_seconds.trim()),
                ...(o.basis.requireSignature ? { require_signature: true } : {}),
            };
        }
        if (o.variants.length) {
            out.variants = o.variants.map((v) => {
                const vo: Record<string, unknown> = { id: v.id.trim(), label: v.label.trim() };
                if (v.description.trim()) vo.description = v.description.trim();
                const ve = expectPayload(v.expect);
                if (ve) vo.expect = ve;
                return vo;
            });
        }
        return out;
    });
}

/** The server's 422 field errors (`detail: [{loc, msg}]`) on the same paths
 *  the form uses. A FastAPI body error's leading `body` is dropped. Empty
 *  when the error carries none. */
export function catalogueServerErrors(err: unknown): CatalogueErrors {
    const details = getRecord(err, 'details');
    const list = getArray(details, 'detail') ?? getArray(err, 'validationErrors') ?? [];
    const out: CatalogueErrors = {};
    for (const item of list) {
        if (!isRecord(item)) continue;
        const loc = getArray(item, 'loc');
        const msg = getString(item, 'msg');
        if (!loc || !msg) continue;
        const parts = loc.map((p) => String(p));
        if (parts[0] === 'body') parts.shift();
        const key = parts.join('.') || 'outcomes';
        out[key] = out[key] ? `${out[key]}; ${msg}` : msg;
    }
    return out;
}

// ---------------------------------------------------------------------------
// Drift within one outcome
// ---------------------------------------------------------------------------

/** The outcome bucket a drift finding was measured in — continuous metrics
 *  are also learned per outcome / variant, and such a finding says which
 *  kind of work moved. Null for the system-wide baseline (`all`). */
export function driftOutcomeBucket(causeEvidence: Record<string, unknown> | null | undefined): string | null {
    const bucket = getString(causeEvidence, 'bucket');
    return bucket && bucket !== 'all' ? bucket : null;
}

// ---------------------------------------------------------------------------
// Envelope terms that name an outcome — `<term>:<outcome>[.<variant>]`
// ---------------------------------------------------------------------------

export const ENVELOPE_PARAM_SEPARATOR = ':';

/** `"max_outcome_share:a.b"` → { base: 'max_outcome_share', outcome: 'a.b' };
 *  a plain term has `outcome: null`. */
export function splitEnvelopeTerm(key: string): { base: string; outcome: string | null } {
    const i = key.indexOf(ENVELOPE_PARAM_SEPARATOR);
    return i < 0 ? { base: key, outcome: null } : { base: key.slice(0, i), outcome: key.slice(i + 1) };
}

/** The envelope key for one outcome's bound; null when the id is not a
 *  well-formed outcome id (the server would refuse it). */
export function outcomeTermKey(base: string, outcomeId: string): string | null {
    const id = outcomeId.trim();
    return OUTCOME_ID_RE.test(id) ? `${base}${ENVELOPE_PARAM_SEPARATOR}${id}` : null;
}

// ---------------------------------------------------------------------------
// Liveness — the "no processed run" bound
// ---------------------------------------------------------------------------

export const QUIET_UNITS = { minutes: 60, hours: 3600, days: 86400 } as const;
export type QuietUnit = keyof typeof QUIET_UNITS;

/** The control plane's bounds on `max_quiet_processed_seconds`. */
export const QUIET_MIN_SECONDS = 60;
export const QUIET_MAX_SECONDS = 366 * 86400;

/** The form value for a stored bound: the largest unit that divides it. */
export function quietBoundParts(seconds: number | null | undefined): { value: string; unit: QuietUnit } {
    if (!seconds) return { value: '', unit: 'hours' };
    for (const unit of ['days', 'hours', 'minutes'] as const) {
        if (seconds % QUIET_UNITS[unit] === 0) return { value: String(seconds / QUIET_UNITS[unit]), unit };
    }
    return { value: String(Math.round(seconds / 60)), unit: 'minutes' };
}

/** Parse the form: an empty value clears the bound (null); otherwise a
 *  positive number of the unit, between 1 minute and 366 days. */
export function parseQuietBound(value: string, unit: QuietUnit): { seconds: number | null; error?: string } {
    const v = value.trim();
    if (!v) return { seconds: null };
    if (!DECIMAL.test(v)) return { seconds: null, error: 'Enter a number.' };
    const seconds = Math.round(Number(v) * QUIET_UNITS[unit]);
    if (seconds < QUIET_MIN_SECONDS) return { seconds: null, error: 'At least 1 minute.' };
    if (seconds > QUIET_MAX_SECONDS) return { seconds: null, error: 'At most 366 days.' };
    return { seconds };
}

/**
 * The chip for one of the latest finished runs on Signals → Overview: its
 * class, plus why it failed or which outcome it ended in. Falls back to the
 * terminal state for a payload without a class.
 */
export function recentRunChipText(run: {
    terminal_state: string;
    run_class?: string | null;
    outcome_id?: string | null;
    error_cause?: string | null;
}): string {
    if (!isRunClass(run.run_class)) return run.terminal_state;
    const label = RUN_CLASS_LABELS[run.run_class];
    if (run.run_class === 'failed' && run.error_cause) return `${label}: ${errorCauseLabel(run.error_cause).toLowerCase()}`;
    if ((run.run_class === 'success' || run.run_class === 'no_work') && run.outcome_id) return `${label}: ${run.outcome_id}`;
    return label;
}
