/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Report spec 1.13: sections an extension adds to the assurance report, and
 * the level caps they set. Generic on purpose: this module knows no section
 * key and no rule. A section is a title, a one-sentence summary, facts for
 * a table, the lines of what it does not cover, and optionally a level cap;
 * whatever it measures is the extension's business.
 *
 * Pure, so the report view and the printed report say the same thing.
 */

import { isRecord } from './narrow';

export interface ExtensionFact {
    label: string;
    value: unknown;
    unit?: string;
}

export interface ExtensionSection {
    key: string;
    title: string;
    summary: string;
    facts: ExtensionFact[];
    notCovered: string[];
    /** The section could not be produced: its body is `{ available: false }`. */
    unavailable: boolean;
    levelCap: { maxLevel: number; rule: string; reason: string } | null;
}

export interface LevelCap {
    section: string;
    title: string;
    rule: string;
    maxLevel: number;
    reason: string;
    applied: boolean;
}

export interface LevelCaps {
    /** The level the dimensions earned, before any cap. */
    uncappedLevel: number;
    caps: LevelCap[];
    cappedBy: { section: string; title: string; rule: string; maxLevel: number; reason: string } | null;
}

const str = (v: unknown): string => (typeof v === 'string' ? v : '');

/** The report's extension sections, in report order; empty when it has none. */
export function readExtensionSections(report: unknown): ExtensionSection[] {
    if (!isRecord(report) || !Array.isArray(report.extension_sections)) return [];
    const out: ExtensionSection[] = [];
    for (const raw of report.extension_sections) {
        if (!isRecord(raw) || !str(raw.key)) continue;
        const cap = isRecord(raw.level_cap) ? raw.level_cap : null;
        out.push({
            key: str(raw.key),
            title: str(raw.title) || str(raw.key),
            summary: str(raw.summary),
            facts: Array.isArray(raw.facts)
                ? raw.facts.filter(isRecord).map((f) => ({
                      label: str(f.label),
                      value: f.value,
                      unit: typeof f.unit === 'string' ? f.unit : undefined,
                  }))
                : [],
            notCovered: Array.isArray(raw.not_covered) ? raw.not_covered.filter((l): l is string => typeof l === 'string') : [],
            unavailable: isRecord(raw.body) && raw.body.available === false,
            levelCap:
                cap && typeof cap.max_level === 'number'
                    ? { maxLevel: cap.max_level, rule: str(cap.rule), reason: str(cap.reason) }
                    : null,
        });
    }
    return out;
}

/** The level caps from the report's `assurance_summary.level`, or null without caps. */
export function readLevelCaps(level: unknown): LevelCaps | null {
    if (!isRecord(level) || typeof level.uncapped_level !== 'number' || !Array.isArray(level.caps)) return null;
    const caps = level.caps.filter(isRecord).map((c) => ({
        section: str(c.section),
        title: str(c.title) || str(c.section),
        rule: str(c.rule),
        maxLevel: typeof c.max_level === 'number' ? c.max_level : 0,
        reason: str(c.reason),
        applied: c.applied === true,
    }));
    const by = isRecord(level.capped_by) ? level.capped_by : null;
    return {
        uncappedLevel: level.uncapped_level,
        caps,
        cappedBy: by
            ? {
                  section: str(by.section),
                  title: str(by.title) || str(by.section),
                  rule: str(by.rule),
                  maxLevel: typeof by.max_level === 'number' ? by.max_level : 0,
                  reason: str(by.reason),
              }
            : null,
    };
}

/** A fact's value as a sentence fragment: "12 ms", "yes", "—". */
export function factText(f: ExtensionFact): string {
    const v = f.value;
    const text =
        v === null || v === undefined ? '—'
        : typeof v === 'boolean' ? (v ? 'yes' : 'no')
        : typeof v === 'object' ? JSON.stringify(v)
        : typeof v === 'string' ? v
        : typeof v === 'number' || typeof v === 'bigint' ? v.toString()
        : '—';
    return f.unit && text !== '—' ? `${text} ${f.unit}` : text;
}
