/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/** Spec 1.13 report pieces. The key and rule are invented: the view knows none. */
export const SECTION = {
    key: 'sample_ext',
    title: 'Sample extension check',
    feature: 'sample_feature',
    summary: 'Two of three sampled records passed the check.',
    facts: [
        { label: 'Records sampled', value: 3 },
        { label: 'Median age', value: 12, unit: 'days' },
        { label: 'All signed', value: false },
    ],
    not_covered: ['Records older than 90 days were not sampled.'],
    body: { available: true },
    body_schema: 'sample_ext/1',
    level_cap: { max_level: 1, rule: 'sample_ext/1', reason: 'One record failed the check.' },
};

export const PLACEHOLDER_SECTION = {
    key: 'broken_ext',
    title: 'Unreachable check',
    feature: 'sample_feature',
    summary: 'The check could not be produced.',
    facts: [],
    not_covered: ['The unreachable check was not evaluated.'],
    body: { available: false },
};

export const CAPPED_LEVEL = {
    level: 1,
    scale: 'Evidence maturity',
    label: 'Observed',
    means: 'Traffic is observed.',
    uncapped_level: 3,
    caps: [
        { section: 'sample_ext', title: 'Sample extension check', rule: 'sample_ext/1', max_level: 1, reason: 'One record failed the check.', applied: true },
    ],
    capped_by: { section: 'sample_ext', title: 'Sample extension check', rule: 'sample_ext/1', max_level: 1, reason: 'One record failed the check.' },
    next: { level: 2, label: 'Declared', means: 'Declared.', status: 'capped', blocker: 'One record failed the check.' },
};
