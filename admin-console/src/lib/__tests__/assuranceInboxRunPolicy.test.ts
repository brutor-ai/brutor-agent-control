/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { describe, expect, it } from 'vitest';

import { INBOX_CATEGORIES, INBOX_CATEGORY_LABELS, runPolicyInboxLinks } from '../assuranceInboxTypes';

describe('run policy Inbox items', () => {
    it('is a category with a label, offered as a filter', () => {
        expect(INBOX_CATEGORIES).toContain('run_policy');
        expect(INBOX_CATEGORY_LABELS.run_policy).toBe('Run policy');
    });
    it('links the Run policies sub-tab with the policy selected, and the run on its timeline', () => {
        expect(runPolicyInboxLinks('run_policy', 's1', { policy_id: 'p', runs: ['r1'] })).toEqual([
            { label: 'View run policy p', tab: 'ai-systems:s1:contract:run-policies:p' },
            { label: "View the run's timeline", tab: 'ai-systems:s1:runs:r1' },
        ]);
        expect(runPolicyInboxLinks('run_policy', 's1', { root_task_id: 'r' })).toEqual([
            { label: 'View run policies', tab: 'ai-systems:s1:contract:run-policies' },
            { label: "View the run's timeline", tab: 'ai-systems:s1:runs:r' },
        ]);
        expect(runPolicyInboxLinks('run_policy', 's1', {})).toEqual([
            { label: 'View run policies', tab: 'ai-systems:s1:contract:run-policies' },
        ]);
    });
    it('links each named run, at most five, labelled by the run', () => {
        const links = runPolicyInboxLinks('run_policy', 's1', { runs: ['a', 'b', 'c', 'd', 'e', 'f', 'a'] });
        expect(links.map((l) => l.tab)).toEqual([
            'ai-systems:s1:contract:run-policies',
            ...['a', 'b', 'c', 'd', 'e'].map((r) => `ai-systems:s1:runs:${r}`),
        ]);
        expect(links[1].label).toBe('View run a');
    });
    it('ignores a run or policy that is not text', () => {
        expect(runPolicyInboxLinks('run_policy', 's1', { policy_id: 4, runs: [null, {}, ''] })).toHaveLength(1);
    });
    it('links nothing for another category or without a system', () => {
        expect(runPolicyInboxLinks('drift', 's1', {})).toEqual([]);
        expect(runPolicyInboxLinks('run_policy', null, {})).toEqual([]);
    });
});
