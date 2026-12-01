/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The cost roll-up's inbox findings: a day not closed 48 hours after it
 * ended, a closed day that gained audit rows late, and the audit prune held
 * back by a day not rolled up. The console names the category, and its list
 * of categories is the Control Plane's, in the Control Plane's order.
 */

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';

import { describe, expect, it } from 'vitest';

import { siblingForTest } from '../../../scripts/sibling-repositories.mjs';
import {
    COST_ROLLUP_FINDINGS,
    INBOX_CATEGORIES,
    INBOX_CATEGORY_LABELS,
    costRollupFindingMeaning,
    inboxCategoryLabel,
} from '../assuranceInboxTypes';

const CP = siblingForTest('control-plane', 'the console names every inbox category of the control plane, in its order');

describe('inbox: the cost roll-up category', () => {
    it('is a category with words, before the source access category', () => {
        expect(INBOX_CATEGORIES).toContain('cost_rollup');
        expect(INBOX_CATEGORY_LABELS.cost_rollup).toBe('Cost roll-up');
        expect(inboxCategoryLabel('cost_rollup')).toBe('Cost roll-up');
        expect(INBOX_CATEGORIES.indexOf('cost_rollup')).toBe(INBOX_CATEGORIES.indexOf('source_access') - 1);
    });

    it('says what each of its three findings means', () => {
        expect([...COST_ROLLUP_FINDINGS]).toEqual(['cost_rollup_lagging', 'cost_rollup_reclosed', 'cost_rollup_blocks_prune']);
        expect(costRollupFindingMeaning({ finding: 'cost_rollup_lagging', day: '2026-11-20' })).toMatch(
            /2026-11-20.*not closed.*48 hours.*live from the audit log/,
        );
        expect(costRollupFindingMeaning({ finding: 'cost_rollup_reclosed', day: '2026-11-19', rows_added: 3 })).toMatch(
            /3 audit rows.*2026-11-19.*closed.*rolled up again/,
        );
        expect(costRollupFindingMeaning({ finding: 'cost_rollup_blocks_prune', day: '2026-08-01' })).toMatch(
            /retention.*2026-08-01.*not rolled up/,
        );
        expect(costRollupFindingMeaning({ finding: 'something_else' })).toBeNull();
        expect(costRollupFindingMeaning({})).toBeNull();
    });
});

describe.skipIf(CP === null)('inbox categories mirror the control plane', () => {
    it('lists every category the control plane raises, in its order', () => {
        const source = readFileSync(resolve(CP!, 'app/database/models/assurance_inbox.py'), 'utf8');
        const block = /INBOX_CATEGORIES\s*=\s*\(([\s\S]*?)\n\)/.exec(source)?.[1] ?? '';
        const controlPlane = [...block.matchAll(/^\s*"([a-z_]+)",/gm)].map((m) => m[1]);
        expect(controlPlane.length).toBeGreaterThan(15);
        expect(INBOX_CATEGORIES).toEqual(controlPlane);
    });
});
