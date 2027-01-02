/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Which pages a role includes (`app/access.ts`), and the guard of the
 * Community menu: every page names the permission it asks for first. That the
 * named permission is the one the Control Plane asks for is held by the
 * Enterprise package, for the pages of both editions
 * (`enterprise/src/host/app/__tests__/pagePermissions.test.tsx`).
 */

import { describe, expect, it, vi } from 'vitest';

vi.mock('reactflow/dist/style.css', () => ({}));
vi.mock('../../components/monitoring/AssuranceInboxPage', () => ({ default: () => <h1>Inbox</h1> }));

import { communityComposition } from '../../test/communityComposition';
import { AUDITOR, OPEN_TO_EVERYBODY, menuFor, pageIds, withoutAStatement } from '../../test/navigationAccess';
import { roleConsoleCases } from '../../test/roleConsole';
import { accessOf, firstPageOf, mayUse, navForViewer } from '../access';
import type { NavLeaf, NavSection } from '../navigation';

const icon = () => null;
const leaf = (id: string, more: Partial<NavLeaf> = {}): NavLeaf => ({ id, label: id.toUpperCase(), icon, ...more });
const composition = communityComposition();

describe('what a role includes', () => {
    const sections: NavSection[] = [
        { label: 'One', items: [{ ...leaf('group'), requiresPermission: 'g', children: [{ ...leaf('sub'), children: [leaf('deep', { requiresPermission: ['a', 'b'], children: [leaf('end', { requiresPermission: 'c' })] })] }] }] },
        { label: 'Two', items: [{ ...leaf('gated'), requiresGate: 'x' }, { ...leaf('other'), requiresPrincipal: 'system' }, { ...leaf('marked'), mark: { text: 'Off', icon, says: 'off' } }, leaf('open')] },
    ];
    const seen = (held: string[], open = false) =>
        navForViewer(sections, { isTenantAdmin: true, operatesInstallation: false, hasPermission: (p) => held.includes(p), gateOpen: () => open });

    it('one of several permissions is enough, and nothing required is enough for everybody', () => {
        expect([mayUse(undefined, () => false), mayUse('a', (p) => p === 'a'), mayUse(['a', 'b'], (p) => p === 'b'), mayUse(['a', 'b'], () => false), mayUse([], () => true)])
            .toEqual([true, true, true, false, false]);
    });

    it('a group and a section with nothing left in them are not there', () => {
        expect(seen(['g', 'b', 'c']).map((s) => s.label)).toEqual(['One', 'Two']);
        for (const held of [['b', 'c'], ['g', 'c'], ['g', 'a']]) expect(seen(held).map((s) => s.label)).toEqual(['Two']);
        expect(seen([])[0].items.map((i) => i.id)).toEqual(['marked', 'open']);
        expect(seen([], true)[0].items.map((i) => i.id)).toEqual(['gated', 'marked', 'open']);
    });

    it('the first page is a page, never a group, nor one the plan marks', () => {
        expect(firstPageOf(seen(['g', 'a', 'c']))).toBe('end');
        expect(firstPageOf(seen([]))).toBe('open');
        expect(firstPageOf([])).toBeUndefined();
    });

    it('a page asks for its own permission and for those of the groups above it, by a deep link too', () => {
        expect(accessOf(sections, undefined, 'end:7')).toEqual({ name: 'DEEP: END', required: ['g', ['a', 'b'], 'c'] });
        expect(accessOf(sections, undefined, 'open')).toBeUndefined();
        expect(accessOf(sections, undefined, 'ending')).toBeUndefined();
    });
});

describe('the Community menu', () => {
    it('names a permission for every page, or has a written reason', () => {
        expect(withoutAStatement(composition, OPEN_TO_EVERYBODY)).toEqual([]);
    });

    it('is this for a Tenant Auditor', () => {
        expect(pageIds(menuFor(composition, AUDITOR))).toEqual([
            'inbox', 'mission-control-metrics', 'a2a-tasks', 'a2a-delegation-graphs',
            'compliance-overview', 'compliance-frameworks', 'compliance-profiles', 'compliance-obligations', 'compliance-evidence',
            'compliance-oversight', 'compliance-transparency', 'compliance-reports', 'compliance-incidents',
            'monitoring-audit-logs', 'monitoring-proxy-logs', 'monitoring-audit-export', 'users',
            'system-overview', 'system-counters', 'system-caches', 'system-chains', 'system-audit', 'system-connections', 'system-tasks',
            'system-sessions', 'system-logs', 'system-usage-dead-letters', 'system-maintenance',
        ]);
    });
});

describe('the Community console', () => { roleConsoleCases(composition); });
