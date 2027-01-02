/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The console as an administrator with a narrow role finds it, for the test
 * of each edition: where it opens, what the menu offers, what a link to a
 * page outside the role says, and that nothing is asked which the role is
 * refused. The test file stands in for the Inbox page (a heading `Inbox`):
 * the control plane here answers nothing it could list.
 */

import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';

import { AppShell } from '../App';
import type { AdminComposition } from '../app/extensions';
import { holdCookie, plane, resetControlPlane } from './controlPlane';
import { AUDITOR, menuFor, namedPermissions, pageIds } from './navigationAccess';

const signedInAs = async (composition: AdminComposition, role_name: string, permissions: readonly string[]) => {
    plane.me = { ...plane.me, role_name, permissions };
    holdCookie('tenant');
    render(<AppShell composition={composition} />);
    await screen.findAllByRole('navigation');
    await act(async () => { await new Promise((done) => setTimeout(done, 50)); });
};
const menu = () => within(screen.getAllByRole('navigation')[0]);
/** The console goes to a tab the way the browser's back button does. */
const goTo = async (tab: string) => {
    act(() => {
        window.history.replaceState({ tab }, '', '/');
        window.dispatchEvent(new PopStateEvent('popstate'));
    });
    await act(async () => { await new Promise((done) => setTimeout(done, 50)); });
};
const asked = (part: string) => plane.requests.filter((request) => request.includes(part));

export function roleConsoleCases(composition: AdminComposition): void {
    const everything = namedPermissions(composition);
    beforeEach(resetControlPlane);
    afterEach(() => {
        cleanup();
        window.history.replaceState(null, '', '/');
        vi.restoreAllMocks();
    });

    it('opens on Overview for whoever may read it', async () => {
        await signedInAs(composition, 'Tenant Admin', [...everything, 'resourcegroup:create']);
        expect(asked('/mission-control/cards')).not.toEqual([]);
        expect(asked('/hierarchy-tree')).not.toEqual([]);
        expect(menu().getByTitle('Create new group')).toBeInTheDocument();
    });

    it('opens on the first page of the role otherwise: the Inbox for a Tenant Auditor, and asks nothing about resource groups', async () => {
        await signedInAs(composition, 'Tenant Auditor', AUDITOR);
        expect(screen.getByRole('heading', { name: 'Inbox' })).toBeInTheDocument();
        expect(screen.queryByText(/Permission required|Failed to load/)).toBeNull();
        expect([...asked('/mission-control/'), ...asked('/hierarchy-tree'), ...asked('/resource-groups')]).toEqual([]);
        // Nor whether the installation has a registry or a private network: the menu would not show it.
        expect([...asked('/mcp-registries/'), ...asked('/private-networks')]).toEqual([]);
        for (const gone of ['Overview', 'AI Systems', 'Resource Groups', 'Settings']) {
            expect(menu().queryAllByRole('button', { name: gone }).filter((entry) => !entry.closest('[style*="max-height"]'))).toEqual([]);
        }
        expect(menu().queryByTitle('Create new group')).toBeNull();
    });

    it('shows the resource groups without "+" to a role that only reads them', async () => {
        await signedInAs(composition, 'Tenant Read-Only', ['resourcegroup:read']);
        expect(menu().getByRole('button', { name: /Resource Groups/ })).toBeInTheDocument();
        expect(menu().queryByTitle('Create new group')).toBeNull();
        await goTo('groups-create');
        expect(screen.getByRole('heading', { name: 'Your role does not include this page' })).toBeInTheDocument();
    });

    it('opens on Users, with the own profile alone, for a role that reads nothing', async () => {
        await signedInAs(composition, 'Reads nothing', []);
        expect(screen.getByRole('heading', { name: 'User Management' })).toBeInTheDocument();
        const sections = within(screen.getByRole('navigation', { name: 'User management sections' })).getAllByRole('button');
        expect(sections.map((section) => section.textContent)).toEqual(['Tenant Admin Profile']);
        expect(asked('/end-users')).toEqual([]);
    });

    it('says calmly that a page is not in the role, whom to ask, and asks nothing for it', async () => {
        await signedInAs(composition, 'Tenant Auditor', AUDITOR);
        for (const [tab, name, route] of [['guardrails', 'Governance: Guardrails', '/guardrails'], ['llm-models:m-1', 'AI Models: Configuration', '/llms'],
            ['groups:g-1:usage', 'Resource Groups', '/resource-groups'], ['mission-control', 'Overview', '/mission-control']] as const) {
            await goTo(tab);
            const said = within(screen.getByRole('region', { name: 'Your role does not include this page' }));
            expect(said.getByText(name)).toBeInTheDocument();
            expect(said.getByText('Tenant Auditor')).toBeInTheDocument();
            expect(said.getByText(/ask an administrator of your company/)).toBeInTheDocument();
            expect(asked(route)).toEqual([]);
        }
        // The address of nothing is the first page.
        await goTo('no-such-page');
        expect(screen.getByRole('heading', { name: 'Inbox' })).toBeInTheDocument();
        expect(asked('/mission-control')).toEqual([]);
        await goTo('guardrails');
        fireEvent.click(screen.getByRole('button', { name: 'Go to your first page' }));
        expect(await screen.findByRole('heading', { name: 'Inbox' })).toBeInTheDocument();
    });

    it('offers a role that holds everything the whole menu, and one that holds nothing only what is everybody\'s', () => {
        const ofPrincipals = new Set(composition.navSections.flatMap((s) => s.items).filter((i) => i.requiresPrincipal).map((i) => i.id));
        expect(pageIds(menuFor(composition, everything))).toEqual(pageIds(composition.navSections).filter((id) => !ofPrincipals.has(id)));
        expect(pageIds(menuFor(composition, []))[0]).toBe('users');
    });
}
