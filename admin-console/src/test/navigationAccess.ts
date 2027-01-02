/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The rule of the menu, for the guard of each edition: every page names the
 * permission its first read asks for, itself or on a group above it, or there
 * is a written reason here (or in the Enterprise test) for having none.
 */

import { accessOf, mayUse, navForViewer, type RequiredPermission } from '../app/access';
import type { AdminComposition } from '../app/extensions';
import type { NavChild, NavItem, NavLeaf, NavSection } from '../app/navigation';
import { resolveScreen } from '../app/screens';
import { DEVICE_SCREEN } from '../lib/deviceSignIn';

/** Pages open to every administrator, each with the reason. */
export const OPEN_TO_EVERYBODY: Readonly<Record<string, string>> = {
    users: "Everybody's own profile, password and second factor are on it. Its other sections each name their permission.",
    [DEVICE_SCREEN]: "Connects the person's own command line; it can do no more than the person may.",
};

export interface Page {
    id: string;
    /** Every one of these has to be enough. */
    required: readonly RequiredPermission[];
    /** Of a contributed principal alone (`requiresPrincipal`): that is what it takes. */
    principal: string | undefined;
}

type AnyEntry = NavItem | NavChild | NavLeaf;

const walk = (entries: readonly AnyEntry[], principal?: string): { id: string; principal: string | undefined }[] =>
    entries.flatMap((entry) => {
        const of = ('requiresPrincipal' in entry ? entry.requiresPrincipal : undefined) ?? principal;
        return entry.children?.length ? walk(entry.children, of) : [{ id: entry.id, principal: of }];
    });

/** The ids of the pages of a menu, in its order. */
export const pageIds = (sections: readonly NavSection[]): string[] => walk(sections.flatMap((s) => s.items)).map(({ id }) => id);

/** Every page of a composition: those of the menu, then those that only a screen lists. */
export function pagesOf({ navSections, screens }: AdminComposition): Page[] {
    const inMenu = walk(navSections.flatMap((section) => section.items));
    const listed = new Set(inMenu.map(({ id }) => id));
    const others = screens.flatMap((screen) => screen.ids ?? []).filter((id) => !listed.has(id));
    return [...inMenu, ...others.map((id) => ({ id, principal: undefined }))].map(({ id, principal }) => ({
        id, principal, required: accessOf(navSections, resolveScreen(screens, id), id)?.required ?? [],
    }));
}

/** The pages that break the rule, and the reasons that hold for no page. */
export function withoutAStatement(composition: AdminComposition, reasons: Readonly<Record<string, string>>): string[] {
    const pages = pagesOf(composition);
    const silent = pages.filter(({ required, principal }) => required.length === 0 && principal === undefined).map(({ id }) => id);
    return [
        ...silent.filter((id) => !reasons[id]?.trim()).map((id) => `${id}: names no permission, and no reason is written for having none`),
        ...Object.keys(reasons).filter((id) => !silent.includes(id)).map((id) => `${id}: a reason is written, and it is no page without a permission`),
    ];
}

/** The menu of a tenant's administrator who holds these permissions, with every gate open. */
export const menuFor = (composition: AdminComposition, permissions: readonly string[]): readonly NavSection[] =>
    navForViewer(composition.navSections, { isTenantAdmin: true, operatesInstallation: true, hasPermission: (p) => permissions.includes(p), gateOpen: () => true });

/** Every permission a menu names. */
export const namedPermissions = (composition: AdminComposition): string[] => [...new Set(pagesOf(composition).flatMap(({ required }) => required.flat()))];

export const opens = (page: Page, permissions: readonly string[]): boolean => page.required.every((one) => mayUse(one, (p) => permissions.includes(p)));

/** What the built-in role Tenant Auditor holds (`get_default_tenant_roles` in the Control Plane). */
export const AUDITOR: readonly string[] = [
    'proxy:logs:read', 'proxy:logs:read_bodies', 'proxy:stats:read', 'admin:audit:read', 'gateway:status:read', 'a2a:delegation:read',
    'a2a:task:read', 'assurance_inbox:read', 'assurance_check:read', 'evidence:read', 'compliance:read', 'system:read',
];
