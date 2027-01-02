/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Which pages the role of the person at the console includes.
 *
 * Every entry of the navigation names the permission its page asks the
 * Control Plane for first (`requiresPermission`). From that the sidebar
 * leaves out what the person cannot open, the console opens on the first page
 * they can, and a page reached by an address or a link says that the role
 * does not include it, before anything is asked. It only hides: the Control
 * Plane checks every request itself.
 */

import type { NavChild, NavItem, NavLeaf, NavSection } from './navigation';
import type { ScreenRoute } from './screens';

/** A permission, or several of which one is enough. */
export type RequiredPermission = string | readonly string[];

type Holds = (permission: string) => boolean;

type AnyEntry = NavItem | NavChild | NavLeaf;

/** Whether the permissions a person holds are enough. Nothing required is enough for everybody. */
export function mayUse(required: RequiredPermission | undefined, holds: Holds): boolean {
    if (required === undefined) return true;
    return typeof required === 'string' ? holds(required) : required.some(holds);
}

export interface Viewer {
    /** An administrator of the tenant, or somebody who works for one on every page. */
    isTenantAdmin: boolean;
    /** The contributed principal the person is signed in as, if any. */
    principalId?: string;
    hasPermission: Holds;
    /** Whether the person operates what the whole installation shares (`is_installation_operator` of the session). */
    operatesInstallation: boolean;
    /** Whether a deployment gate is open. */
    gateOpen: (gate: string) => boolean;
}

/**
 * The navigation as this person sees it: without what they may not open,
 * without a group that has nothing left in it, and without a section that
 * has no entry left.
 */
export function navForViewer(sections: readonly NavSection[], viewer: Viewer): readonly NavSection[] {
    const shown = (entry: AnyEntry): boolean => {
        if ('requiresTenantAdmin' in entry && entry.requiresTenantAdmin && !viewer.isTenantAdmin) return false;
        if ('requiresPrincipal' in entry && entry.requiresPrincipal && entry.requiresPrincipal !== viewer.principalId) return false;
        if ('requiresGate' in entry && entry.requiresGate && !viewer.gateOpen(entry.requiresGate)) return false;
        if (entry.ofInstallation && !viewer.operatesInstallation) return false;
        return mayUse(entry.requiresPermission, viewer.hasPermission);
    };
    const kept = <E extends AnyEntry>(entries: readonly E[]): E[] =>
        entries.flatMap((entry) => {
            if (!shown(entry)) return [];
            if (!entry.children?.length) return [entry];
            const children = kept<AnyEntry>(entry.children);
            return children.length > 0 ? [{ ...entry, children }] : [];
        });
    return sections.map((section) => ({ ...section, items: kept(section.items) })).filter((section) => section.items.length > 0);
}

/** The first page of a navigation, or undefined when it has none. One that the plan has off or read-only is passed over. */
export function firstPageOf(sections: readonly NavSection[]): string | undefined {
    const first = (entries: readonly AnyEntry[]): string | undefined => {
        for (const entry of entries) {
            const id = entry.children?.length ? first(entry.children) : entry.mark ? undefined : entry.id;
            if (id !== undefined) return id;
        }
        return undefined;
    };
    return first(sections.flatMap((section) => section.items));
}

/** What a page is called and what it asks for. */
export interface PageAccess {
    /** As the menu calls it, with its group: `AI Models: Providers`. */
    name: string;
    /** Every one of these has to be enough (`mayUse`): the page's own and its groups'. */
    required: readonly RequiredPermission[];
}

/** The path of entries to the page of a tab id, deep links (`<id>:<rest>`) included; empty when the menu has none. */
function pathTo(sections: readonly NavSection[], tab: string): AnyEntry[] {
    const walk = (entries: readonly AnyEntry[]): AnyEntry[] => {
        for (const entry of entries) {
            if (tab === entry.id || tab.startsWith(`${entry.id}:`)) return [entry];
            const below = entry.children ? walk(entry.children) : [];
            if (below.length > 0) return [entry, ...below];
        }
        return [];
    };
    return walk(sections.flatMap((section) => section.items));
}

/**
 * What the page of a tab id asks for (`screen` is the one that answers it): what its menu entry and the groups
 * above it name, or, for a page without an entry, what its screen names
 * (`ScreenRoute.withoutEntry`). Undefined for a page that asks for nothing.
 */
export function accessOf(sections: readonly NavSection[], screen: ScreenRoute | undefined, tab: string): PageAccess | undefined {
    const path = pathTo(sections, tab);
    if (path.length === 0) return screen?.withoutEntry?.[tab];
    const required = path.flatMap(({ requiresPermission }) => (requiresPermission === undefined ? [] : [requiresPermission]));
    return required.length === 0 ? undefined : { name: path.slice(-2).map(({ label }) => label).join(': '), required };
}
