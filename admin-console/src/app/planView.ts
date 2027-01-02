/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Screens and navigation held to the tenant's plan.
 *
 * A screen of a feature that is off is not mounted, so it asks nothing: the
 * composition says in its place what the feature is (slot `plan.notice`). A
 * feature the tenant cannot have at all has no screen and no entry. Where
 * tenants have no plan both functions answer what they were given, without
 * the screens about a plan (`ScreenRoute.aboutPlan`).
 */

import type React from 'react';

import { accessTo, type TenantPlan } from '../lib/tenantPlan';
import type { NavChild, NavItem, NavLeaf, NavMark, NavSection } from './navigation';
import type { PlanState } from './plan';
import { FALLBACK_SCREEN, renderScreen, resolveScreen, type ScreenContext, type ScreenRoute } from './screens';
import type { SlotItems } from './slots';

/** Whether a tab id leads nowhere: no screen claims it, or the plan has nothing of its screen. */
export function leadsNowhere(screens: readonly ScreenRoute[], tab: string, { plan, pending }: PlanState): boolean {
    const screen = resolveScreen(screens, tab);
    if (!screen) return true;
    if (pending) return false;
    if (screen.aboutPlan) return plan === null;
    return plan !== null && screen.edition !== undefined && accessTo(plan, screen.edition) === 'none';
}

/** The screen for the active tab, as the plan has it. */
export function renderScreenByPlan(
    screens: readonly ScreenRoute[],
    ctx: ScreenContext,
    { plan, pending }: PlanState,
    notice: SlotItems['plan.notice'] | undefined,
): React.ReactNode {
    const screen = resolveScreen(screens, ctx.activeTab);
    if (screen?.aboutPlan) {
        if (pending) return null;
        return plan === null ? FALLBACK_SCREEN.render(ctx) : screen.render(ctx);
    }
    if (!screen?.edition || (plan === null && !pending)) return renderScreen(screens, ctx);
    if (pending) return null;
    const access = accessTo(plan, screen.edition);
    if (access === 'none') return FALLBACK_SCREEN.render(ctx);
    if (access === 'on') return screen.render(ctx);
    const children = access === 'off' ? null : screen.render(ctx);
    return notice ? notice.render({ feature: screen.edition, access, plansUrl: plan?.plansUrl ?? null, children }) : children;
}

type AnyEntry = NavItem | NavChild | NavLeaf;

/**
 * The navigation without the entries of features the tenant cannot have and
 * without those of the whole installation. An entry of a feature that is off
 * or read-only stays and is marked, and so is a group whose every page is
 * marked alike.
 */
export function navForPlan(
    sections: readonly NavSection[],
    screens: readonly ScreenRoute[],
    plan: TenantPlan | null,
    marks?: SlotItems['plan.notice']['marks'],
): readonly NavSection[] {
    if (plan === null && !screens.some((screen) => screen.aboutPlan)) return sections;
    const cannotHave = ({ id, ofInstallation }: AnyEntry): boolean => {
        if (ofInstallation && plan !== null) return true;
        const screen = resolveScreen(screens, id);
        if (screen?.aboutPlan) return plan === null;
        const feature = screen?.edition;
        return plan !== null && feature !== undefined && accessTo(plan, feature) === 'none';
    };
    const accessOf = (id: string) => {
        const feature = resolveScreen(screens, id)?.edition;
        return feature === undefined ? 'on' : accessTo(plan, feature);
    };
    const marked = <E extends AnyEntry>(entry: E, mark: NavMark | undefined): E => (mark ? { ...entry, mark } : entry);
    /** An entry without children. What only shows whether the feature runs here (its gate) is not asked for one that is off. */
    const asPlanned = <E extends AnyEntry>(entry: E): E => {
        const access = accessOf(entry.id);
        if (access === 'read_only') return marked(entry, marks?.read_only);
        return access === 'off' ? marked({ ...entry, requiresGate: undefined }, marks?.off) : entry;
    };
    const kept = <E extends AnyEntry>(entries: readonly E[]): E[] =>
        entries.flatMap((entry) => {
            if (cannotHave(entry)) return [];
            if (!entry.children) return [asPlanned(entry)];
            const children = kept<AnyEntry>(entry.children);
            // A group whose every page is gone goes with them.
            if (children.length === 0 && entry.children.length > 0) return [];
            const [first] = children;
            const alike = first?.mark && children.every((child) => child.mark === first.mark);
            return [marked({ ...entry, children }, alike ? first.mark : undefined)];
        });
    return sections.map((section) => ({ ...section, items: kept(section.items) })).filter((section) => section.items.length > 0);
}
