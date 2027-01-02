/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What an entry says of a feature the tenant's plan does not have: beside its
 * label, at every level, with the sidebar open and folded, and to a screen
 * reader as a whole.
 */

import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { Box, Lock } from 'lucide-react';
import { afterEach, expect, it, vi } from 'vitest';

vi.mock('../../context/TenantThemeContext', () => ({ useTenantTheme: () => ({ theme: {} }) }));

vi.mock('../../hooks/useTheme', () => ({ useTheme: () => ({ theme: 'light', setTheme: () => {}, currentTheme: 'light', setCurrentTheme: () => {} }) }));

import type { NavSection } from '../../app/navigation';
import AppSidebar from '../AppSidebar';

const mark = { text: 'Pro', icon: Lock, says: 'part of the Pro plan' };
const entry = (id: string) => ({ id, label: id, icon: Box });
const sections: NavSection[] = [{
    label: 'S',
    items: [
        { ...entry('one'), mark },
        { ...entry('group'), children: [{ ...entry('two'), mark }, { ...entry('sub'), children: [{ ...entry('three'), mark }, { ...entry('deep'), children: [{ ...entry('four'), mark }] }] }] },
        entry('plain'),
    ],
}];
const show = () => render(
    <AppSidebar
        sections={sections} activeTab="four" onTabChange={() => {}} username="ada" tenantId="t" isTenantAdmin onLogout={() => {}} hasErrors={false}
        errorCount={0} hasCriticalErrors={false} groupTree={[]} groupTreeLoading={false} onRefreshGroupTree={() => {}} hasPermission={() => true}
    />,
);

afterEach(() => { cleanup(); localStorage.clear(); });

it('marks an entry at every level, and no other', () => {
    show();
    for (const name of ['one', 'two', 'three', 'four']) expect(screen.getByRole('button', { name: `${name} , part of the Pro plan` })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'plain' })).toBeInTheDocument();
    expect(screen.getAllByTestId('nav-mark')).toHaveLength(4);
});

it('is an icon with its meaning as the tooltip: a word took the room of the name', () => {
    show();
    for (const one of screen.getAllByTestId('nav-mark')) {
        expect(one).toHaveAttribute('title', 'part of the Pro plan');
        expect(one.querySelector('svg')?.closest('[aria-hidden="true"]')).not.toBeNull();
        expect([...one.childNodes].filter((n) => !(n instanceof Element && n.classList.contains('sr-only'))).map((n) => n.textContent)).toEqual(['']);
    }
});

it('marks them in the folded sidebar too', () => {
    show();
    fireEvent.click(screen.getByTitle('Collapse sidebar'));
    const group = screen.getByTitle('group');
    fireEvent.mouseEnter(group.parentElement!);
    expect(screen.getAllByTestId('nav-mark')).toHaveLength(3);
});
