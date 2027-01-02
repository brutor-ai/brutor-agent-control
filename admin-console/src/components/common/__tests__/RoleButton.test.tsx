/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { render, screen, fireEvent } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import { RoleContext } from '../../../app/role';
import { HeldControl } from '../HeldControl';
import RoleButton from '../RoleButton';

const onClick = vi.fn();
const onSubmit = vi.fn((event: React.FormEvent) => event.preventDefault());
const show = (held: string[], button: React.ReactElement) => {
    onClick.mockClear();
    onSubmit.mockClear();
    render(<RoleContext.Provider value={(p) => held.includes(p)}><form onSubmit={onSubmit}>{button}</form></RoleContext.Provider>);
    return screen.getByRole('button', { name: 'Save' });
};

describe('RoleButton', () => {
    it('is the button it was for a role that includes it, and outside a session', () => {
        fireEvent.click(show(['x:create'], <RoleButton needs="x:create" onClick={onClick}>Save</RoleButton>));
        expect(onClick).toHaveBeenCalledTimes(1);
        // As a button without a type in a form always does.
        expect(onSubmit).toHaveBeenCalledTimes(1);
        render(<RoleButton needs="x:create" onClick={onClick}>Alone</RoleButton>);
        fireEvent.click(screen.getByRole('button', { name: 'Alone' }));
        expect(onClick).toHaveBeenCalledTimes(2);
    });

    it('does nothing for one that does not, can be reached, and says what is missing', () => {
        const button = show(['x:read', 'x:create'], <RoleButton needs={['x:create', 'x:update']} onClick={onClick}>Save</RoleButton>);
        fireEvent.click(button);
        expect(onClick).not.toHaveBeenCalled();
        expect(onSubmit).not.toHaveBeenCalled();
        expect(button).not.toBeDisabled();
        expect(button).toHaveAttribute('aria-disabled', 'true');
        expect(button).toHaveAccessibleDescription('Your role does not include this. It needs the permission x:update.');
    });

    it('leaves the reason of a plan that holds it already', () => {
        const button = show([], <HeldControl reason="Not in your plan."><RoleButton needs="x:create" onClick={onClick}>Save</RoleButton></HeldControl>);
        fireEvent.click(button);
        expect(onClick).not.toHaveBeenCalled();
        expect(button).toHaveAccessibleDescription('Not in your plan.');
    });
});
