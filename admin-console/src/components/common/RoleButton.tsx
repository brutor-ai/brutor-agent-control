/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';

import { useRoleReason, type Needs } from '../../app/role';
import { HeldControl } from './HeldControl';

interface RoleButtonProps extends React.ComponentPropsWithoutRef<'button'> {
    /** What the Control Plane asks for when the button is used. */
    needs: Needs;
}

/**
 * A button that creates or changes something: held, with the reason, for
 * somebody whose role does not include it. One that is held already (by the
 * plan: `WritesFeature` around it) keeps that reason.
 */
export const RoleButton: React.FC<RoleButtonProps> = ({ needs, children, ...props }) => {
    const reason = useRoleReason(needs);
    return <HeldControl reason={props['aria-disabled'] ? null : reason}><button {...props}>{children}</button></HeldControl>;
};

export default RoleButton;
