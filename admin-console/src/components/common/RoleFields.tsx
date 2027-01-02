/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React, { useId } from 'react';

import { useRoleReason, type Needs } from '../../app/role';

interface RoleFieldsProps {
    /** What the Control Plane asks for when one of the fields is changed. */
    needs: Needs;
    children: React.ReactNode;
}

/**
 * Fields that are saved as soon as they are changed (a switch, a choice, a
 * file): shown, and not to be changed by somebody whose role does not include
 * it. The reason is the description of the group, and shown under the pointer.
 */
export const RoleFields: React.FC<RoleFieldsProps> = ({ needs, children }) => {
    const id = useId();
    const reason = useRoleReason(needs);
    if (reason === null) return children;
    return (
        <fieldset disabled title={reason} aria-describedby={id} className="contents">
            {children}
            <span id={id} className="sr-only">{reason}</span>
        </fieldset>
    );
};

export default RoleFields;
