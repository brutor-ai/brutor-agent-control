/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * One line under an end-user picker (`useEndUserSearch`) when more users
 * match than it shows, so a user missing from the list reads as "narrow the
 * search", never as "no such user".
 */

import React from 'react';

const EndUserMatchesNote: React.FC<{ shown: number; total: number; className?: string }> = ({ shown, total, className = '' }) =>
    total > shown ? (
        <p className={`text-xs text-muted ${className}`} data-testid="end-user-matches-note">
            Showing {shown} of {total.toLocaleString()} matching end users. Type more of a name, username or email to
            narrow the list.
        </p>
    ) : null;

export default EndUserMatchesNote;
