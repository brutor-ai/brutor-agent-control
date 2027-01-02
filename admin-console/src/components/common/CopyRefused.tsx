/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import React from 'react';

import type { Copying } from '../../hooks/useCopy';

/** Under something to copy (`useCopy`): the browser did not copy it, and what to do. `what` as in "Select the key". */
export const CopyRefused: React.FC<{ said: Copying['said']; what: string }> = ({ said, what }) => (
    said === 'refused' ? (
        <p role="alert" className="text-sm text-red-700">
            Not copied: your browser did not allow it. Select {what} and copy it by hand before you close this.
        </p>
    ) : null
);

export default CopyRefused;
