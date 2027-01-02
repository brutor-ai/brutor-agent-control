/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * What a page says to somebody whose role does not include it: the menu does
 * not offer it, so they came by an address or a link. Nothing of the page is
 * mounted, so nothing is asked that would be refused.
 */

import React from 'react';
import { Lock } from 'lucide-react';

interface NotInYourRoleProps {
    /** As the menu calls the page. */
    page: string;
    /** The person's role, where the session names one. */
    role?: string | null;
    /** The first page the role includes. Absent where that is this one. */
    onLeave?: () => void;
}

export const NotInYourRole: React.FC<NotInYourRoleProps> = ({ page, role, onLeave }) => (
    <div className="flex justify-center p-4 sm:p-12">
        <section aria-labelledby="not-in-your-role" className="max-w-lg w-full space-y-4 p-6 sm:p-8 rounded-xl border border-default bg-surface text-center">
            <Lock className="w-8 h-8 mx-auto text-muted" aria-hidden="true" />
            <h1 id="not-in-your-role" className="text-xl font-bold text-default">Your role does not include this page</h1>
            <p className="text-sm text-secondary">
                {role ? <>The role <strong className="text-default">{role}</strong></> : 'Your role'} does not open{' '}
                <strong className="text-default">{page}</strong>.
            </p>
            <p className="text-sm text-secondary">
                If you need this page, ask an administrator of your company. They can give you another role under Users, Admin Users &amp; Roles.
            </p>
            {onLeave && (
                <button type="button" onClick={onLeave} className="py-2 px-4 bg-primary-500 hover:bg-primary-600 text-white rounded-md transition-colors">
                    Go to your first page
                </button>
            )}
        </section>
    </div>
);
