/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A modal dialog an operator can use with the keyboard alone, as the trust
 * bundle and certificate denial actions need during an incident: labelled by
 * its title and described by its description, focus moved into it when it
 * opens (to `initialFocus`, else its first field or button) and kept there
 * (Tab and Shift+Tab wrap), Escape closes it unless an action is running,
 * and focus goes back to what opened it when it closes.
 */

import React, { useEffect, useId, useRef } from 'react';
import { X } from 'lucide-react';

const FOCUSABLE = 'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

interface AccessibleDialogProps {
    title: string;
    /** One line under the title; the dialog's accessible description. */
    description?: React.ReactNode;
    /** Called on Escape, the close button and Cancel. Not while `busy`. */
    onClose: () => void;
    /** An action is running: Escape and the close button do nothing. */
    busy?: boolean;
    /** Danger dialogs get a red title. */
    tone?: 'default' | 'danger';
    /** Width: `md` for confirmations, `lg` for forms, `xl` for panels. */
    size?: 'md' | 'lg' | 'xl';
    footer?: React.ReactNode;
    testId?: string;
    /** The element to focus first; else the first focusable one of the body. */
    initialFocus?: React.RefObject<HTMLElement | null>;
    children: React.ReactNode;
}

const WIDTHS = { md: 'max-w-lg', lg: 'max-w-2xl', xl: 'max-w-5xl' } as const;

const AccessibleDialog: React.FC<AccessibleDialogProps> = ({ title, description, onClose, busy = false, tone = 'default', size = 'md', footer, testId, initialFocus, children }) => {
    const id = useId();
    const titleId = `${id}-title`;
    const descriptionId = `${id}-description`;
    const panel = useRef<HTMLDivElement>(null);
    const body = useRef<HTMLDivElement>(null);
    // The latest close handler and busy flag, read by the key handler without re-binding it.
    const state = useRef({ onClose, busy });
    useEffect(() => {
        state.current = { onClose, busy };
    }, [onClose, busy]);

    useEffect(() => {
        const opener = document.activeElement instanceof HTMLElement ? document.activeElement : null;
        const first = initialFocus?.current ?? body.current?.querySelector<HTMLElement>(FOCUSABLE) ?? panel.current?.querySelector<HTMLElement>(FOCUSABLE);
        first?.focus();
        return () => {
            if (opener && document.contains(opener)) opener.focus();
        };
        // Once, when the dialog opens.
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, []);

    const onKeyDown = (event: React.KeyboardEvent<HTMLDivElement>) => {
        if (event.key === 'Escape') {
            event.stopPropagation();
            if (!state.current.busy) state.current.onClose();
            return;
        }
        if (event.key !== 'Tab' || !panel.current) return;
        const focusable = Array.from(panel.current.querySelectorAll<HTMLElement>(FOCUSABLE));
        if (focusable.length === 0) return;
        const firstEl = focusable[0];
        const lastEl = focusable[focusable.length - 1];
        const active = document.activeElement;
        if (event.shiftKey && (active === firstEl || !panel.current.contains(active))) {
            event.preventDefault();
            lastEl.focus();
        } else if (!event.shiftKey && (active === lastEl || !panel.current.contains(active))) {
            event.preventDefault();
            firstEl.focus();
        }
    };

    return (
        <div className="fixed inset-0 z-[60] flex items-center justify-center bg-black/50 p-4">
            <div
                ref={panel}
                role="dialog"
                aria-modal="true"
                aria-labelledby={titleId}
                aria-describedby={description ? descriptionId : undefined}
                data-testid={testId}
                onKeyDown={onKeyDown}
                className={`flex max-h-[90vh] w-full ${WIDTHS[size]} flex-col rounded-lg border border-default bg-surface shadow-xl`}
            >
                <div className="flex flex-shrink-0 items-start justify-between gap-3 border-b border-default px-5 py-4">
                    <div className="min-w-0">
                        <h2 id={titleId} className={`text-base font-semibold ${tone === 'danger' ? 'text-red-700 dark:text-red-300' : 'text-default'}`}>
                            {title}
                        </h2>
                        {description && (
                            <div id={descriptionId} className="mt-0.5 text-sm text-secondary">
                                {description}
                            </div>
                        )}
                    </div>
                    <button type="button" onClick={onClose} disabled={busy} aria-label="Close" className="rounded p-1 text-muted hover:bg-surface-alt disabled:opacity-50">
                        <X className="h-4 w-4" />
                    </button>
                </div>
                <div ref={body} className="scroll-region space-y-4 px-5 py-4">
                    {children}
                </div>
                {footer && <div className="flex flex-shrink-0 justify-end gap-2 border-t border-default px-5 py-3">{footer}</div>}
            </div>
        </div>
    );
};

export default AccessibleDialog;

/** The button classes of the dialogs' footers. */
export const BUTTON_SECONDARY = 'rounded-md border border-strong px-4 py-2 text-sm text-secondary hover:bg-surface-alt disabled:opacity-50';
export const BUTTON_PRIMARY = 'flex items-center gap-2 rounded-md bg-primary-600 px-4 py-2 text-sm font-medium text-white hover:bg-primary-700 disabled:cursor-not-allowed disabled:opacity-50';
export const BUTTON_DANGER = 'flex items-center gap-2 rounded-md bg-red-600 px-4 py-2 text-sm font-medium text-white hover:bg-red-700 disabled:cursor-not-allowed disabled:opacity-50';
export const FIELD = 'w-full rounded-md border border-strong bg-surface px-3 py-2 text-sm focus:outline-none focus:ring-2 focus:ring-primary-500 disabled:opacity-60';
