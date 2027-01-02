/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The one way a page holds back what the control plane would refuse.
 *
 * The control stays where it is, dimmed and without effect, and says why. It
 * is marked `aria-disabled` and not `disabled`: a disabled button takes no
 * focus, so nobody on a keyboard could learn the reason. The reason is the
 * description a screen reader reads with the control, and is shown beside it
 * on focus and under the pointer. Without a reason the control is passed
 * through untouched.
 */

import React, { cloneElement, useCallback, useId, useState } from 'react';

import { AnchoredPopover } from '../ui/AnchoredPopover';

/** One button. It must be the element itself, or pass every property on to it. */
export type HoldableControl = React.ReactElement<React.ComponentPropsWithoutRef<'button'>>;

const nothing = (event: React.SyntheticEvent): void => {
    event.preventDefault();
    event.stopPropagation();
};

const Held: React.FC<{ reason: string; children: HoldableControl }> = ({ reason, children }) => {
    const id = useId();
    const [anchor, setAnchor] = useState<{ current: HTMLElement | null }>({ current: null });
    const close = useCallback(() => setAnchor({ current: null }), []);
    const show = (event: React.SyntheticEvent<HTMLElement>): void => {
        setAnchor({ current: event.currentTarget });
    };
    return (
        <>
            {cloneElement(children, {
                disabled: false,
                'aria-disabled': true,
                'aria-describedby': id,
                className: `${children.props.className ?? ''} opacity-50 cursor-not-allowed`,
                onClick: nothing,
                onFocus: show,
                onBlur: close,
                onMouseEnter: show,
                onMouseLeave: close,
            })}
            <span id={id} className="sr-only">{reason}</span>
            <AnchoredPopover anchorRef={anchor} open={anchor.current !== null} onClose={close} testId="held-by-plan">
                <span aria-hidden="true" className="block text-xs text-secondary">{reason}</span>
            </AnchoredPopover>
        </>
    );
};

interface HeldControlProps {
    /** Why the control is held; null where it is not. */
    reason: string | null;
    children: HoldableControl;
}

export const HeldControl: React.FC<HeldControlProps> = ({ reason, children }) => (
    reason === null ? children : <Held reason={reason}>{children}</Held>
);

interface HeldFieldsProps {
    held: boolean;
    /** The classes of the box the fields are in; none where they are in no box of their own. */
    className?: string;
    children: React.ReactNode;
}

/**
 * The fields of a form whose Save is in `HeldControl`: shown, and not to be
 * filled in while they are held. The Save stays outside, so that it can be
 * reached and says why.
 */
export const HeldFields: React.FC<HeldFieldsProps> = ({ held, className, children }) => {
    if (held) return <fieldset disabled className={className === undefined ? 'contents' : `min-w-0 ${className}`}>{children}</fieldset>;
    return className === undefined ? children : <div className={className}>{children}</div>;
};
