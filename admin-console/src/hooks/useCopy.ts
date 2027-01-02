/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import toast from 'react-hot-toast';

import { errorKind } from '../lib/narrow';

/** Puts a text on the clipboard. False where the browser does not allow it, or has none (a page without https). */
export async function copyText(text: string): Promise<boolean> {
    try {
        await navigator.clipboard.writeText(text);
        return true;
    } catch (error) {
        console.error('Not copied:', errorKind(error));
        return false;
    }
}

const SHOWN_MS = 2000;

export interface Copying {
    /** `copied` for two seconds after it was copied; `refused` until it is. */
    said: 'copied' | 'refused' | null;
    copy: (text: string) => void;
}

/**
 * The state of a copy button: it says "Copied" when the text is on the
 * clipboard, never because the button was pressed. Beside something that is
 * shown only once `CopyRefused` says what to do instead.
 */
export function useCopy(): Copying {
    const [said, setSaid] = useState<Copying['said']>(null);
    const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
    const there = useRef(true);
    useEffect(() => {
        there.current = true;
        return () => {
            there.current = false;
            if (timer.current) clearTimeout(timer.current);
        };
    }, []);
    const copy = useCallback((text: string): void => {
        void copyText(text).then((copied) => {
            if (!there.current) return;
            if (timer.current) clearTimeout(timer.current);
            setSaid(copied ? 'copied' : 'refused');
            if (copied) timer.current = setTimeout(() => setSaid(null), SHOWN_MS);
            else toast.error('Not copied: your browser did not allow it.');
        });
    }, []);
    return { said, copy };
}
