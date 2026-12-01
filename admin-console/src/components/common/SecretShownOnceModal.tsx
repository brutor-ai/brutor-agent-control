/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A secret the Control Plane answers once (a new API key, a rotated key, an
 * integration credential's shared secret), shown once with a copy button.
 *
 * The secret lives only in the state of the screen that received it and in
 * this dialog's text: it is never written to browser storage, a URL, a log
 * or an error report. Closing the dialog is the end of it; the screen drops
 * its copy in `onClose`. One implementation for every secret the console
 * shows (`SecretShownOnce` is the body, for a dialog that has its own frame).
 */

import React, { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Check, CheckCircle, Copy, X } from 'lucide-react';

import { runUserAction } from '../../lib/asyncSafe';

interface SecretProps {
    /** The secret. */
    secret: string;
    /** What it is, above it: "Your API key". */
    label: string;
    /** What to do with it, in the warning (defaults to copy it and store it securely). */
    warning?: React.ReactNode;
    /** The test id of the secret's text. */
    testId?: string;
}

/** The warning, the secret and its copy button. */
export const SecretShownOnce: React.FC<SecretProps> = ({ secret, label, warning, testId = 'secret-shown-once' }) => {
    const [copied, setCopied] = useState(false);
    const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
    useEffect(() => () => {
        if (timer.current) clearTimeout(timer.current);
    }, []);
    const copy = () => {
        runUserAction(navigator.clipboard.writeText(secret), 'copy secret');
        setCopied(true);
        if (timer.current) clearTimeout(timer.current);
        timer.current = setTimeout(() => setCopied(false), 2000);
    };
    return (
        <div className="space-y-4">
            <div className="flex items-start space-x-3 p-4 bg-surface-alt border border-default rounded-lg" role="alert">
                <AlertTriangle className="w-5 h-5 text-amber-600 flex-shrink-0 mt-0.5" />
                <div>
                    <p className="text-sm font-medium text-amber-900">Save it now</p>
                    <p className="text-sm text-amber-700 mt-1">
                        {warning ?? 'This is the only time it is shown. Copy it and store it securely: it cannot be shown again.'}
                    </p>
                </div>
            </div>
            <div>
                <p className="block text-sm font-medium text-secondary mb-2">{label}</p>
                <div className="flex items-center space-x-2">
                    <div className="flex-1 px-4 py-3 bg-surface-alt border border-strong rounded-lg min-h-0 min-w-0">
                        <code className="text-sm text-default font-mono break-all" data-testid={testId}>
                            {secret}
                        </code>
                    </div>
                    <button
                        type="button"
                        onClick={copy}
                        className="px-4 py-3 bg-green-600 text-white rounded-lg hover:bg-green-700 transition-colors flex items-center space-x-2 flex-shrink-0"
                    >
                        {copied ? <Check className="w-4 h-4" /> : <Copy className="w-4 h-4" />}
                        <span className="text-sm font-medium">{copied ? 'Copied' : 'Copy'}</span>
                    </button>
                </div>
            </div>
        </div>
    );
};

interface ModalProps extends SecretProps {
    /** The dialog's title: "API key created". */
    title: string;
    /** Under the title: the name of what was created. */
    subtitle?: string;
    /** What else to say: the key's prefix, the credential's expiry, how to send it. */
    children?: React.ReactNode;
    /** Close the dialog; the caller drops the secret. */
    onClose: () => void;
}

const SecretShownOnceModal: React.FC<ModalProps> = ({ title, subtitle, children, onClose, ...secret }) => (
    <div className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-[60]" role="dialog" aria-modal="true" aria-label={title}>
        <div className="bg-surface rounded-lg shadow-xl max-w-2xl w-full mx-4">
            <div className="flex items-start justify-between p-6 border-b border-default">
                <div className="flex items-start space-x-3">
                    <div className="flex-shrink-0 w-10 h-10 bg-surface-alt rounded-lg flex items-center justify-center">
                        <CheckCircle className="w-6 h-6 text-green-600" />
                    </div>
                    <div>
                        <h3 className="text-lg font-semibold text-default">{title}</h3>
                        {subtitle && <p className="text-sm text-secondary mt-1">{subtitle}</p>}
                    </div>
                </div>
                <button type="button" onClick={onClose} className="text-muted hover:text-secondary transition-colors" aria-label="Close">
                    <X className="w-5 h-5" />
                </button>
            </div>
            <div className="p-6 space-y-4">
                <SecretShownOnce {...secret} />
                {children && <div className="pt-4 border-t border-default">{children}</div>}
            </div>
            <div className="flex items-center justify-end space-x-3 px-6 py-4 bg-surface-alt border-t border-default rounded-b-lg">
                <button type="button" onClick={onClose} className="px-4 py-2 bg-green-600 text-white rounded-lg hover:bg-green-700 transition-colors font-medium">
                    Done
                </button>
            </div>
        </div>
    </div>
);

export default SecretShownOnceModal;
