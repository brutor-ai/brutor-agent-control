/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * An agent identity's credential binding, chosen beside the compact
 * trade-off of the four values. Mutual TLS is offered only where the agent
 * can present a certificate (a SPIFFE issuer with a trust bundle, no pinned
 * claims); otherwise the option is disabled and the reason is said under it.
 * The Control Plane judges again when the identity is saved.
 */

import React from 'react';

import { BINDING_LABELS, CREDENTIAL_BINDINGS, isCredentialBinding, type CredentialBinding } from '../../lib/credentialBinding';
import { BindingTradeOffs } from '../identity/IdentityTradeOffs';

interface Props {
    value: CredentialBinding;
    onChange: (value: CredentialBinding) => void;
    /** Why mutual TLS cannot be chosen, or null when it can. */
    mtlsUnavailable: string | null;
    className?: string;
}

const CredentialBindingField: React.FC<Props> = ({ value, onChange, mtlsUnavailable, className }) => (
    <div className="space-y-2 text-sm">
        <label htmlFor="agent-credential-binding" className="text-secondary">
            Credential binding
        </label>
        <select
            id="agent-credential-binding"
            value={value}
            onChange={(e) => {
                if (isCredentialBinding(e.target.value)) onChange(e.target.value);
            }}
            className={className}
        >
            {CREDENTIAL_BINDINGS.map((binding) => (
                // A stored mutual-TLS binding stays selectable, so a save of something else does not change it.
                <option key={binding} value={binding} disabled={binding === 'mtls' && mtlsUnavailable !== null && value !== 'mtls'}>
                    {BINDING_LABELS[binding]}
                </option>
            ))}
        </select>
        {mtlsUnavailable && (
            <p className="text-xs text-muted" data-testid="binding-mtls-unavailable">
                Mutual TLS only: not available. {mtlsUnavailable}
            </p>
        )}
        <p className="text-xs text-muted">
            A request in a form the binding does not admit is refused with 403 CREDENTIAL_BINDING_REQUIRED, at every lifecycle stage.
        </p>
        <BindingTradeOffs selected={value} />
    </div>
);

export default CredentialBindingField;
