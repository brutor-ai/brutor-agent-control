/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings → Tenant: the maximum price per call.
 *
 * The highest price one call, read, get, invocation or task may declare, in
 * US dollars after conversion. A price table with a price above it is refused
 * when it is saved, and a call priced above it is refused by the gateway.
 * Every tenant starts at 1000 US dollars; it goes from 0 to the
 * installation's ceiling (BRUTOR_TOOL_PRICE_CEILING_USD). Raising it asks for
 * a confirmation first; lowering it below a price a table already declares is
 * refused by the Control Plane, which names the tables. Every change is in the
 * admin audit log.
 */

import React, { useState } from 'react';
import { AlertTriangle, Loader2 } from 'lucide-react';

import { useGateway } from '../../hooks/useGateway';
import { asyncHandler } from '../../lib/asyncSafe';
import { getString } from '../../lib/narrow';
import { refusalMessage } from '../../lib/serverRefusal';
import { USD_AMOUNT, compareUsd } from '../../lib/priceLimit';
import { RoleButton } from '../common/RoleButton';

interface Props {
    /** The tenant record as the Control Plane answered it. */
    tenant: unknown;
    /** The maximum the tenant now holds, after it was changed. */
    onSaved?: (usd: string) => void;
}

const TenantPriceLimitPanel: React.FC<Props> = ({ tenant, onSaved }) => {
    const { gatewayClient } = useGateway();
    const [stored, setStored] = useState(getString(tenant, 'max_price_per_call_usd') ?? '1000');
    const ceiling = getString(tenant, 'tool_price_ceiling_usd') ?? '100000';
    const [value, setValue] = useState(stored);
    const [confirming, setConfirming] = useState(false);
    const [saving, setSaving] = useState(false);
    const [error, setError] = useState<string | null>(null);

    const typed = value.trim();
    const shaped = USD_AMOUNT.test(typed);
    const aboveCeiling = shaped && compareUsd(typed, ceiling) > 0;
    const valid = shaped && !aboveCeiling;
    const changed = valid && compareUsd(typed, stored) !== 0;
    const raising = valid && compareUsd(typed, stored) > 0;

    const save = async (confirmRaise: boolean) => {
        setSaving(true);
        setError(null);
        try {
            const saved = (await gatewayClient.updateTenantPriceLimit(typed, confirmRaise)) ?? typed;
            setStored(saved);
            setValue(saved);
            setConfirming(false);
            onSaved?.(saved);
        } catch (err) {
            setError(refusalMessage(err, 'The maximum price per call was not saved'));
        } finally {
            setSaving(false);
        }
    };

    return (
        <div className="pt-4 border-t border-default space-y-2" data-testid="price-limit-panel">
            <label htmlFor="tenant-price-limit" className="block text-sm font-medium text-secondary">
                Maximum price per call
            </label>
            <div className="flex items-center gap-2">
                <span className="text-sm text-secondary">$</span>
                <input
                    id="tenant-price-limit"
                    data-testid="price-limit-input"
                    inputMode="decimal"
                    value={value}
                    onChange={(e) => {
                        setValue(e.target.value);
                        setConfirming(false);
                        setError(null);
                    }}
                    className="w-40 px-3 py-2 text-sm border border-strong rounded focus:ring-2 focus:ring-primary-500 focus:border-primary-500"
                />
                <span className="text-sm text-secondary">US dollars, at most ${ceiling} on this installation</span>
                <RoleButton needs="gateway:config:update"
                    type="button"
                    data-testid="price-limit-save"
                    disabled={!changed || saving}
                    onClick={asyncHandler(async () => {
                        if (raising) {
                            setConfirming(true);
                            return;
                        }
                        await save(false);
                    }, 'save the maximum price per call')}
                    className="px-3 py-2 text-sm rounded bg-primary text-on-primary disabled:opacity-50"
                >
                    {saving ? <Loader2 className="w-4 h-4 animate-spin" /> : 'Save'}
                </RoleButton>
            </div>
            {!shaped && typed !== '' && (
                <p className="text-xs text-red-600" data-testid="price-limit-invalid">
                    A number of US dollars, with at most six decimal places.
                </p>
            )}
            {typed === '' && (
                <p className="text-xs text-red-600" data-testid="price-limit-invalid">
                    The maximum is never empty: 0 allows only free prices.
                </p>
            )}
            {aboveCeiling && (
                <p className="text-xs text-red-600" data-testid="price-limit-above-ceiling">
                    Above this installation&apos;s ceiling of ${ceiling} (BRUTOR_TOOL_PRICE_CEILING_USD).
                </p>
            )}
            {confirming && (
                <div className="rounded border border-amber-300 bg-amber-50 p-3 space-y-2" role="alertdialog" data-testid="price-limit-confirm">
                    <p className="text-sm text-default flex items-start gap-2">
                        <AlertTriangle className="w-4 h-4 text-amber-600 mt-0.5" />
                        Raise the maximum price per call from ${stored} to ${typed}? Every price table of this
                        tenant may then declare prices up to ${typed}, and calls at those prices are charged to
                        budgets and run ceilings. The change is recorded in the admin audit log.
                    </p>
                    <div className="flex gap-2">
                        <button
                            type="button"
                            data-testid="price-limit-confirm-raise"
                            disabled={saving}
                            onClick={asyncHandler(() => save(true), 'raise the maximum price per call')}
                            className="px-3 py-1.5 text-sm rounded bg-amber-600 text-white"
                        >
                            Raise to ${typed}
                        </button>
                        <button
                            type="button"
                            data-testid="price-limit-cancel"
                            onClick={() => setConfirming(false)}
                            className="px-3 py-1.5 text-sm rounded border border-strong"
                        >
                            Cancel
                        </button>
                    </div>
                </div>
            )}
            {error && (
                <p className="text-xs text-red-600" role="alert" data-testid="price-limit-error">
                    {error}
                </p>
            )}
            <p className="text-xs text-secondary">
                The highest price an MCP tool, resource or prompt, a skill or an agent task may declare, after
                conversion to US dollars. A price table above it is refused when it is saved, and a call priced
                above it is refused. Lowering it below a price a table already declares is refused; lower that
                price first.
            </p>
        </div>
    );
};

export default TenantPriceLimitPanel;
