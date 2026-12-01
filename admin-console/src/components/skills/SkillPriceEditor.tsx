/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A skill's declared price per invocation: unpriced, free or a price,
 * charged on dispatch (every invocation that runs) or only on success, in
 * the currency it is declared in, with the operator's note on where it
 * comes from. One invocation is one run of the skill, whatever the number
 * of scripts it runs. The price belongs to the skill, not to a version.
 */

import React, { useMemo, useState } from 'react';

import { PRICE_UNIT, type PricingRefusal, type SkillPricingTable } from '../../lib/declaredPrices';
import { buildSkillPricing, hasProblems, skillPriceModel, type SkillPriceModel } from '../../lib/priceTableModel';
import { CurrencyField, FieldProblem, PriceSourceField, UsdBeside } from '../common/pricing/PriceFields';

/** What the editor declares: the price (null is unpriced) and whether it can be sent. */
export interface SkillPriceChange {
    table: SkillPricingTable | null;
    valid: boolean;
}

interface Props {
    stored: SkillPricingTable | null | undefined;
    refusal: PricingRefusal | null;
    onChange: (change: SkillPriceChange) => void;
}

const INPUT = 'px-2.5 py-1.5 text-sm bg-surface border border-default rounded-lg focus:outline-none focus:ring-2 focus:ring-primary-500';

const SkillPriceEditor: React.FC<Props> = ({ stored, refusal, onChange }) => {
    const [model, setModel] = useState<SkillPriceModel>(() => skillPriceModel(stored));
    const built = useMemo(() => buildSkillPricing(model), [model]);

    // Every edit goes through here: the form hears of each one.
    const edit = (change: Partial<SkillPriceModel>) => {
        const next = { ...model, ...change };
        setModel(next);
        const nextBuilt = buildSkillPricing(next);
        onChange({ table: nextBuilt.table, valid: !hasProblems(nextBuilt) });
    };

    const refusedAt = (field: string): string | null => (refusal && refusal.field === field ? refusal.message : null);
    const priced = model.choice !== 'unpriced';

    return (
        <div className="space-y-4" data-testid="skill-price-editor">
            <p className="text-sm text-secondary">
                What one invocation of this skill costs. The gateway charges a priced invocation to its run when the skill runs (or,
                charged only on success, when it succeeds), adds it to the run{'’'}s cost and holds it to the run{'’'}s cost
                ceiling. Unpriced: invocations are counted as unpriced and charged nothing; an AI System that requires declared
                prices refuses them. The price can be changed on a published skill.
            </p>
            {refusal && !['per_invocation', 'currency', 'source', 'charge_on'].includes(refusal.field) && <FieldProblem problem={refusal.message} />}
            <CurrencyField
                id="skill-price-currency"
                value={model.currency}
                onChange={(currency) => edit({ currency })}
                rate={stored?.declared?.rate ?? null}
                storedCurrency={stored?.declared?.currency ?? stored?.currency}
                problem={refusedAt('currency')}
                refusal={refusal}
            />
            <div>
                <label htmlFor="skill-price-choice" className="block text-xs font-medium text-secondary mb-1">
                    Price per invocation
                </label>
                <div className="flex flex-wrap items-center gap-2">
                    <select
                        id="skill-price-choice"
                        value={model.choice}
                        onChange={(e) => edit({ choice: e.target.value as SkillPriceModel['choice'] })}
                        className={INPUT}
                    >
                        <option value="unpriced">Unpriced</option>
                        <option value="free">Free</option>
                        <option value="price">Price</option>
                    </select>
                    {model.choice === 'price' && (
                        <span className="flex items-center gap-1">
                            <input
                                type="text"
                                inputMode="decimal"
                                aria-label="Amount per invocation"
                                value={model.amount}
                                onChange={(e) => edit({ amount: e.target.value })}
                                placeholder="0.00"
                                className={`${INPUT} w-28 font-mono`}
                            />
                            <span className="text-xs text-muted">
                                {model.currency} / {PRICE_UNIT.skill}
                            </span>
                            <UsdBeside amount={model.amount} currency={model.currency} testId="skill-price-usd" />
                        </span>
                    )}
                    <label className={`flex items-center gap-1 text-xs ${priced ? 'text-secondary' : 'text-muted'}`}>
                        <input
                            type="checkbox"
                            checked={priced && model.onSuccess}
                            disabled={!priced}
                            onChange={(e) => edit({ onSuccess: e.target.checked })}
                        />
                        Charge only on success
                    </label>
                </div>
                <FieldProblem problem={built.fieldProblems.per_invocation ?? refusedAt('per_invocation') ?? refusedAt('charge_on')} />
            </div>
            <PriceSourceField
                id="skill-price-source"
                value={model.source}
                onChange={(source) => edit({ source })}
                problem={built.fieldProblems.source ?? refusedAt('source')}
            />
        </div>
    );
};

export default SkillPriceEditor;
