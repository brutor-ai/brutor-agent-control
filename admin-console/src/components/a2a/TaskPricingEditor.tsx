/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Task pricing tab of an agent card: the declared price of one A2A task
 * created at the agent. A default per task, and a row per skill the card
 * publishes (each taking the default, unpriced, free or a price, charged on
 * dispatch or only when the task does not fail). A task is charged once, on
 * the request that creates it; the skill is the one the request names, or
 * the card's only skill. The price is the operator's term: it is not part of
 * the card the agent publishes nor of its signature.
 *
 * Controlled: the dialog holds the rows (`model`), so they survive a look
 * at another tab.
 */

import React from 'react';
import { AlertTriangle, Plus } from 'lucide-react';

import { PRICE_UNIT, type DeclaredRate, type PricingRefusal, type TaskPricingTable } from '../../lib/declaredPrices';
import { defaultChoiceLabel, newRow, rowOfField, type BuiltTable, type TaskTableModel } from '../../lib/priceTableModel';
import { CurrencyField, DefaultPriceField, FieldProblem, PriceRowField, PriceSourceField } from '../common/pricing/PriceFields';

interface Props {
    model: TaskTableModel;
    built: BuiltTable<TaskPricingTable>;
    onModelChange: (model: TaskTableModel) => void;
    /** Skill ids the stored table names that the card does not publish (the Control Plane's). */
    unknownSkills: readonly string[];
    refusal: PricingRefusal | null;
    /** What the stored table was declared as, for the currency note. */
    storedRate?: DeclaredRate | null;
    storedCurrency?: string;
}

export const TaskPricingEditor: React.FC<Props> = ({
    model, built, onModelChange, unknownSkills, refusal, storedRate, storedCurrency,
}) => {
    const refusedRow = refusal ? rowOfField(refusal.field, built.rowPaths) : null;
    const refusedAt = (field: string): string | null => (refusal && refusedRow === null && refusal.field === field ? refusal.message : null);
    const otherRefusal = refusal && refusedRow === null && !['default_per_task', 'source', 'currency'].includes(refusal.field) ? refusal : null;
    const part = model.skills;
    const setPart = (next: typeof part) => onModelChange({ ...model, skills: next });

    return (
        <div className="space-y-4" data-testid="task-pricing-editor">
            <p className="text-sm text-secondary">
                What one A2A task created at this agent costs. The gateway charges a task once, on the request that creates it (a
                later message on the task, a status read or a cancel is never charged), to the run that sent it, and holds it to that
                run{'’'}s cost ceiling. The skill priced is the one the request names, or the card{'’'}s only skill. The price is
                yours: it is not published on the card nor part of its signature.
            </p>
            {otherRefusal && <FieldProblem problem={otherRefusal.message} testId="task-pricing-refusal" />}
            {unknownSkills.length > 0 && (
                <div data-testid="task-pricing-unknown" className="text-sm text-amber-800 bg-amber-50 border border-amber-200 rounded-md p-2 flex gap-2">
                    <AlertTriangle className="w-4 h-4 mt-0.5 flex-shrink-0" />
                    <span>
                        The prices name skills the card does not publish: <span className="font-mono">{unknownSkills.join(', ')}</span>. Kept,
                        and charged if the card publishes them again.
                    </span>
                </div>
            )}
            <CurrencyField
                id="task-pricing-currency"
                value={model.currency}
                onChange={(currency) => onModelChange({ ...model, currency })}
                rate={storedRate ?? null}
                storedCurrency={storedCurrency}
                problem={built.fieldProblems.currency ?? refusedAt('currency')}
                refusal={refusal}
            />
            <DefaultPriceField
                id="task-pricing-default"
                label="Default per task"
                value={part.defaultAmount}
                onChange={(text) => setPart({ ...part, defaultAmount: text })}
                currency={model.currency}
                unit={PRICE_UNIT.a2a_task}
                problem={built.fieldProblems.default_per_task ?? refusedAt('default_per_task')}
            />
            <section>
                <h4 className="text-sm font-medium text-default border-b pb-1 mb-1">Per card skill</h4>
                {part.rows.length === 0 ? (
                    <p className="text-xs text-muted">The card publishes no skills: a task is priced by the default.</p>
                ) : (
                    part.rows.map((row) => (
                        <PriceRowField
                            key={row.id}
                            row={row}
                            nameLabel="Skill id"
                            defaultLabel={defaultChoiceLabel(part.defaultAmount, model.currency)}
                            currency={model.currency}
                            unit={PRICE_UNIT.a2a_task}
                            problem={built.rowProblems[row.id] ?? (refusedRow === row.id ? refusal?.message : null)}
                            onChange={(next) => setPart({ ...part, rows: part.rows.map((r) => (r.id === next.id ? next : r)) })}
                            onRemove={row.discovered ? undefined : () => setPart({ ...part, rows: part.rows.filter((r) => r.id !== row.id) })}
                        />
                    ))
                )}
                <button
                    type="button"
                    onClick={() => setPart({ ...part, rows: [...part.rows, newRow()] })}
                    className="mt-1 flex items-center gap-1 text-xs text-primary-600 hover:text-primary-700"
                >
                    <Plus className="w-3.5 h-3.5" /> Add a skill id
                </button>
            </section>
            <PriceSourceField
                id="task-pricing-source"
                value={model.source}
                onChange={(source) => onModelChange({ ...model, source })}
                problem={built.fieldProblems.source ?? refusedAt('source')}
            />
        </div>
    );
};

export default TaskPricingEditor;
