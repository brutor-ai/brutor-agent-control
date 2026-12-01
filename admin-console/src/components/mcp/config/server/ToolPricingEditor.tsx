/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The Pricing tab of an MCP server: the declared price of each tool call,
 * resource read and prompt get.
 *
 * One row per item the server's capability discovery found (tools;
 * resources and resource templates, as URI patterns; prompts), and the
 * items the stored table names that discovery has not found. Each part has
 * a default; each row takes the default, is unpriced, free or priced, and a
 * free or priced row may be charged only on success. The table the rows
 * declare goes to the form with whether it can be sent (`onChange`); what
 * is wrong is shown at its row before a save, and the Control Plane's
 * refusal (`refusal`) at the row its field is in.
 *
 * The preview prices one call of an item under the table as edited, by the
 * Control Plane's resolver (the gateway's rule): for a resource read it
 * names the URI pattern that won.
 */

import React, { useMemo, useState } from 'react';
import { AlertTriangle, Calculator, Loader2, Plus } from 'lucide-react';

import { useGateway } from '../../../../hooks/useGateway.ts';
import {
    CHARGE_CURRENCY,
    PRICE_UNIT,
    TOOL_PRICING_INVALID,
    formatChargedUsd,
    pricingRefusalOf,
    type PricingRefusal,
    type ToolPricingTable,
} from '../../../../lib/declaredPrices';
import { errorMessage } from '../../../../lib/narrow';
import {
    buildToolTable,
    defaultChoiceLabel,
    discoveredItemsOf,
    hasProblems,
    newRow,
    rowOfField,
    toolTableModel,
    type PricePart,
    type PriceRow,
    type ToolTableModel,
} from '../../../../lib/priceTableModel';
import type { ToolPricePreview, ToolPriceQuery } from '../../../../lib/gatewayApi/mcpServers';
import {
    CurrencyField,
    DefaultPriceField,
    FieldProblem,
    PriceRowField,
    PriceSourceField,
} from '../../../common/pricing/PriceFields';

/** What the rows declare: the table (null prices nothing) and whether it can be sent. */
export interface ToolPricingChange {
    table: ToolPricingTable | null;
    valid: boolean;
}

/** What the Control Plane says the stored table names that discovery has not found. */
export interface UnknownPricedItems {
    tools: string[];
    prompts: string[];
    patterns: string[];
}

interface Props {
    /** The stored server's id; the preview needs one. */
    serverId?: string;
    /** The stored table, or none. */
    stored: ToolPricingTable | null | undefined;
    /** The server's discovered capabilities. */
    capabilities: unknown;
    unknown: UnknownPricedItems;
    /** The Control Plane's refusal of the last save, or none. */
    refusal: PricingRefusal | null;
    onChange: (change: ToolPricingChange) => void;
}

type PartKey = 'tools' | 'resources' | 'prompts';

interface PartSpec {
    key: PartKey;
    title: string;
    help: string;
    nameLabel: string;
    addLabel: string;
    defaultLabel: string;
    defaultField: string;
    unit: (typeof PRICE_UNIT)[keyof typeof PRICE_UNIT];
}

const PARTS: readonly PartSpec[] = [
    {
        key: 'tools', title: 'Tools', nameLabel: 'Tool name', addLabel: 'Add a tool', defaultLabel: 'Default per call',
        defaultField: 'default_per_call', unit: PRICE_UNIT.tool,
        help: 'A tools/call is priced by its tool’s entry (exact name), else by the default.',
    },
    {
        key: 'resources', title: 'Resources', nameLabel: 'URI pattern', addLabel: 'Add a URI pattern', defaultLabel: 'Default per read',
        defaultField: 'resources.default_per_read', unit: PRICE_UNIT.resource,
        help: 'A resources/read is priced by the pattern its URI matches: an exact URI first, then the URI template with the most literal characters ({var} matches one path segment, {+var} several). Else the default.',
    },
    {
        key: 'prompts', title: 'Prompts', nameLabel: 'Prompt name', addLabel: 'Add a prompt', defaultLabel: 'Default per get',
        defaultField: 'prompts.default_per_get', unit: PRICE_UNIT.prompt,
        help: 'A prompts/get is priced by its prompt’s entry, else by the default.',
    },
];

type PreviewState =
    | { state: 'idle' }
    | { state: 'asking' }
    | { state: 'answered'; answer: ToolPricePreview; kind: ToolPriceQuery['kind'] }
    | { state: 'failed'; message: string };

const ToolPricingEditor: React.FC<Props> = ({ serverId, stored, capabilities, unknown, refusal, onChange }) => {
    const { gatewayClient } = useGateway();
    const discovered = useMemo(() => discoveredItemsOf(capabilities), [capabilities]);
    const [model, setModel] = useState<ToolTableModel>(() => toolTableModel(stored, discovered));
    // A refusal of the preview, shown like the form's own.
    const [previewRefusal, setPreviewRefusal] = useState<PricingRefusal | null>(null);
    const [previewKind, setPreviewKind] = useState<ToolPriceQuery['kind']>('tool');
    const [previewItem, setPreviewItem] = useState('');
    const [preview, setPreview] = useState<PreviewState>({ state: 'idle' });

    const built = useMemo(() => buildToolTable(model), [model]);
    const valid = !hasProblems(built);

    // Every edit goes through here: the form hears of each one (and not of
    // the stored table the rows start from).
    const edit = (next: ToolTableModel) => {
        setModel(next);
        setPreviewRefusal(null);
        const nextBuilt = buildToolTable(next);
        onChange({ table: nextBuilt.table, valid: !hasProblems(nextBuilt) });
    };

    const shownRefusal = previewRefusal ?? refusal;
    const refusedRow = shownRefusal ? rowOfField(shownRefusal.field, built.rowPaths) : null;
    const refusedField = shownRefusal && refusedRow === null ? shownRefusal : null;

    const setPart = (key: PartKey, part: PricePart) => edit({ ...model, [key]: part });
    const setRow = (key: PartKey, next: PriceRow) =>
        setPart(key, { ...model[key], rows: model[key].rows.map((r) => (r.id === next.id ? next : r)) });
    const removeRow = (key: PartKey, id: string) =>
        setPart(key, { ...model[key], rows: model[key].rows.filter((r) => r.id !== id) });
    const addRow = (key: PartKey) => setPart(key, { ...model[key], rows: [...model[key].rows, newRow()] });

    const fieldProblem = (field: string): string | null =>
        built.fieldProblems[field] ?? (refusedField?.field === field ? refusedField.message : null);

    const askPreview = async () => {
        if (!serverId || !gatewayClient || previewItem.trim() === '') return;
        setPreview({ state: 'asking' });
        setPreviewRefusal(null);
        try {
            const answer = await gatewayClient.resolveToolPrice(serverId, {
                kind: previewKind,
                item: previewItem.trim(),
                table: built.table,
            });
            setPreview({ state: 'answered', answer, kind: previewKind });
        } catch (error) {
            const refused = pricingRefusalOf(error, TOOL_PRICING_INVALID);
            if (refused) setPreviewRefusal(refused);
            setPreview({ state: 'failed', message: refused?.message ?? errorMessage(error, 'The price could not be checked.') });
        }
    };

    const unknownNames = [...unknown.tools, ...unknown.prompts, ...unknown.patterns];

    return (
        <div className="space-y-6" data-testid="tool-pricing-editor">
            <div className="text-sm text-secondary space-y-1">
                <p>
                    What one call of this server costs. The gateway charges a priced call to its run when it is dispatched
                    (or, charged only on success, when the answer is not an error), adds it to the run{'’'}s cost and holds it to
                    the run{'’'}s cost ceiling. A refused call is never charged.
                </p>
                <p className="text-xs text-muted">
                    Free is a declared price of 0. Unpriced is no price: the call is counted as unpriced and charged nothing; an AI
                    System that requires declared prices refuses it.
                </p>
            </div>

            {refusedField && refusedField.field !== 'source' && refusedField.field !== 'currency' && !PARTS.some((p) => p.defaultField === refusedField.field) && (
                <div role="alert" data-testid="tool-pricing-refusal" className="text-sm text-red-700 bg-red-50 border border-red-200 rounded-md p-2">
                    {refusedField.message}
                </div>
            )}

            {unknownNames.length > 0 && (
                <div data-testid="tool-pricing-unknown" className="text-sm text-amber-800 bg-amber-50 border border-amber-200 rounded-md p-2 flex gap-2">
                    <AlertTriangle className="w-4 h-4 mt-0.5 flex-shrink-0" />
                    <div>
                        <div className="font-medium">The prices name items discovery has not found</div>
                        <div className="text-xs mt-0.5">
                            Kept, and charged if the server serves them.
                            {unknown.tools.length > 0 && <> Tools: <span className="font-mono">{unknown.tools.join(', ')}</span>.</>}
                            {unknown.prompts.length > 0 && <> Prompts: <span className="font-mono">{unknown.prompts.join(', ')}</span>.</>}
                            {unknown.patterns.length > 0 && <> URI patterns that match nothing discovered: <span className="font-mono">{unknown.patterns.join(', ')}</span>.</>}
                        </div>
                    </div>
                </div>
            )}

            <CurrencyField
                id="tool-pricing-currency"
                value={model.currency}
                onChange={(currency) => edit({ ...model, currency })}
                rate={stored?.declared?.rate ?? null}
                storedCurrency={stored?.declared?.currency ?? stored?.currency}
                problem={built.fieldProblems.currency ?? (refusedField?.field === 'currency' ? refusedField.message : null)}
                refusal={refusedField}
            />

            {PARTS.map((spec) => {
                const part = model[spec.key];
                const defaultLabel = defaultChoiceLabel(part.defaultAmount, model.currency);
                return (
                    <section key={spec.key} className="space-y-2" data-testid={`tool-pricing-${spec.key}`}>
                        <h4 className="text-md font-medium text-default border-b pb-1">{spec.title}</h4>
                        <p className="text-xs text-muted">{spec.help}</p>
                        <DefaultPriceField
                            id={`tool-pricing-${spec.key}-default`}
                            label={spec.defaultLabel}
                            value={part.defaultAmount}
                            onChange={(text) => setPart(spec.key, { ...part, defaultAmount: text })}
                            currency={model.currency}
                            unit={spec.unit}
                            problem={fieldProblem(spec.defaultField)}
                        />
                        {part.rows.length === 0 ? (
                            <p className="text-xs text-muted">Nothing discovered.</p>
                        ) : (
                            <div>
                                {part.rows.map((row) => (
                                    <PriceRowField
                                        key={row.id}
                                        row={row}
                                        nameLabel={spec.nameLabel}
                                        defaultLabel={defaultLabel}
                                        currency={model.currency}
                                        unit={spec.unit}
                                        problem={built.rowProblems[row.id] ?? (refusedRow === row.id ? shownRefusal?.message : null)}
                                        onChange={(next) => setRow(spec.key, next)}
                                        onRemove={row.discovered ? undefined : () => removeRow(spec.key, row.id)}
                                    />
                                ))}
                            </div>
                        )}
                        <button
                            type="button"
                            onClick={() => addRow(spec.key)}
                            className="flex items-center gap-1 text-xs text-primary-600 hover:text-primary-700"
                        >
                            <Plus className="w-3.5 h-3.5" />
                            {spec.addLabel}
                        </button>
                    </section>
                );
            })}

            <PriceSourceField
                id="tool-pricing-source"
                value={model.source}
                onChange={(source) => edit({ ...model, source })}
                problem={fieldProblem('source')}
            />

            <section className="space-y-2 border-t pt-4" aria-label="Check a price">
                <h4 className="text-md font-medium text-default flex items-center gap-2">
                    <Calculator className="w-4 h-4" /> Check a price
                </h4>
                <p className="text-xs text-muted">
                    What one call is charged under the prices above, saved or not, by the gateway{'’'}s rule. For a resource, type a
                    URI: the pattern that prices it is named.
                </p>
                <div className="flex flex-wrap items-center gap-2">
                    <select
                        aria-label="What to price"
                        value={previewKind}
                        onChange={(e) => setPreviewKind(e.target.value as ToolPriceQuery['kind'])}
                        className="px-2.5 py-1.5 text-sm bg-surface border border-default rounded-lg"
                    >
                        <option value="tool">Tool call</option>
                        <option value="resource">Resource read (URI)</option>
                        <option value="prompt">Prompt get</option>
                    </select>
                    <input
                        type="text"
                        aria-label="Item to price"
                        value={previewItem}
                        onChange={(e) => setPreviewItem(e.target.value)}
                        placeholder={previewKind === 'resource' ? 'bureau://reports/7' : previewKind === 'tool' ? 'tool name' : 'prompt name'}
                        className="flex-1 min-w-[12rem] px-2.5 py-1.5 text-sm bg-surface border border-default rounded-lg font-mono"
                    />
                    <button
                        type="button"
                        onClick={() => void askPreview()}
                        disabled={!serverId || !valid || previewItem.trim() === '' || preview.state === 'asking'}
                        className="flex items-center gap-1 px-3 py-1.5 text-sm rounded-lg bg-primary-500 text-white hover:bg-primary-600 disabled:bg-surface-inset disabled:text-muted"
                    >
                        {preview.state === 'asking' && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                        Check price
                    </button>
                </div>
                {!serverId && (
                    <p className="text-xs text-muted" data-testid="tool-pricing-preview-unsaved">
                        Create the server first: a price is checked against a stored server.
                    </p>
                )}
                {preview.state === 'answered' && (
                    <div data-testid="tool-pricing-preview" className="text-sm text-default bg-surface-alt border border-default rounded-md p-2">
                        {preview.answer.priced ? (
                            <>
                                {preview.answer.micros === 0
                                    ? 'Declared free'
                                    : `Charged ${formatChargedUsd(Number(preview.answer.amount))} per ${PRICE_UNIT[preview.kind]}`}
                                {preview.answer.chargeOn === 'success' ? ', only on success' : ', on dispatch'}
                                {model.currency !== CHARGE_CURRENCY && ` (the US dollar amount of the ${model.currency} price at the tenant\u2019s exchange rate)`}
                                {preview.answer.matchedPattern && (
                                    <>
                                        {' '}by the pattern <span className="font-mono">{preview.answer.matchedPattern}</span>
                                    </>
                                )}
                                .
                            </>
                        ) : (
                            'Unpriced: the call is counted as unpriced and charged nothing.'
                        )}
                    </div>
                )}
                {preview.state === 'failed' && !previewRefusal && <FieldProblem problem={preview.message} />}
            </section>
        </div>
    );
};

export default ToolPricingEditor;
