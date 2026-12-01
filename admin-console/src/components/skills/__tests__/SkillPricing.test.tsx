/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * A skill's declared price per invocation: the price editor (unpriced, free
 * or a price; charged on dispatch or only on success; the currency it is
 * declared in; its source), the Control Plane's refusal at its field, and
 * the price in the skill list.
 */

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';

const gateway = vi.hoisted(() => ({ gatewayClient: { listPriceCurrencies: vi.fn().mockResolvedValue({ currencies: [{ code: 'USD', minor_unit: 2, max_decimals: 6 }, { code: 'EUR', minor_unit: 2, max_decimals: 6 }] }), listCurrencyRates: vi.fn().mockResolvedValue({ billing_currency: 'USD', in_use: {}, rates: [] }) } }));
vi.mock('../../../hooks/useGateway.ts', () => ({ useGateway: () => gateway }));

import SkillPriceEditor, { type SkillPriceChange } from '../SkillPriceEditor';
import { SkillPriceCell } from '../AgentSkillListItem';

const onChange = vi.fn<(change: SkillPriceChange) => void>();
const last = (): SkillPriceChange => onChange.mock.calls[onChange.mock.calls.length - 1][0];

afterEach(() => {
    cleanup();
    vi.clearAllMocks();
});

describe('the skill price editor', () => {
    it('starts unpriced for a skill with no price, and prices it', () => {
        render(<SkillPriceEditor stored={null} refusal={null} onChange={onChange} />);
        const choice = screen.getByLabelText<HTMLSelectElement>('Price per invocation');
        expect(choice.value).toBe('unpriced');
        fireEvent.change(choice, { target: { value: 'price' } });
        fireEvent.change(screen.getByLabelText('Amount per invocation'), { target: { value: '0.15' } });
        fireEvent.click(screen.getByLabelText('Charge only on success'));
        fireEvent.change(screen.getByLabelText('Source of these prices'), { target: { value: 'Sanctions API, $0.15 per lookup' } });
        expect(last()).toEqual({
            table: { currency: 'USD', per_invocation: 0.15, charge_on: 'success', source: 'Sanctions API, $0.15 per lookup' },
            valid: true,
        });
    });

    it('declares a skill free, and unpriced again sends null', () => {
        render(<SkillPriceEditor stored={{ currency: 'USD', per_invocation: 0.2 }} refusal={null} onChange={onChange} />);
        expect(screen.getByLabelText<HTMLInputElement>('Amount per invocation').value).toBe('0.2');
        fireEvent.change(screen.getByLabelText('Price per invocation'), { target: { value: 'free' } });
        expect(last().table).toEqual({ currency: 'USD', per_invocation: 0 });
        fireEvent.change(screen.getByLabelText('Price per invocation'), { target: { value: 'unpriced' } });
        expect(last()).toEqual({ table: null, valid: true });
    });

    it('is not valid with a price it cannot read', () => {
        render(<SkillPriceEditor stored={null} refusal={null} onChange={onChange} />);
        fireEvent.change(screen.getByLabelText('Price per invocation'), { target: { value: 'price' } });
        fireEvent.change(screen.getByLabelText('Amount per invocation'), { target: { value: '2000' } });
        expect(last().valid).toBe(false);
        expect(screen.getByRole('alert')).toHaveTextContent('from 0 to 1000');
    });

    it('shows the Control Plane\'s refusal at its field', () => {
        render(
            <SkillPriceEditor
                stored={{ currency: 'USD', per_invocation: 0.2 }}
                refusal={{ field: 'per_invocation', problem: 'too_precise', message: 'per_invocation has more than 6 decimals' }}
                onChange={onChange}
            />,
        );
        expect(screen.getByRole('alert')).toHaveTextContent('more than 6 decimals');
    });

    it('edits a price declared in another currency in it', () => {
        render(
            <SkillPriceEditor
                stored={{
                    currency: 'USD', per_invocation: 0.162345,
                    declared: { currency: 'EUR', rate: { id: 'r', usd_per_unit: '1.0823', effective_at: 't' }, per_invocation: '0.15' },
                }}
                refusal={null}
                onChange={onChange}
            />,
        );
        expect(screen.getByLabelText<HTMLSelectElement>('Currency').value).toBe('EUR');
        expect(screen.getByLabelText<HTMLInputElement>('Amount per invocation').value).toBe('0.15');
    });
});

describe('the price in the skill list', () => {
    it('reads the price, free, or unpriced', () => {
        const { rerender } = render(<SkillPriceCell pricing={{ currency: 'USD', per_invocation: 0.15 }} />);
        expect(screen.getByTestId('skill-price')).toHaveTextContent('$0.15 / invocation');
        rerender(<SkillPriceCell pricing={{ currency: 'USD', per_invocation: 0 }} />);
        expect(screen.getByTestId('skill-price')).toHaveTextContent('free');
        rerender(<SkillPriceCell pricing={null} />);
        expect(screen.getByTestId('skill-price')).toHaveTextContent('unpriced');
    });
});
