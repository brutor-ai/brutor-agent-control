/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Settings → Tenant: the maximum price per call. Lowering it saves at once;
 * raising it asks for a confirmation first and sends it; a value above the
 * installation's ceiling, empty or with more than six decimals is not sent;
 * a refusal of the Control Plane is shown as it came.
 */

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';

import { GatewayAPIError } from '../../../lib/gatewayApi/base';

const mockUpdate = vi.fn();

vi.mock('../../../hooks/useGateway', () => {
    const gatewayClient = { updateTenantPriceLimit: (...a: unknown[]): unknown => mockUpdate(...a) };
    return { useGateway: () => ({ gatewayClient }) };
});

import TenantPriceLimitPanel from '../TenantPriceLimitPanel';
import { compareUsd } from '../../../lib/priceLimit';

const TENANT = { id: 'default', max_price_per_call_usd: '1000', tool_price_ceiling_usd: '100000' };

function type(value: string) {
    fireEvent.change(screen.getByTestId('price-limit-input'), { target: { value } });
}

beforeEach(() => {
    vi.clearAllMocks();
    mockUpdate.mockImplementation((usd: string) => Promise.resolve(usd));
});

describe('TenantPriceLimitPanel', () => {
    it('shows the maximum and the ceiling', () => {
        render(<TenantPriceLimitPanel tenant={TENANT} />);
        expect(screen.getByTestId('price-limit-input')).toHaveValue('1000');
        expect(screen.getByTestId('price-limit-panel')).toHaveTextContent('at most $100000 on this installation');
        expect(screen.getByTestId('price-limit-save')).toBeDisabled();
    });

    it('lowers without a confirmation', async () => {
        const onSaved = vi.fn();
        render(<TenantPriceLimitPanel tenant={TENANT} onSaved={onSaved} />);
        type('50');
        fireEvent.click(screen.getByTestId('price-limit-save'));
        await waitFor(() => expect(mockUpdate).toHaveBeenCalledWith('50', false));
        expect(screen.queryByTestId('price-limit-confirm')).toBeNull();
        await waitFor(() => expect(onSaved).toHaveBeenCalledWith('50'));
    });

    it('raises only after the confirmation, and sends it', async () => {
        render(<TenantPriceLimitPanel tenant={TENANT} />);
        type('5000');
        fireEvent.click(screen.getByTestId('price-limit-save'));
        const confirm = screen.getByTestId('price-limit-confirm');
        expect(confirm).toHaveTextContent('from $1000 to $5000');
        expect(mockUpdate).not.toHaveBeenCalled();
        fireEvent.click(screen.getByTestId('price-limit-cancel'));
        expect(screen.queryByTestId('price-limit-confirm')).toBeNull();
        expect(mockUpdate).not.toHaveBeenCalled();
        fireEvent.click(screen.getByTestId('price-limit-save'));
        fireEvent.click(screen.getByTestId('price-limit-confirm-raise'));
        await waitFor(() => expect(mockUpdate).toHaveBeenCalledWith('5000', true));
    });

    it('sends nothing above the ceiling, empty, or with seven decimals', () => {
        render(<TenantPriceLimitPanel tenant={TENANT} />);
        type('100000.000001');
        expect(screen.getByTestId('price-limit-above-ceiling')).toBeInTheDocument();
        expect(screen.getByTestId('price-limit-save')).toBeDisabled();
        type('100000');
        expect(screen.getByTestId('price-limit-save')).toBeEnabled();
        type('');
        expect(screen.getByTestId('price-limit-invalid')).toBeInTheDocument();
        expect(screen.getByTestId('price-limit-save')).toBeDisabled();
        type('0.0000001');
        expect(screen.getByTestId('price-limit-save')).toBeDisabled();
        type('0');
        expect(screen.getByTestId('price-limit-save')).toBeEnabled();
    });

    it('shows the refusal of a lowering below a declared price', async () => {
        mockUpdate.mockRejectedValue(
            new GatewayAPIError('refused', 422, undefined, {
                detail: { code: 'price_limit_below_declared_prices', message: '1 price table(s) declare a price above 100 US dollars: lower or remove those prices first' },
            }),
        );
        render(<TenantPriceLimitPanel tenant={TENANT} />);
        type('100');
        fireEvent.click(screen.getByTestId('price-limit-save'));
        expect(await screen.findByTestId('price-limit-error')).toHaveTextContent('declare a price above 100 US dollars');
        expect(screen.getByTestId('price-limit-input')).toHaveValue('100');
    });

    it('compares decimal dollars exactly', () => {
        expect(compareUsd('1000.000001', '1000')).toBe(1);
        expect(compareUsd('0.1', '0.100000')).toBe(0);
        expect(compareUsd('99.999999', '100')).toBe(-1);
    });
});
