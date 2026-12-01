/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * The capability viewer and declared prices: a badge per tool, resource,
 * resource template and prompt saying what one call is charged ("$0.40 /
 * call", "free", "unpriced"), in the currency the price was declared in
 * with the US dollar figure beside it, and "charged on success" where it is
 * so. A resource read is priced by the Control Plane's resolver (the URI
 * pattern rule); a template only where every read it produces has one price.
 */

import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

import CapabilityViewerDialog from '../CapabilityViewerDialog';
import type { ToolPricingTable } from '../../../../../lib/declaredPrices';

type Props = React.ComponentProps<typeof CapabilityViewerDialog>;

const capabilities: Props['capabilities'] = {
    tools: [{ name: 'screen_entity' }, { name: 'batch_screen' }, { name: 'status' }, { name: 'health_probe' }],
    resources: [{ name: 'Report 7', uri: 'bureau://reports/7' } as never],
    resource_templates: [{ name: 'Report', uriTemplate: 'bureau://reports/{report_id}' } as never],
    prompts: [{ name: 'summary' }, { name: 'other' }],
};

const TABLE: ToolPricingTable = {
    currency: 'USD',
    tools: { screen_entity: { per_call: 0.4 }, batch_screen: { per_call: 2.5, charge_on: 'success' }, status: { per_call: 0 } },
    resources: { uris: [{ pattern: 'bureau://reports/{report_id}', per_read: 0.05 }] },
    prompts: { names: { summary: { per_get: 0.02 } } },
};

const open = (props: Partial<Props>) =>
    render(<CapabilityViewerDialog isOpen onClose={vi.fn()} serverName="Bureau" serverId="srv-1" capabilities={capabilities} {...props} />);
const badge = (name: string) => screen.getByTestId(`price-badge-${name}`);

afterEach(cleanup);

describe('price badges', () => {
    it('price each tool: a price per call, free, unpriced, and charged on success', () => {
        open({ toolPricing: TABLE });
        expect(badge('screen_entity')).toHaveTextContent('$0.40 / call');
        expect(badge('batch_screen')).toHaveTextContent('$2.50 / call');
        expect(badge('batch_screen')).toHaveTextContent('on success');
        expect(badge('status')).toHaveTextContent('free');
        expect(badge('health_probe')).toHaveTextContent('unpriced');
    });

    it('price each prompt', () => {
        open({ toolPricing: TABLE });
        fireEvent.click(screen.getByText('Prompts'));
        expect(badge('summary')).toHaveTextContent('$0.02 / get');
        expect(badge('other')).toHaveTextContent('unpriced');
    });

    it('price a resource read by the Control Plane\'s resolver, and name the pattern', async () => {
        const resolvePrice = vi.fn().mockResolvedValue({ priced: true, micros: 50000, amount: '0.05', chargeOn: 'dispatch', matchedPattern: 'bureau://reports/{report_id}' });
        open({ toolPricing: TABLE, resolvePrice });
        fireEvent.click(screen.getByText('Resources'));
        await waitFor(() => expect(badge('bureau://reports/7')).toHaveTextContent('$0.05 / read'));
        expect(badge('bureau://reports/7')).toHaveAttribute('title', expect.stringContaining('bureau://reports/{report_id}'));
        expect(resolvePrice).toHaveBeenCalledWith({ kind: 'resource', item: 'bureau://reports/7' });
    });

    it('say a resource price could not be read, with what the Control Plane said', async () => {
        const resolvePrice = vi.fn().mockRejectedValue(new Error('Server srv-1 not found'));
        open({ toolPricing: TABLE, resolvePrice });
        fireEvent.click(screen.getByText('Resources'));
        await waitFor(() => expect(badge('bureau://reports/7')).toHaveTextContent('price not read'));
        expect(badge('bureau://reports/7')).toHaveAttribute('title', expect.stringContaining('Server srv-1 not found'));
    });

    it('ask nothing for resources when the server prices no resource read', () => {
        const resolvePrice = vi.fn();
        open({ toolPricing: { currency: 'USD', default_per_call: 1 }, resolvePrice });
        fireEvent.click(screen.getByText('Resources'));
        expect(badge('bureau://reports/7')).toHaveTextContent('unpriced');
        expect(resolvePrice).not.toHaveBeenCalled();
    });

    it('price a template where every read it produces has one price, and say "per URI" where not', () => {
        open({ toolPricing: TABLE });
        fireEvent.click(screen.getByText('Templates'));
        expect(badge('bureau://reports/{report_id}')).toHaveTextContent('$0.05 / read');
        cleanup();
        open({ toolPricing: { ...TABLE, resources: { uris: [...TABLE.resources!.uris!, { pattern: 'bureau://reports/{report_id}/full', per_read: 0.25 }] } } });
        fireEvent.click(screen.getByText('Templates'));
        expect(badge('bureau://reports/{report_id}')).toHaveTextContent('priced per URI');
    });

    it('read a price declared in another currency in it, with the US dollar figure', () => {
        open({
            toolPricing: {
                currency: 'USD',
                tools: { screen_entity: { per_call: 0.400451 } },
                declared: { currency: 'EUR', rate: { id: 'r', usd_per_unit: '1.0823', effective_at: 't' }, tools: { screen_entity: '0.37' } },
            },
        });
        expect(badge('screen_entity')).toHaveTextContent('€0.37 (≈ $0.400451) / call');
    });

    it('are not shown for a server with no prices at all: one line says every call is unpriced', () => {
        open({ toolPricing: null });
        expect(screen.queryByTestId('price-badge-screen_entity')).toBeNull();
        expect(screen.getByTestId('capability-prices-none')).toHaveTextContent('unpriced');
    });
});
