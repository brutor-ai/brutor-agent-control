/*
 * Copyright 2026 Brutor AI Ltd.
 * SPDX-License-Identifier: Apache-2.0
 */

/**
 * Rotating an API key: the overlap the old key keeps, an optional expiry of
 * the new one, the new secret shown once, and the refusals said in words.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

import { GatewayAPIError } from '../../../../lib/gatewayApi/base';

const rotateGroupAPIKey = vi.fn();
vi.mock('../../../../hooks/useGateway', () => ({ useGateway: () => ({ gatewayClient: { rotateGroupAPIKey } }) }));

import RotateKeyModal from '../RotateKeyModal';

const KEY = { id: 'k1', name: 'Screener', expires_at: '2027-01-01T00:00:00Z' };
const ROTATED = {
    successor: { id: 'k2', name: 'Screener', key_prefix: 'bk_x', expires_at: '2027-03-01T00:00:00Z' },
    secret: 'bk_x.the-secret',
    predecessor: { id: 'k1', expires_at: '2026-11-20T10:00:00Z', rotation_overlap_until: '2026-11-20T10:00:00Z' },
};

const onClose = vi.fn();
const onRotated = vi.fn();
const open = () => render(<RotateKeyModal apiKey={KEY} onClose={onClose} onRotated={onRotated} />);

describe('RotateKeyModal', () => {
    beforeEach(() => {
        vi.clearAllMocks();
        rotateGroupAPIKey.mockResolvedValue(ROTATED);
    });
    afterEach(cleanup);

    it('rotates with the default overlap of 24 hours and no new expiry', async () => {
        open();
        expect(screen.getByLabelText(/Overlap/)).toHaveValue(24);
        fireEvent.click(screen.getByRole('button', { name: 'Rotate key' }));
        await waitFor(() => expect(rotateGroupAPIKey).toHaveBeenCalledWith('k1', { overlap_hours: 24, expires_at: null }));
        expect(onRotated).toHaveBeenCalledWith(ROTATED);
    });

    it('sends the overlap and the expiry chosen', async () => {
        open();
        fireEvent.change(screen.getByLabelText(/Overlap/), { target: { value: '72' } });
        fireEvent.change(screen.getByLabelText(/New key expires/), { target: { value: '2027-03-01T00:00' } });
        fireEvent.click(screen.getByRole('button', { name: 'Rotate key' }));
        await waitFor(() => expect(rotateGroupAPIKey).toHaveBeenCalled());
        expect(rotateGroupAPIKey.mock.calls[0][1]).toMatchObject({ overlap_hours: 72 });
        expect(typeof (rotateGroupAPIKey.mock.calls[0][1] as { expires_at: unknown }).expires_at).toBe('string');
    });

    it('an overlap outside 1 to 168 hours is not sent', () => {
        open();
        fireEvent.change(screen.getByLabelText(/Overlap/), { target: { value: '200' } });
        expect(screen.getByText(/Between 1 and 168 hours/)).toBeInTheDocument();
        expect(screen.getByRole('button', { name: 'Rotate key' })).toBeDisabled();
    });

    it('shows the new secret once, and when the old key stops working', async () => {
        open();
        fireEvent.click(screen.getByRole('button', { name: 'Rotate key' }));
        expect(await screen.findByTestId('rotated-secret')).toHaveTextContent('bk_x.the-secret');
        expect(screen.getByTestId('rotated-predecessor')).toHaveTextContent(/old key stops working/);
        fireEvent.click(screen.getByRole('button', { name: 'Done' }));
        expect(onClose).toHaveBeenCalled();
    });

    it('says why a key cannot be rotated', async () => {
        rotateGroupAPIKey.mockRejectedValue(new GatewayAPIError('refused', 409, undefined, { detail: { code: 'key_already_rotated', message: 'm' } }));
        open();
        fireEvent.click(screen.getByRole('button', { name: 'Rotate key' }));
        expect(await screen.findByText(/already being rotated/)).toBeInTheDocument();
        expect(screen.queryByTestId('rotated-secret')).not.toBeInTheDocument();
    });
});
